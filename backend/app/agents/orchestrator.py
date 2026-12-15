"""
Controlled Multi-Agent Investigation Orchestrator (Phase 3).

Implements an explicit deterministic state-machine workflow (no uncontrolled
agent-to-agent conversation):

    START
      -> evidence_agent
      -> [conditional: if insufficient_evidence -> END]
      -> timeline_agent
      -> threat_agent
      -> graph_agent
      -> mitre_agent
      -> combine_findings
      -> END

Persists:
  - AgentRun (state snapshot, LLM mode/provider, research metrics)
  - AgentTrace (per-agent start/end, duration, inputs, tools_used, retrieved_evidence_ids, output, errors)
  - Finding (OBSERVATION / HYPOTHESIS / FINDING with evidence_ids, entity_ids, relationship_ids, mitre_techniques, status)
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.agents.base_agent import AgentResult, BaseAgent, InvestigationState
from app.agents.evidence_agent import EvidenceAgent
from app.agents.graph_agent import GraphAgent
from app.agents.mitre_agent import MitreAgent
from app.agents.threat_agent import ThreatAgent
from app.agents.timeline_agent import TimelineAgent
from app.agents.tools import AgentToolRegistry
from app.llm.base import BaseLLMProvider
from app.llm.provider import get_llm_provider
from app.models.agent_trace import AgentRun, AgentTrace
from app.models.finding import Finding
from app.services.embedding_service import EmbeddingService

logger = logging.getLogger(__name__)

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


class AgentOrchestrator:
    """Controlled state-machine orchestrator for Phase 3 forensic investigation."""

    WORKFLOW_ORDER = (
        "evidence_agent",
        "timeline_agent",
        "threat_agent",
        "graph_agent",
        "mitre_agent",
    )

    def __init__(
        self,
        *,
        evidence_agent: BaseAgent | None = None,
        timeline_agent: BaseAgent | None = None,
        threat_agent: BaseAgent | None = None,
        graph_agent: BaseAgent | None = None,
        mitre_agent: BaseAgent | None = None,
        llm_provider: BaseLLMProvider | None = None,
    ):
        self.agents: list[BaseAgent] = [
            evidence_agent or EvidenceAgent(),
            timeline_agent or TimelineAgent(),
            threat_agent or ThreatAgent(),
            graph_agent or GraphAgent(),
            mitre_agent or MitreAgent(),
        ]
        self._llm = llm_provider

    def run_investigation(
        self,
        db: Session,
        investigation_id: str,
        query: str,
        *,
        requester_id: str,
        embedder: EmbeddingService | None = None,
    ) -> tuple[AgentRun, list[AgentTrace], list[Finding]]:
        llm = self._llm or get_llm_provider()
        llm_cfg = llm.config
        tools = AgentToolRegistry(db, investigation_id, requester_id, embedder=embedder)

        run_row = AgentRun(
            investigation_id=investigation_id,
            owner_id=requester_id,
            query=query.strip(),
            status="running",
            llm_provider=llm_cfg.provider,
            llm_model=llm_cfg.model,
            llm_mode=llm_cfg.mode,
            started_at=datetime.now(timezone.utc),
        )
        db.add(run_row)
        db.flush()

        state = InvestigationState(query=query.strip(), investigation_id=investigation_id)
        traces: list[AgentTrace] = []
        t_run_start = time.perf_counter()

        try:
            # Node 1: Evidence Agent
            ev_agent = self.agents[0]
            ev_trace, _ = self._execute_node(db, run_row, ev_agent, state, tools, llm)
            traces.append(ev_trace)

            # Conditional routing: if insufficient evidence, skip speculative downstream agents
            if state.insufficient_evidence:
                for downstream in self.agents[1:]:
                    now = datetime.now(timezone.utc)
                    sk = AgentTrace(
                        run_id=run_row.id,
                        investigation_id=investigation_id,
                        agent_name=downstream.name,
                        status="skipped",
                        start_time=now,
                        end_time=now,
                        duration_ms=0,
                        input_payload={"query": state.query, "skipped_due_to": "insufficient_evidence"},
                        tools_used=[],
                        retrieved_evidence_ids=[],
                        output_payload={"skipped_reason": "EvidenceAgent found insufficient supporting evidence."},
                        errors=[],
                    )
                    db.add(sk)
                    traces.append(sk)
                run_row.status = "insufficient_evidence"
                findings: list[Finding] = []
            else:
                # Nodes 2-5: Controlled sequential state transitions
                for agent in self.agents[1:]:
                    tr, _ = self._execute_node(db, run_row, agent, state, tools, llm)
                    traces.append(tr)

                # Node 6: Combine Findings (distinguishing OBSERVATION, HYPOTHESIS, FINDING)
                findings = self._combine_findings(db, run_row, state)
                run_row.status = "completed"

            total_ms = int((time.perf_counter() - t_run_start) * 1000)
            research_metrics = self._build_research_metrics(state, traces, findings, tools, total_ms)

            run_row.completed_at = datetime.now(timezone.utc)
            run_row.state_snapshot = self._snapshot_state(state)
            run_row.research_metrics = research_metrics
            db.commit()
            db.refresh(run_row)
            for tr in traces:
                db.refresh(tr)
            for f in findings:
                db.refresh(f)
            return run_row, traces, findings

        except Exception as exc:
            logger.exception("Multi-agent orchestration failed (investigation_id=%s)", investigation_id)
            run_row.status = "failed"
            run_row.error = str(exc)[:2000]
            run_row.completed_at = datetime.now(timezone.utc)
            db.commit()
            raise

    def run_all(self, investigation_id: str) -> list[AgentResult]:
        raise RuntimeError("Use AgentOrchestrator.run_investigation(db, investigation_id, query, requester_id=...) with a DB session")

    def _execute_node(
        self,
        db: Session,
        run_row: AgentRun,
        agent: BaseAgent,
        state: InvestigationState,
        tools: AgentToolRegistry,
        llm: BaseLLMProvider,
    ) -> tuple[AgentTrace, AgentResult]:
        start_dt = datetime.now(timezone.utc)
        t0 = time.perf_counter()
        log_offset = len(tools.logs)
        input_payload = {
            "query": state.query,
            "investigation_id": state.investigation_id,
            "prior_evidence_count": len(state.retrieved_evidence),
            "prior_timeline_count": len(state.timeline),
            "prior_entities_count": len(state.entities),
        }
        errors: list[str] = []
        status = "completed"
        try:
            result = agent.run(state, tools, llm)
            errors.extend(result.errors)
        except Exception as exc:
            logger.exception("Agent '%s' failed", agent.name)
            status = "failed"
            errors.append(f"{type(exc).__name__}: {exc}")
            state.errors.append(f"{agent.name}: {exc}")
            result = AgentResult(agent=agent.name, errors=list(errors), payload={"agent": agent.name, "errors": list(errors)})

        end_dt = datetime.now(timezone.utc)
        duration_ms = int((time.perf_counter() - t0) * 1000)
        new_tool_calls = [rec.to_dict() for rec in tools.logs[log_offset:]]
        state.agent_outputs[agent.name] = result.payload

        trace = AgentTrace(
            run_id=run_row.id,
            investigation_id=state.investigation_id,
            agent_name=agent.name,
            status=status,
            start_time=start_dt,
            end_time=end_dt,
            duration_ms=duration_ms,
            input_payload=input_payload,
            tools_used=new_tool_calls,
            retrieved_evidence_ids=list(dict.fromkeys(result.evidence_ids)),
            output_payload=result.payload,
            errors=errors,
        )
        db.add(trace)
        db.flush()
        return trace, result

    def _combine_findings(
        self,
        db: Session,
        run_row: AgentRun,
        state: InvestigationState,
    ) -> list[Finding]:
        """Synthesize grounded findings without fabricating claims lacking evidence_ids."""
        inv_id = state.investigation_id
        all_entity_ids = sorted({e["id"] for e in state.entities if e.get("id")})
        all_rel_ids = sorted({r["id"] for r in state.relationships if r.get("id")})
        mitre_list = [
            {
                "technique_id": m["technique_id"],
                "technique_name": m["technique_name"],
                "tactic": m["tactic"],
                "supporting_evidence_ids": m["supporting_evidence_ids"],
            }
            for m in state.mitre_mappings
        ]

        created: list[Finding] = []

        # 1. Combined Attack-Chain FINDING (when causal attack paths & threat hypotheses exist, and not a benign-only query)
        if state.attack_paths and not state.is_benign_query and (state.threat_hypotheses or state.timeline_sequences):
            top_path = state.attack_paths[0]
            focused_set = set(state.focused_event_ids)
            path_ev_ids = sorted(
                {
                    s["source_event_id"]
                    for s in top_path.get("steps", [])
                    if s.get("source_event_id") and (not focused_set or s["source_event_id"] in focused_set)
                }
            )
            if not path_ev_ids:
                path_ev_ids = sorted({e["id"] for e in state.timeline if e.get("id")})
            if path_ev_ids:
                path_entity_ids = [n["id"] for n in top_path.get("nodes", []) if n.get("id")]
                path_rel_ids = [s["relationship_id"] for s in top_path.get("steps", []) if s.get("relationship_id")]
                seq_note = ""
                if state.timeline_sequences:
                    seq_note = f" Timeline sequence: {state.timeline_sequences[0].get('description', '')}"
                f = Finding(
                    investigation_id=inv_id,
                    run_id=run_row.id,
                    title=f"Query-Scoped Causal Attack Chain ({len(path_ev_ids)} events)",
                    description=(
                        f"Investigation query '{state.query}': correlated across GraphRAG, timeline chronology, "
                        f"and threat analysis. Path: {top_path['summary']}.{seq_note}"
                    )[:3900],
                    severity=top_path.get("max_severity") or "high",
                    confidence=round(float(top_path.get("score") or 0.8), 2),
                    claim_type="FINDING",
                    status="SUPPORTED" if not state.timeline_gaps else "REQUIRES_REVIEW",
                    evidence_ids=path_ev_ids,
                    entity_ids=path_entity_ids,
                    relationship_ids=path_rel_ids,
                    mitre_techniques=mitre_list,
                    source_agents=["evidence_agent", "timeline_agent", "threat_agent", "graph_agent", "mitre_agent"],
                )
                db.add(f)
                created.append(f)

        # 2. Threat HYPOTHESES (from ThreatAgent, enriched by GraphAgent entities/rels & MitreAgent techniques)
        for hyp in state.threat_hypotheses:
            ev_ids = sorted(set(hyp.get("evidence_ids") or []))
            if not ev_ids:
                continue  # Never emit an ungrounded claim
            matching_mitre = [
                m for m in mitre_list if set(m.get("supporting_evidence_ids") or []) & set(ev_ids)
            ]
            agents_used = list(
                dict.fromkeys(
                    [
                        *(hyp.get("contributing_agents") or ["threat_agent"]),
                        *(["graph_agent"] if all_rel_ids else []),
                        *(["mitre_agent"] if matching_mitre else []),
                    ]
                )
            )
            f = Finding(
                investigation_id=inv_id,
                run_id=run_row.id,
                title=hyp["title"],
                description=hyp["description"],
                severity=hyp.get("severity") or "medium",
                confidence=round(float(hyp.get("confidence") or 0.7), 2),
                claim_type="HYPOTHESIS",
                status="HYPOTHESIS",
                evidence_ids=ev_ids,
                entity_ids=all_entity_ids,
                relationship_ids=all_rel_ids,
                mitre_techniques=matching_mitre,
                source_agents=agents_used,
            )
            db.add(f)
            created.append(f)

        # 3. Grounded OBSERVATION summary from Evidence + Timeline agents
        ev_out = state.agent_outputs.get("evidence_agent") or {}
        tl_out = state.agent_outputs.get("timeline_agent") or {}
        obs_ev_ids = sorted(set(ev_out.get("evidence_ids") or []) | set(tl_out.get("evidence_ids") or []))
        if obs_ev_ids:
            max_sev = max(
                (e.get("severity") or "informational" for e in state.timeline),
                key=lambda s: _SEVERITY_RANK.get(s, 0),
                default="informational",
            )
            obs_text = " ".join((ev_out.get("observations") or [])[:3]) or f"Observed {len(obs_ev_ids)} forensic event(s)."
            f = Finding(
                investigation_id=inv_id,
                run_id=run_row.id,
                title=f"Scoped Evidence & Timeline Observation ({len(obs_ev_ids)} events)",
                description=obs_text[:3900],
                severity=max_sev,
                confidence=round(float(ev_out.get("confidence") or 0.75), 2),
                claim_type="OBSERVATION",
                status="SUPPORTED",
                evidence_ids=obs_ev_ids,
                entity_ids=all_entity_ids,
                relationship_ids=all_rel_ids,
                mitre_techniques=mitre_list,
                source_agents=["evidence_agent", "timeline_agent", "graph_agent"],
            )
            db.add(f)
            created.append(f)

        db.flush()
        state.findings = [
            {
                "id": f.id,
                "title": f.title,
                "claim_type": f.claim_type,
                "status": f.status,
                "severity": f.severity,
                "confidence": f.confidence,
                "evidence_ids": f.evidence_ids,
            }
            for f in created
        ]
        return created

    @staticmethod
    def _build_research_metrics(
        state: InvestigationState,
        traces: list[AgentTrace],
        findings: list[Finding],
        tools: AgentToolRegistry,
        execution_time_ms: int,
    ) -> dict:
        grounded = sum(1 for f in findings if f.evidence_ids)
        unsupported = sum(1 for f in findings if not f.evidence_ids)
        all_ev_ids = sorted({eid for f in findings for eid in f.evidence_ids})
        return {
            "execution_time_ms": execution_time_ms,
            "total_tool_calls": len(tools.logs),
            "findings_generated": len(findings),
            "grounded_findings": grounded,
            "unsupported_claims": unsupported,
            "evidence_grounding_ratio": round(grounded / len(findings), 3) if findings else 1.0,
            "retrieval_quality": {
                "retrieved_evidence_count": len(state.retrieved_evidence),
                "unique_evidence_ids_count": len(all_ev_ids),
                "entities_resolved_count": len(state.entities),
                "attack_paths_count": len(state.attack_paths),
                "mitre_techniques_count": len(state.mitre_mappings),
            },
            "agent_performance": {
                tr.agent_name: {
                    "status": tr.status,
                    "duration_ms": tr.duration_ms,
                    "tool_calls": len(tr.tools_used or []),
                    "evidence_ids_count": len(tr.retrieved_evidence_ids or []),
                }
                for tr in traces
            },
        }

    @staticmethod
    def _snapshot_state(state: InvestigationState) -> dict:
        return {
            "query": state.query,
            "investigation_id": state.investigation_id,
            "insufficient_evidence": state.insufficient_evidence,
            "query_intents": state.query_intents,
            "is_benign_query": state.is_benign_query,
            "query_scope_reason": state.query_scope_reason,
            "focused_event_ids_count": len(state.focused_event_ids),
            "retrieved_evidence_count": len(state.retrieved_evidence),
            "entities_count": len(state.entities),
            "relationships_count": len(state.relationships),
            "timeline_count": len(state.timeline),
            "timeline_sequences": state.timeline_sequences,
            "timeline_gaps": state.timeline_gaps,
            "attack_paths": state.attack_paths,
            "graph_insights": state.graph_insights,
            "threat_hypotheses": state.threat_hypotheses,
            "mitre_mappings": state.mitre_mappings,
            "errors": state.errors,
        }
