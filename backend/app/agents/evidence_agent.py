"""
Agent 1: Evidence Agent (Phase 3 / Query-Aware Upgrade).

Queries hybrid GraphRAG via controlled tools, scopes evidence strictly to the
analyst's investigation question via `scope_events_for_query`, resolves linked
entities/relationships, and records factual OBSERVATIONS without inventing evidence.
"""
from __future__ import annotations

from app.agents.base_agent import AgentResult, BaseAgent, InvestigationState
from app.agents.query_scope import scope_events_for_query
from app.agents.tools import AgentToolRegistry
from app.llm.base import BaseLLMProvider


class EvidenceAgent(BaseAgent):
    name = "evidence_agent"

    def run(
        self,
        state: InvestigationState,
        tools: AgentToolRegistry,
        llm: BaseLLMProvider,
    ) -> AgentResult:
        rag = tools.search_evidence(state.query, top_k=25, graph_max_depth=3)
        all_timeline = tools.get_timeline(limit=300)
        graph_data = tools.get_attack_paths(max_depth=8)

        raw_evidence_items = list(rag.get("evidence") or [])
        all_entities = list(graph_data.get("nodes") or rag.get("entities") or [])
        all_relationships = list(graph_data.get("edges") or rag.get("relationships") or [])

        scope = scope_events_for_query(
            state.query,
            all_events=all_timeline,
            rag_items=raw_evidence_items,
            entities=all_entities,
            relationships=all_relationships,
        )

        evidence_ids = list(scope.focused_event_ids)
        focused_set = set(evidence_ids)

        if not evidence_ids:
            state.insufficient_evidence = True
            payload = {
                "agent": self.name,
                "claim_type": "OBSERVATION",
                "observations": [
                    f"No forensic events or graph entities in this investigation matched the query '{state.query}'."
                ],
                "evidence_ids": [],
                "entities": [],
                "query_scope": scope.reason,
                "confidence": 0.0,
                "insufficient_evidence": True,
            }
            return AgentResult(
                agent=self.name,
                claims=payload["observations"],
                evidence_ids=[],
                confidence=0.0,
                payload=payload,
            )

        scoped_rels = [
            r for r in all_relationships
            if not r.get("source_event_id") or r.get("source_event_id") in focused_set
        ]
        if not scoped_rels and all_relationships and scope.is_broad:
            scoped_rels = all_relationships

        scoped_rel_ent_ids = {
            r[c] for r in scoped_rels for c in ("source_entity_id", "target_entity_id")
        }
        scoped_entities = [
            e for e in all_entities
            if (set(e.get("source_event_ids") or []) & focused_set) or (e.get("id") in scoped_rel_ent_ids)
        ] or all_entities

        scoped_rag_items = [
            item for item in raw_evidence_items
            if item.get("event", {}).get("id") in focused_set
        ]
        if not scoped_rag_items:
            scoped_rag_items = [
                {"event": ev, "score": 1.0, "sources": ["query_scope"]}
                for ev in scope.focused_events[:25]
            ]

        state.focused_event_ids = evidence_ids
        state.query_intents = sorted(scope.intents)
        state.is_benign_query = scope.is_benign_query
        state.query_scope_reason = scope.reason
        state.retrieved_evidence = scoped_rag_items
        state.evidence_sources = list(rag.get("evidence_sources") or [])
        state.entities = scoped_entities
        state.relationships = scoped_rels
        state.timeline = scope.focused_events
        state.attack_paths = list(rag.get("attack_paths") or graph_data.get("paths") or [])

        observations: list[str] = [
            f"Scoped query '{state.query}' -> {len(evidence_ids)} relevant event(s) out of {len(all_timeline)} total ({scope.reason})."
        ]
        if scoped_rag_items:
            observations.append(
                f"Retained {len(scoped_rag_items)} query-relevant GraphRAG/evidence record(s)."
            )
        high_sev = [e for e in scope.focused_events if e.get("severity") in ("critical", "high")]
        if high_sev:
            observations.append(
                f"Flagged {len(high_sev)} high/critical severity event(s) within query scope."
            )
        if scoped_entities:
            entity_summary = ", ".join(
                f"{e.get('entity_type')}:{e.get('name')}" for e in scoped_entities[:8] if e.get("name")
            )
            observations.append(f"Linked {len(scoped_entities)} query-relevant entities including {entity_summary}.")
        for ev in scope.focused_events[:4]:
            observations.append(
                f"Observation [{ev.get('id')}]: {ev.get('event_type') or 'event'} on host={ev.get('host') or 'unknown'} "
                f"user={ev.get('user') or 'unknown'} proc={ev.get('process_name') or '-'} (severity={ev.get('severity')})."
            )

        if not llm.is_deterministic and observations:
            resp = llm.generate(
                "You are a digital forensic evidence agent. Summarize only the provided query-scoped factual observations "
                "with their event IDs. Never invent events, IPs, files, or claims.",
                f"Query: {state.query}",
                context_data={"observations": observations, "evidence_ids": evidence_ids},
            )
            if resp.content.strip():
                observations.append(resp.content.strip())

        confidence = round(min(1.0, 0.4 + 0.05 * len(evidence_ids) + (0.2 if raw_evidence_items else 0.0)), 2)
        payload = {
            "agent": self.name,
            "claim_type": "OBSERVATION",
            "observations": observations,
            "evidence_ids": evidence_ids,
            "entities": scoped_entities,
            "query_scope": scope.reason,
            "confidence": confidence,
            "insufficient_evidence": False,
        }
        return AgentResult(
            agent=self.name,
            claims=observations,
            evidence_ids=evidence_ids,
            confidence=confidence,
            payload=payload,
        )
