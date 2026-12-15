"""
Baseline Comparison & Experiment Logging Runner (Phase 4 Module 10).

Executes real experiments over a persisted investigation and logs unfabricated
metrics into `experiment_runs`:
  1. rule_based_triage
  2. vector_rag
  3. graphrag
  4. multi_agent_graphrag
  5. multi_agent_graphrag_verified (Proposed)
"""
from __future__ import annotations

import csv
import io
import time
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.orchestrator import AgentOrchestrator
from app.evaluation.metrics import (
    compute_detection_metrics,
    compute_explainability_metrics,
    compute_retrieval_metrics,
    compute_verification_metrics,
)
from app.models.experiment import ExperimentRun
from app.models.forensic_event import ForensicEvent
from app.models.investigation import Investigation
from app.schemas.semantic_search import SemanticSearchRequest
from app.services.embedding_service import EmbeddingError, EmbeddingService, get_embedding_service
from app.services.retrieval.graphrag_context import GraphRAGContextBuilder
from app.services.retrieval.hybrid_retriever import HybridRetrievalUnavailableError
from app.services.retrieval.semantic_retriever import SemanticRetriever
from app.services.vector_index_service import IndexInconsistentError
from app.verification.verifier import Verifier

BASELINE_METHODS = (
    "rule_based_triage",
    "vector_rag",
    "graphrag",
    "multi_agent_graphrag",
    "multi_agent_graphrag_verified",
)


class EvaluationRunner:
    """Runs baseline comparisons on a real investigation without fabricating data."""

    def run_experiment(
        self,
        db: Session,
        investigation_id: str,
        *,
        requester_id: str,
        query: str,
        methods: list[str] | None = None,
        ground_truth_event_ids: list[str] | None = None,
        dataset_name: str | None = None,
        embedder: EmbeddingService | None = None,
        top_k: int = 10,
    ) -> list[ExperimentRun]:
        inv = db.get(Investigation, investigation_id)
        if inv is None or inv.owner_id != requester_id:
            raise ValueError("Investigation not found or access denied")

        selected = methods or list(BASELINE_METHODS)
        for m in selected:
            if m not in BASELINE_METHODS:
                raise ValueError(f"Unsupported baseline method '{m}'. Allowed: {', '.join(BASELINE_METHODS)}")

        all_events = list(
            db.scalars(
                select(ForensicEvent)
                .where(ForensicEvent.investigation_id == investigation_id)
                .order_by(ForensicEvent.timestamp.is_(None), ForensicEvent.timestamp.asc(), ForensicEvent.id.asc())
            )
        )
        total_events = len(all_events)
        dataset = dataset_name or inv.case_id
        exp_batch_id = "EXP-" + uuid.uuid4().hex[:10].upper()
        emb = embedder or get_embedding_service()

        rows: list[ExperimentRun] = []
        for method in selected:
            row = self._execute_method(
                db,
                inv=inv,
                requester_id=requester_id,
                experiment_id=exp_batch_id,
                dataset=dataset,
                method=method,
                query=query,
                total_events=total_events,
                all_events=all_events,
                ground_truth_event_ids=ground_truth_event_ids,
                embedder=emb,
                top_k=top_k,
            )
            db.add(row)
            rows.append(row)

        db.commit()
        for r in rows:
            db.refresh(r)
        return rows

    def _execute_method(
        self,
        db: Session,
        *,
        inv: Investigation,
        requester_id: str,
        experiment_id: str,
        dataset: str,
        method: str,
        query: str,
        total_events: int,
        all_events: list[ForensicEvent],
        ground_truth_event_ids: list[str] | None,
        embedder: EmbeddingService,
        top_k: int,
    ) -> ExperimentRun:
        t0 = time.perf_counter()
        retrieved_ids: list[str] = []
        generated_claims = 0
        verified_claims = 0
        unsupported_claims = 0
        explanations: list[dict] = []
        claims_with_prov = 0
        retrieval_latency_ms = 0
        agent_time_ms = 0
        status_note = "ok"

        if method == "rule_based_triage":
            t_r = time.perf_counter()
            flagged = sorted(
                [e for e in all_events if (e.risk_score or 0) >= 20 or bool(e.matched_rules)],
                key=lambda e: (-int(e.risk_score or 0), e.id),
            )
            retrieved_ids = [e.id for e in flagged]
            retrieval_latency_ms = int((time.perf_counter() - t_r) * 1000)

        elif method == "vector_rag":
            t_r = time.perf_counter()
            try:
                resp = SemanticRetriever().search(
                    db,
                    SemanticSearchRequest(investigation_id=inv.id, query=query, top_k=top_k, min_score=0.0),
                    requester_id=requester_id,
                    embedder=embedder,
                )
                retrieved_ids = [r.event_id for r in resp.results if r.event_id]
            except (IndexInconsistentError, EmbeddingError) as exc:
                status_note = f"unavailable:{type(exc).__name__}"
            retrieval_latency_ms = int((time.perf_counter() - t_r) * 1000)

        elif method == "graphrag":
            t_r = time.perf_counter()
            try:
                ctx = GraphRAGContextBuilder().build(
                    db,
                    inv.id,
                    query,
                    requester_id=requester_id,
                    embedder=embedder,
                    top_k=top_k,
                    min_score=0.0,
                )
                retrieved_ids = [h.event.id for h in ctx.evidence if h.event.id]
            except HybridRetrievalUnavailableError as exc:
                status_note = f"unavailable:{exc}"
            retrieval_latency_ms = int((time.perf_counter() - t_r) * 1000)

        elif method in ("multi_agent_graphrag", "multi_agent_graphrag_verified"):
            t_a = time.perf_counter()
            run_row, traces, findings = AgentOrchestrator().run_investigation(
                db,
                inv.id,
                query,
                requester_id=requester_id,
                embedder=embedder,
            )
            agent_time_ms = int((time.perf_counter() - t_a) * 1000)
            retrieval_latency_ms = sum(
                tc.get("duration_ms", 0)
                for tr in traces
                for tc in (tr.tools_used or [])
                if tc.get("tool_name") in ("search_evidence", "search_graph", "get_attack_paths")
            )
            retrieved_ids = list(
                dict.fromkeys(
                    eid
                    for f in findings
                    for eid in (f.evidence_ids or [])
                )
            )
            if method == "multi_agent_graphrag":
                generated_claims = len(findings)
                claims_with_prov = sum(1 for f in findings if f.evidence_ids)
                unsupported_claims = sum(1 for f in findings if not f.evidence_ids)
            else:
                v_claims, v_findings = Verifier().verify_investigation(db, inv.id, run_id=run_row.id)
                generated_claims = len(v_claims)
                verified_claims = sum(1 for c in v_claims if c.verification_status == "SUPPORTED")
                unsupported_claims = sum(
                    1
                    for c in v_claims
                    if c.verification_status in ("UNSUPPORTED", "CONTRADICTED", "INSUFFICIENT_EVIDENCE")
                )
                claims_with_prov = sum(1 for c in v_claims if c.provenance)
                explanations = [vf.explanation for vf in v_findings]

        total_ms = int((time.perf_counter() - t0) * 1000)

        det = compute_detection_metrics(retrieved_ids, ground_truth_event_ids)
        ret = compute_retrieval_metrics(retrieved_ids, ground_truth_event_ids, k=top_k)
        ver = compute_verification_metrics(
            total_claims=generated_claims,
            verified_claims=verified_claims,
            unsupported_or_contradicted=unsupported_claims,
            covered_event_ids=retrieved_ids,
            total_investigation_events=total_events,
        )
        exp = compute_explainability_metrics(
            claims_with_provenance=claims_with_prov,
            total_claims=generated_claims,
            explanations=explanations,
        )

        metrics = {
            "status": status_note,
            "detection": det,
            "retrieval": ret,
            "verification": ver,
            "explainability": exp,
            "efficiency": {
                "investigation_time_ms": total_ms,
                "agent_execution_time_ms": agent_time_ms,
                "retrieval_latency_ms": retrieval_latency_ms,
            },
        }

        return ExperimentRun(
            experiment_id=experiment_id,
            owner_id=inv.owner_id,
            investigation_id=inv.id,
            dataset=dataset,
            method=method,
            query=query,
            retrieved_evidence=retrieved_ids,
            generated_claims=generated_claims,
            verified_claims=verified_claims,
            unsupported_claims=unsupported_claims,
            execution_time_ms=total_ms,
            metrics=metrics,
        )


def export_experiments_csv(rows: list[ExperimentRun]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "experiment_id",
            "dataset",
            "method",
            "query",
            "retrieved_count",
            "generated_claims",
            "verified_claims",
            "unsupported_claims",
            "execution_time_ms",
            "precision",
            "recall",
            "f1",
            "recall_at_k",
            "mrr",
            "verification_rate",
            "unsupported_claim_rate",
            "evidence_coverage",
            "evidence_traceability",
            "explanation_completeness",
        ]
    )
    for r in rows:
        m = r.metrics or {}
        det = m.get("detection") or {}
        ret = m.get("retrieval") or {}
        ver = m.get("verification") or {}
        exp = m.get("explainability") or {}
        writer.writerow(
            [
                r.experiment_id,
                r.dataset,
                r.method,
                r.query,
                len(r.retrieved_evidence or []),
                r.generated_claims,
                r.verified_claims,
                r.unsupported_claims,
                r.execution_time_ms,
                det.get("precision"),
                det.get("recall"),
                det.get("f1"),
                ret.get("recall_at_k"),
                ret.get("mrr"),
                ver.get("verification_rate"),
                ver.get("unsupported_claim_rate"),
                ver.get("evidence_coverage"),
                exp.get("evidence_traceability"),
                exp.get("explanation_completeness"),
            ]
        )
    return buf.getvalue()
