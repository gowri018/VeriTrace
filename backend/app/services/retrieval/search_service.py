"""
Retrieval search service (Phase 2.5): the single entry point the API route calls.

This module contains NO retrieval logic. It dispatches to the existing, unchanged retrievers:

* ``hybrid``   -> ``HybridRetriever.retrieve``      (Phase 2.4: semantic + graph, fused, deduplicated, ranked)
* ``semantic`` -> ``SemanticRetriever.search``      (Phase 2.3)
* ``graph``    -> ``GraphRetriever.retrieve``       (Phase 2.4)

and wraps whichever result it gets in one ``RetrievalSearchResponse`` envelope.

Authorization
-------------
Every retriever authorizes the requester (owner of the investigation) BEFORE it reads anything, and raises
``InvestigationNotFoundError`` / ``InvestigationAccessDeniedError``. This service adds no read before that
point; the only database read it performs itself (the investigation header) happens after a retriever has
already accepted the requester.

Errors (all propagate to the API layer, which maps them to HTTP status codes)
-----------------------------------------------------------------------------
* hybrid:   HybridRetrievalUnavailableError (neither leg could search), IsolationViolationError
* semantic: IndexInconsistentError (missing / incompatible / inconsistent index), EmbeddingError
* graph:    never raises for an empty graph or an unresolvable query - that is reported through
            ``graph_leg.status`` / ``empty_reason`` with ``degraded=true``.
"""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from app.models.investigation import Investigation
from app.schemas.hybrid_retrieval import (
    MAX_GRAPH_DEPTH_HARD_LIMIT,
    GraphFilters,
    GraphLegInfo,
    GraphRetrievalRequest,
    HybridRetrievalRequest,
    InvestigationInfo,
    SemanticLegInfo,
)
from app.schemas.retrieval_api import RetrievalQueryInfo, RetrievalSearchRequest, RetrievalSearchResponse
from app.schemas.semantic_search import AppliedFilters, SemanticSearchRequest
from app.services.embedding_service import EmbeddingService
from app.services.retrieval.hybrid_retriever import (
    SAFE_REASON_MESSAGES,
    safe_message,
    HybridRetriever,
    InvestigationAccessDeniedError,
    InvestigationNotFoundError,
    IsolationViolationError,
)

logger = logging.getLogger(__name__)

__all__ = ["RetrievalSearchService", "SAFE_REASON_MESSAGES", "safe_message", "InvestigationAccessDeniedError", "InvestigationNotFoundError", "IsolationViolationError"]


def _scrub_semantic_leg(leg: SemanticLegInfo) -> SemanticLegInfo:
    if leg.status != "unavailable":
        return leg
    return leg.model_copy(update={"message": safe_message(leg.reason)})


def _investigation_info(db: Session, investigation_id: str) -> InvestigationInfo:
    inv = db.get(Investigation, investigation_id)
    if inv is None:  # cannot happen after a retriever accepted the requester; never fabricate one
        raise InvestigationNotFoundError(f"Investigation '{investigation_id}' does not exist")
    return InvestigationInfo(
        id=inv.id, case_id=inv.case_id, case_name=inv.case_name, status=inv.status, risk_level=inv.risk_level
    )


class RetrievalSearchService:
    def __init__(self, hybrid_retriever: HybridRetriever | None = None):
        self.hybrid = hybrid_retriever or HybridRetriever()

    # ------------------------------------------------------------------ #
    def search(
        self,
        db: Session,
        investigation_id: str,
        request: RetrievalSearchRequest,
        *,
        requester_id: str,
        embedder: EmbeddingService,
    ) -> RetrievalSearchResponse:
        if request.mode == "hybrid":
            return self._hybrid(db, investigation_id, request, requester_id, embedder)
        if request.mode == "semantic":
            return self._semantic(db, investigation_id, request, requester_id, embedder)
        return self._graph(db, investigation_id, request, requester_id)

    # ------------------------------------------------------------------ #
    def _hybrid(self, db, investigation_id, request, requester_id, embedder) -> RetrievalSearchResponse:
        hybrid_request = HybridRetrievalRequest(
            investigation_id=investigation_id, **request.model_dump(exclude={"mode"})
        )
        ctx = self.hybrid.retrieve(db, hybrid_request, requester_id=requester_id, embedder=embedder)
        sem_leg = _scrub_semantic_leg(ctx.retrieval_metadata.semantic)
        meta = ctx.retrieval_metadata.model_copy(update={"semantic": sem_leg})
        return RetrievalSearchResponse(
            mode="hybrid",
            query=RetrievalQueryInfo(
                text=ctx.query.text, mode="hybrid", top_k=ctx.query.top_k, min_score=ctx.query.min_score,
                graph_max_depth=ctx.query.graph_max_depth, filters=ctx.query.filters,
            ),
            investigation=ctx.investigation,
            semantic_results=ctx.semantic_results,
            graph_results=ctx.graph_results,
            hybrid_results=ctx.hybrid_results,
            related_entities=ctx.related_entities,
            related_events=ctx.related_events,
            related_relationships=ctx.related_relationships,
            evidence_sources=ctx.evidence_sources,
            semantic_leg=sem_leg,
            graph_leg=meta.graph,
            retrieval_metadata=meta,
            result_count=len(ctx.hybrid_results),
            degraded=meta.degraded,
            empty_reason=meta.empty_reason,
        )

    def _semantic(self, db, investigation_id, request, requester_id, embedder) -> RetrievalSearchResponse:
        sem_request = SemanticSearchRequest(
            investigation_id=investigation_id, **request.model_dump(exclude={"mode", "graph_max_depth"})
        )
        resp = self.hybrid.semantic_retriever.search(db, sem_request, requester_id=requester_id, embedder=embedder)
        self._assert_same_investigation(
            investigation_id, [r.investigation_id for r in resp.results] + [r.provenance.investigation_id for r in resp.results]
        )
        return RetrievalSearchResponse(
            mode="semantic",
            query=RetrievalQueryInfo(
                text=resp.query, mode="semantic", top_k=resp.top_k, min_score=resp.min_score,
                graph_max_depth=None, filters=resp.filters,
            ),
            investigation=_investigation_info(db, investigation_id),
            semantic_results=resp.results,
            graph_results=[],
            hybrid_results=[],
            semantic_leg=SemanticLegInfo(
                status="ok" if resp.results else "empty", reason=resp.empty_reason,
                embedding_model=resp.embedding_model, index_revision=resp.index_revision, min_score=resp.min_score,
                candidate_pool=request.top_k, result_count=len(resp.results),
            ),
            graph_leg=None,
            result_count=len(resp.results),
            degraded=False,
            empty_reason=resp.empty_reason,
        )

    def _graph(self, db, investigation_id, request, requester_id) -> RetrievalSearchResponse:
        filters = AppliedFilters(**request.model_dump(include=set(AppliedFilters.model_fields)))
        max_depth = min(request.graph_max_depth or self.hybrid.graph_retriever.limits.max_depth, MAX_GRAPH_DEPTH_HARD_LIMIT)
        resp = self.hybrid.graph_retriever.retrieve(
            db,
            GraphRetrievalRequest(
                investigation_id=investigation_id, query=request.query, max_depth=max_depth,
                max_results=request.top_k, filters=GraphFilters(**filters.model_dump()),
            ),
            requester_id=requester_id,
        )
        self._assert_same_investigation(investigation_id, [r.investigation_id for r in resp.results])
        unavailable = resp.status == "unavailable"
        return RetrievalSearchResponse(
            mode="graph",
            query=RetrievalQueryInfo(
                text=request.query, mode="graph", top_k=request.top_k, min_score=None,
                graph_max_depth=max_depth, filters=filters,
            ),
            investigation=_investigation_info(db, investigation_id),
            semantic_results=[],
            graph_results=resp.results,
            hybrid_results=[],
            semantic_leg=None,
            graph_leg=GraphLegInfo(
                status=resp.status, reason=resp.reason, stats=resp.stats, seeds=resp.seeds,
                unresolved_query_entities=resp.unresolved_query_entities, result_count=len(resp.results),
            ),
            result_count=len(resp.results),
            degraded=unavailable,
            empty_reason=None if resp.results else (resp.reason or "no_graph_results"),
        )

    # ------------------------------------------------------------------ #
    @staticmethod
    def _assert_same_investigation(investigation_id: str, stamped_ids: list[str]) -> None:
        """Independent cross-check for the single-leg modes (hybrid mode has its own, fuller one)."""
        foreign = {i for i in stamped_ids if i != investigation_id}
        if foreign:
            logger.error("Isolation violation for investigation %s: results stamped %s", investigation_id, sorted(foreign))
            raise IsolationViolationError(
                f"Retrieval for investigation '{investigation_id}' returned records stamped with another investigation"
            )
