"""
Retrieval search API models (Phase 2.5).

One endpoint, three modes:

    POST /api/investigations/{investigation_id}/retrieval/search

``RetrievalSearchRequest`` is the Phase 2.4 ``HybridQuery`` (so it inherits the Phase 2.3 validation of
query / top_k / min_score / time range / severity / event_type / host / user / source_type, plus
``graph_max_depth``) with one addition: ``mode``.

``RetrievalSearchResponse`` is ONE envelope for every mode, so a client renders a single shape:

====================  ==================  ==================  ====================================
``mode``              semantic_results    graph_results       hybrid_results (+ related_*, evidence)
====================  ==================  ==================  ====================================
``semantic``          populated           empty               empty
``graph``             empty               populated           empty
``hybrid``            populated           populated           populated (fused, deduplicated, ranked)
====================  ==================  ==================  ====================================

Nothing in this module changes the retrieval algorithm: every field is either a Phase 2.3/2.4 object
passed through unchanged or a small envelope value (mode, query echo, leg status).

No internal filesystem path is ever part of the response. Evidence is identified by id, sha256, original
filename and an API download URL (``/api/evidence/{id}/download``); the on-disk ``stored_path`` and the
vector-index file location are never serialised.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.hybrid_retrieval import (
    SCHEMA_VERSION,
    EvidenceSource,
    GraphLegInfo,
    GraphResult,
    HybridResult,
    HybridQuery,
    InvestigationInfo,
    RelatedEntity,
    RelatedEvent,
    RelatedRelationship,
    RetrievalMetadata,
    SemanticLegInfo,
)
from app.schemas.semantic_search import AppliedFilters, SemanticSearchResult

RetrievalMode = Literal["hybrid", "semantic", "graph"]
RETRIEVAL_API_SCHEMA_VERSION = "veritrace.retrieval_search.v1"


class RetrievalSearchRequest(HybridQuery):
    """Everything a client may send. The investigation comes from the URL, never from the body."""

    mode: RetrievalMode = Field(
        default="hybrid",
        description=(
            "'hybrid' = semantic + graph, fused, deduplicated and ranked (default). "
            "'semantic' = vector similarity only. 'graph' = entity-graph traversal only."
        ),
    )


class RetrievalQueryInfo(BaseModel):
    """Echo of the query as it was ACTUALLY applied (defaults filled in by the server)."""

    text: str
    mode: RetrievalMode
    top_k: int
    min_score: float | None = Field(
        default=None, description="Semantic similarity cut-off applied. None in 'graph' mode (not used)."
    )
    graph_max_depth: int | None = Field(
        default=None, description="Graph traversal depth applied. None in 'semantic' mode (not used)."
    )
    filters: AppliedFilters


class RetrievalSearchResponse(BaseModel):
    schema_version: str = RETRIEVAL_API_SCHEMA_VERSION
    context_schema_version: str = Field(
        default=SCHEMA_VERSION, description="Version of the embedded Phase 2.4 structured-context objects."
    )
    mode: RetrievalMode
    query: RetrievalQueryInfo
    investigation: InvestigationInfo

    semantic_results: list[SemanticSearchResult] = Field(
        description="Vector-similarity hits, best first. Each carries its similarity_score, content and provenance."
    )
    graph_results: list[GraphResult] = Field(
        description="Graph-traversal hits (entity -> relationship -> event -> evidence) with their paths and "
        "path-score components."
    )
    hybrid_results: list[HybridResult] = Field(
        description="Fused, deduplicated, ranked records (hybrid mode only). Each carries the score "
        "breakdown, retrieval reasons, graph path and full provenance."
    )

    related_entities: list[RelatedEntity] = Field(default_factory=list, description="Hybrid mode only.")
    related_events: list[RelatedEvent] = Field(default_factory=list, description="Hybrid mode only.")
    related_relationships: list[RelatedRelationship] = Field(default_factory=list, description="Hybrid mode only.")
    evidence_sources: list[EvidenceSource] = Field(
        default_factory=list, description="Uploaded evidence files the returned hybrid results trace back to."
    )

    semantic_leg: SemanticLegInfo | None = Field(
        default=None, description="Status of the semantic leg. None in 'graph' mode."
    )
    graph_leg: GraphLegInfo | None = Field(
        default=None, description="Status, seeds and traversal stats of the graph leg. None in 'semantic' mode."
    )
    retrieval_metadata: RetrievalMetadata | None = Field(
        default=None,
        description="The full Phase 2.4 metadata (formula, weights, fusion counts, degraded flag). Hybrid mode only.",
    )

    result_count: int = Field(description="Number of results in the list that belongs to this mode.")
    degraded: bool = Field(
        description="True when a leg that was asked for could not run (e.g. no vector index), so results are "
        "not what the mode normally returns."
    )
    empty_reason: str | None = Field(
        default=None, description="Set only when there are no results; says which stage produced none."
    )


class RetrievalErrorDetail(BaseModel):
    """Shape of ``detail`` for every retrieval-specific error (documented in OpenAPI)."""

    code: str = Field(
        description=(
            "investigation_not_found | investigation_access_denied | retrieval_unavailable | "
            "vector_index_missing | vector_index_incompatible | vector_index_inconsistent | "
            "embedding_unavailable | embedding_failed | isolation_violation"
        )
    )
    message: str
    hint: str | None = None
    issues: list[dict] | None = None
    semantic: dict | None = None
    graph: dict | None = None


class RetrievalErrorBody(BaseModel):
    detail: RetrievalErrorDetail
    request_id: str | None = None


__all__ = [
    "RETRIEVAL_API_SCHEMA_VERSION", "RetrievalMode", "RetrievalSearchRequest", "RetrievalQueryInfo",
    "RetrievalSearchResponse", "RetrievalErrorDetail", "RetrievalErrorBody",
]
