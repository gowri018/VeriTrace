"""
Graph + hybrid GraphRAG retrieval models (Phase 2.4).

Three groups:

1. Requests            ``HybridQuery`` (client) / ``HybridRetrievalRequest`` (service),
                       ``GraphRetrievalRequest`` (graph leg on its own).
2. Graph results       ``GraphResult`` = one traversal hit, traceable to its evidence.
3. Hybrid results      ``HybridResult`` = one fused, deduplicated, ranked record, and the
                       ``StructuredForensicContext`` that is the HANDOFF BOUNDARY to Phase 3.

Nothing here is generated prose. Every string is either a persisted value or a deterministic
template over persisted values (``RetrievalReason.detail``). The context deliberately contains NO
natural-language answer.

Identity
--------
A retrieved *record* is identified by ``(source_type, source_id)`` - the same identity a vector
document has (``forensic_event`` + ForensicEvent.id, or ``relationship`` + Relationship.id).
That is what fusion and deduplication key on.

Scores
------
``semantic_score``, ``graph_score`` and ``metadata_relevance`` are NORMALISED RANKING SIGNALS in
[0, 1]; ``hybrid_score`` is their weighted sum (weights sum to 1). None of them is a probability
or a confidence. The exact formulas are in ``app/services/retrieval/scoring.py`` and are echoed in
``RetrievalMetadata.hybrid.formula``.
"""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.constants import SEVERITIES
from app.schemas.semantic_search import (
    AppliedFilters,
    SemanticQuery,
    SemanticSearchResult,
    _to_utc,
)
from app.schemas.vector_document import SOURCE_TYPE_EVENT, SOURCE_TYPE_RELATIONSHIP, VectorSourceType

SCHEMA_VERSION = "veritrace.forensic_context.v1"

# A traversal never goes deeper than this, whatever the caller or the settings ask for.
MAX_GRAPH_DEPTH_HARD_LIMIT = 4

RetrievalSource = Literal["semantic", "graph"]
ComponentStatus = Literal["ok", "empty", "unavailable"]
MatchMethod = Literal["exact", "case_insensitive", "process_stem", "explicit"]
PathDirection = Literal["forward", "reverse"]
GraphResultType = Literal["entity_event", "relationship"]


# --------------------------------------------------------------------------- #
# Small references (shared by graph and hybrid results)
# --------------------------------------------------------------------------- #
class EntityRef(BaseModel):
    id: str
    entity_type: str
    name: str


class EventRef(BaseModel):
    """The Phase 1 ForensicEvent a result is evidenced by (attributes as persisted)."""

    id: str
    timestamp: datetime | None
    event_type: str | None
    host: str | None
    user: str | None
    severity: str | None = Field(description="Phase 1 rule-based triage severity (a heuristic, not ground truth).")
    source_file: str | None
    raw_event_id: str | None
    evidence_id: str


class EvidenceRef(BaseModel):
    """The uploaded evidence file (chain of custody) the event was parsed from."""

    id: str
    sha256: str
    original_filename: str
    download_path: str


class RelationshipRef(BaseModel):
    id: str
    relationship_type: str
    source_entity_id: str
    target_entity_id: str
    source_event_id: str | None


class PathStep(BaseModel):
    """One traversed relationship. ``direction`` says whether the walk went WITH the stored edge
    (``forward``: from_entity is the relationship's source) or AGAINST it (``reverse``)."""

    from_entity: EntityRef
    relationship: RelationshipRef
    to_entity: EntityRef
    direction: PathDirection


# --------------------------------------------------------------------------- #
# Query entity resolution
# --------------------------------------------------------------------------- #
class QueryEntityMatch(BaseModel):
    """A concrete entity found in the query that EXISTS in this investigation's graph."""

    entity: EntityRef
    matched_text: str = Field(description="The query text that matched.")
    match_method: MatchMethod
    match_quality: float = Field(ge=0.0, le=1.0, description="Fixed, documented constant per match method.")


class UnresolvedQueryEntity(BaseModel):
    """Something in the query that LOOKS like an IP / hash / domain but is not in this graph.

    Reported for transparency only. It is never turned into a node, and it never feeds retrieval."""

    text: str
    detected_kind: Literal["ip", "hash", "domain"]


# --------------------------------------------------------------------------- #
# Requests
# --------------------------------------------------------------------------- #
class GraphFilters(AppliedFilters):
    """Event-level filters for graph retrieval. Same semantics as semantic search: they apply to
    the EVENT THAT EVIDENCES a result, and a record with no evidencing event cannot satisfy them."""

    @field_validator("severity")
    @classmethod
    def _check_severity(cls, value):
        if value is None:
            return None
        bad = [v for v in value if v not in SEVERITIES]
        if bad:
            raise ValueError(f"unknown severity value(s): {bad}")
        return list(dict.fromkeys(value))

    @field_validator("start_time", "end_time")
    @classmethod
    def _utc(cls, value):
        return _to_utc(value)

    @model_validator(mode="after")
    def _range(self):
        if self.start_time and self.end_time and self.start_time > self.end_time:
            raise ValueError("start_time must not be after end_time")
        return self

    @property
    def has_event_filters(self) -> bool:
        return any(
            v is not None for v in (self.start_time, self.end_time, self.severity, self.event_type, self.host, self.user)
        )


class GraphRetrievalRequest(BaseModel):
    """Graph leg on its own. Seeds come from entities resolved in ``query`` and/or explicit
    ``seed_entity_ids`` (which must belong to the investigation; foreign ids are rejected)."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: str
    query: str | None = None
    seed_entity_ids: list[str] = Field(default_factory=list, max_length=50)
    max_depth: int | None = Field(default=None, ge=1, le=MAX_GRAPH_DEPTH_HARD_LIMIT)
    max_results: int | None = Field(default=None, ge=1, le=1000)
    filters: GraphFilters = Field(default_factory=GraphFilters)

    @model_validator(mode="after")
    def _needs_a_seed_source(self):
        if not (self.query and self.query.strip()) and not self.seed_entity_ids:
            raise ValueError("provide a query and/or seed_entity_ids")
        return self


class HybridQuery(SemanticQuery):
    """What a client supplies (the investigation comes from the URL). Inherits the semantic query
    and its validation: ``query``, ``top_k`` (final result count), ``min_score`` (semantic cut-off),
    the event filters, and ``source_type`` (which kinds of record may be returned, for BOTH legs).
    """

    graph_max_depth: int | None = Field(
        default=None, ge=1, le=MAX_GRAPH_DEPTH_HARD_LIMIT,
        description="Relationships to follow from a matched entity. Omit for the server's GRAPH_MAX_DEPTH.",
    )


class HybridRetrievalRequest(HybridQuery):
    investigation_id: str

    @field_validator("investigation_id")
    @classmethod
    def _validate_investigation_id(cls, value: str) -> str:
        import uuid

        try:
            return str(uuid.UUID(value))
        except (ValueError, AttributeError, TypeError) as exc:
            raise ValueError("investigation_id must be a UUID") from exc


# --------------------------------------------------------------------------- #
# Graph results
# --------------------------------------------------------------------------- #
class GraphScoreComponents(BaseModel):
    """path_score = match_quality * proximity * relationship_weight   (each in [0, 1])."""

    match_quality: float
    proximity: float = Field(description="1 / (1 + path_length)")
    relationship_weight: float
    path_score: float


class GraphResult(BaseModel):
    """One traversal hit: a record reached from ONE query-matched entity by ONE path.

    ``result_type``:
      * ``entity_event``  - an event that directly references the matched entity (path_length 0,
                            ``relationship`` / ``connected_entity`` are None).
      * ``relationship``  - a relationship on the path (path_length >= 1) together with the event
                            that evidences it. ``entity`` is the endpoint nearer the seed and
                            ``connected_entity`` the far one.
    Every graph result carries its event AND evidence: results that cannot be traced back to an
    uploaded artifact are never returned.
    """

    result_id: str
    result_type: GraphResultType
    investigation_id: str
    source_type: VectorSourceType
    source_id: str = Field(description="Event id (entity_event) or relationship id (relationship).")

    seed_entity: EntityRef = Field(description="The query-matched entity the traversal started from.")
    query_match: QueryEntityMatch
    entity: EntityRef
    relationship: RelationshipRef | None = None
    connected_entity: EntityRef | None = None
    event: EventRef
    evidence: EvidenceRef
    path: list[PathStep]
    path_length: int = Field(ge=0)

    graph_score: float = Field(description="path_score for THIS path (the multi-seed bonus is applied at fusion).")
    score_components: GraphScoreComponents
    content: str = Field(description="Deterministic text for the record (same function as the vector text).")


class GraphTraversalStats(BaseModel):
    max_depth: int
    depth_reached: int
    seeds_used: int
    entities_visited: int
    relationships_examined: int
    graph_entity_count: int
    untraceable_relationships_skipped: int = Field(
        description="Relationships whose evidencing event / evidence file is missing; never returned."
    )
    foreign_references_skipped: int = Field(
        description="Records that pointed outside the investigation; never followed or returned."
    )
    rejected_seed_entity_ids: list[str] = Field(default_factory=list)
    truncated: bool = False
    truncation_reasons: list[str] = Field(default_factory=list)


class GraphRetrievalResponse(BaseModel):
    investigation_id: str
    status: ComponentStatus
    reason: str | None = Field(
        default=None,
        description="Set when status != ok: investigation_graph_empty | no_query_entities_resolved | "
        "no_graph_results_after_traversal_and_filters.",
    )
    seeds: list[QueryEntityMatch]
    unresolved_query_entities: list[UnresolvedQueryEntity]
    results: list[GraphResult]
    stats: GraphTraversalStats


# --------------------------------------------------------------------------- #
# Hybrid results
# --------------------------------------------------------------------------- #
class RetrievalReason(BaseModel):
    """WHY a record was retrieved: a deterministic template over persisted values."""

    kind: Literal[
        "semantic_similarity", "graph_direct_entity", "graph_path", "multiple_query_entities", "event_severity"
    ]
    detail: str


class SemanticSignal(BaseModel):
    similarity_score: float = Field(description="Raw cosine similarity from the vector index.")
    vector_document_id: str
    vector_id: int
    index_revision: int
    embedding_model: str
    text_sha256: str


class GraphSignal(BaseModel):
    graph_score: float = Field(description="Fused graph score: best path_score + multi-seed bonus, capped at 1.")
    best_path_score: float
    path_length: int
    seed_entity: EntityRef
    entity: EntityRef
    relationship: RelationshipRef | None
    connected_entity: EntityRef | None
    path: list[PathStep]
    score_components: GraphScoreComponents
    distinct_seed_count: int
    seed_entity_ids: list[str]
    alternative_path_count: int = Field(description="Other graph paths to this same record that were folded in.")


class ScoreBreakdown(BaseModel):
    """hybrid_score = w_s*semantic_score + w_g*graph_score + metadata_relevance. A RANKING SCORE, not a probability."""

    semantic_score: float = Field(description="max(0, min(1, cosine)); 0 when the semantic leg did not return the record.")
    graph_score: float
    metadata_relevance: float = Field(description="w_m * severity_factor(Phase 1 severity)")
    hybrid_score: float
    semantic_weight: float
    graph_weight: float
    metadata_weight: float


class HybridProvenance(BaseModel):
    """result -> Phase 1 record -> evidence file -> original artifact (all persisted identifiers)."""

    investigation_id: str
    source_type: VectorSourceType
    source_id: str
    event_id: str
    relationship_id: str | None
    source_file: str | None
    raw_event_id: str | None
    evidence_id: str
    evidence_sha256: str
    evidence_filename: str
    evidence_download_path: str
    vector_document_id: str | None = None
    graph_path_entity_ids: list[str] = Field(default_factory=list)
    graph_path_relationship_ids: list[str] = Field(default_factory=list)


class HybridResult(BaseModel):
    rank: int
    result_id: str
    investigation_id: str
    source_type: VectorSourceType
    source_id: str
    retrieval_sources: list[RetrievalSource] = Field(description="Which legs returned this record (after dedup).")
    reasons: list[RetrievalReason]
    content: str
    event: EventRef
    evidence: EvidenceRef
    semantic: SemanticSignal | None
    graph: GraphSignal | None
    scores: ScoreBreakdown
    provenance: HybridProvenance


# --------------------------------------------------------------------------- #
# Related records (derived from the returned hybrid results; each appears once)
# --------------------------------------------------------------------------- #
class RelatedEntity(BaseModel):
    id: str
    entity_type: str
    name: str
    first_seen: datetime | None
    last_seen: datetime | None
    roles: list[Literal["seed", "path", "connected", "relationship_endpoint"]]
    min_path_length: int | None = Field(description="Fewest hops from a seed entity (0 = a seed); None if never on a graph path.")
    result_ids: list[str]


class RelatedEvent(BaseModel):
    """Persisted event attributes (no raw payload). ``raw_event`` stays in Phase 1; use ``evidence_id``."""

    id: str
    timestamp: datetime | None
    event_type: str | None
    host: str | None
    user: str | None
    process_name: str | None
    parent_process: str | None
    command_line: str | None
    file_path: str | None
    source_ip: str | None
    destination_ip: str | None
    severity: str
    risk_score: int
    matched_rules: list[str]
    source_file: str | None
    raw_event_id: str | None
    evidence_id: str | None
    result_ids: list[str]


class RelatedRelationship(BaseModel):
    id: str
    relationship_type: str
    source_entity: EntityRef
    target_entity: EntityRef
    source_event_id: str | None
    result_ids: list[str]


class EvidenceSource(BaseModel):
    """An uploaded evidence file that the returned results trace back to."""

    id: str
    sha256: str
    original_filename: str
    file_type: str
    size_bytes: int
    download_path: str
    event_ids: list[str]
    result_ids: list[str]


# --------------------------------------------------------------------------- #
# Metadata
# --------------------------------------------------------------------------- #
class HybridScoringInfo(BaseModel):
    formula: str
    semantic_weight: float
    graph_weight: float
    metadata_weight: float
    hybrid_score_range: tuple[float, float]
    note: str


class SemanticLegInfo(BaseModel):
    status: ComponentStatus
    reason: str | None = None
    message: str | None = None
    embedding_model: str | None = None
    index_revision: int | None = None
    min_score: float | None = None
    candidate_pool: int
    result_count: int = 0


class GraphLegInfo(BaseModel):
    status: ComponentStatus
    reason: str | None = None
    stats: GraphTraversalStats | None = None
    seeds: list[QueryEntityMatch] = Field(default_factory=list)
    unresolved_query_entities: list[UnresolvedQueryEntity] = Field(default_factory=list)
    result_count: int = 0


class FusionInfo(BaseModel):
    semantic_candidates: int
    graph_candidates: int
    merged_candidates: int = Field(description="Distinct records after merging both legs.")
    duplicates_removed: int = Field(description="semantic + graph candidates - merged candidates.")
    found_by_both: int
    returned: int


class RetrievalMetadata(BaseModel):
    schema_version: str = SCHEMA_VERSION
    hybrid: HybridScoringInfo
    semantic: SemanticLegInfo
    graph: GraphLegInfo
    fusion: FusionInfo
    filters: AppliedFilters
    empty_reason: str | None = Field(
        default=None, description="Set only when hybrid_results is empty; says why."
    )
    degraded: bool = Field(description="True if either leg was unavailable, so results are not hybrid in the full sense.")


class InvestigationInfo(BaseModel):
    id: str
    case_id: str
    case_name: str
    status: str
    risk_level: str


class QueryInfo(BaseModel):
    text: str
    top_k: int
    min_score: float
    graph_max_depth: int
    filters: AppliedFilters


class StructuredForensicContext(BaseModel):
    """HANDOFF BOUNDARY to Phase 3. Retrieval output only - no generated answer.

    Deterministic: the same investigation data, query and configuration produce an identical
    context (it carries no timestamps or random ids).
    """

    schema_version: str = SCHEMA_VERSION
    query: QueryInfo
    investigation: InvestigationInfo
    semantic_results: list[SemanticSearchResult]
    graph_results: list[GraphResult]
    hybrid_results: list[HybridResult]
    related_entities: list[RelatedEntity]
    related_events: list[RelatedEvent]
    related_relationships: list[RelatedRelationship]
    evidence_sources: list[EvidenceSource]
    retrieval_metadata: RetrievalMetadata


__all__ = [
    "SCHEMA_VERSION", "MAX_GRAPH_DEPTH_HARD_LIMIT", "SOURCE_TYPE_EVENT", "SOURCE_TYPE_RELATIONSHIP",
    "EntityRef", "EventRef", "EvidenceRef", "RelationshipRef", "PathStep",
    "QueryEntityMatch", "UnresolvedQueryEntity",
    "GraphFilters", "GraphRetrievalRequest", "HybridQuery", "HybridRetrievalRequest",
    "GraphScoreComponents", "GraphResult", "GraphTraversalStats", "GraphRetrievalResponse",
    "RetrievalReason", "SemanticSignal", "GraphSignal", "ScoreBreakdown", "HybridProvenance", "HybridResult",
    "RelatedEntity", "RelatedEvent", "RelatedRelationship", "EvidenceSource",
    "HybridScoringInfo", "SemanticLegInfo", "GraphLegInfo", "FusionInfo", "RetrievalMetadata",
    "InvestigationInfo", "QueryInfo", "StructuredForensicContext",
]
