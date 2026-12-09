"""
Semantic retrieval request / response models (Phase 2.3).

``SemanticQuery`` is what a client supplies (the investigation comes from the URL);
``SemanticSearchRequest`` adds the investigation id and is what the retrieval service takes.
Validation happens here, once, so the service never sees an unusable query.

Filter semantics (all applied BEFORE ranking, inside the investigation's own index):
  * ``start_time`` / ``end_time``: inclusive bounds on the event timestamp (UTC; naive == UTC).
    Records with no timestamp can never satisfy a time bound and are excluded when one is set.
  * ``severity``: any-of. ``event_type`` / ``host`` / ``user``: case-insensitive EXACT match.
  * ``source_type``: any-of ``forensic_event`` / ``relationship``.
  * A relationship document has no attributes of its own; event-level filters (time, severity,
    event_type, host, user) are evaluated on the EVENT THAT EVIDENCES it.
"""
import unicodedata
import uuid
from datetime import datetime, timezone
from typing import Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator, model_validator

from app.models.constants import SEVERITIES
from app.schemas.vector_document import VectorSourceType

# Hard limits (reasonable maxima; also keep one request from asking for a huge result set).
MAX_QUERY_CHARS = 2000
DEFAULT_TOP_K = 10
MAX_TOP_K = 50
MAX_FILTER_VALUE_CHARS = 255

Severity = Literal["critical", "high", "medium", "low", "informational"]
assert get_args(Severity) == SEVERITIES, "Severity literal must match app.models.constants.SEVERITIES"

EmptyReason = Literal["index_empty", "no_documents_match_filters", "no_results_above_min_score"]


def _to_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class SemanticQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(description="Natural-language or log-like text to search for.")
    top_k: StrictInt = Field(default=DEFAULT_TOP_K, ge=1, le=MAX_TOP_K)
    min_score: float | None = Field(
        default=None, ge=0.0, le=1.0,
        description="Minimum cosine similarity. Omit to use the server's configured RETRIEVAL_MIN_SCORE.",
    )

    start_time: datetime | None = None
    end_time: datetime | None = None
    severity: list[Severity] | None = Field(default=None, min_length=1, max_length=len(SEVERITIES))
    event_type: str | None = Field(default=None, max_length=MAX_FILTER_VALUE_CHARS)
    host: str | None = Field(default=None, max_length=MAX_FILTER_VALUE_CHARS)
    user: str | None = Field(default=None, max_length=MAX_FILTER_VALUE_CHARS)
    source_type: list[VectorSourceType] | None = Field(default=None, min_length=1, max_length=2)

    @field_validator("query")
    @classmethod
    def _validate_query(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("query must not be empty or whitespace-only")
        if len(value) > MAX_QUERY_CHARS:
            raise ValueError(f"query must be at most {MAX_QUERY_CHARS} characters")
        for ch in value:
            if unicodedata.category(ch) == "Cc" and ch not in "\n\r\t":
                raise ValueError("query must not contain control characters")
        return value

    @field_validator("event_type", "host", "user")
    @classmethod
    def _validate_filter_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("filter value must not be empty or whitespace-only (omit the filter instead)")
        if any(unicodedata.category(ch) == "Cc" for ch in value):
            raise ValueError("filter value must not contain control characters")
        return value

    @field_validator("severity", "source_type")
    @classmethod
    def _dedupe(cls, value: list[str] | None) -> list[str] | None:
        return None if value is None else list(dict.fromkeys(value))

    @field_validator("start_time", "end_time")
    @classmethod
    def _normalise_time(cls, value: datetime | None) -> datetime | None:
        return _to_utc(value)

    @model_validator(mode="after")
    def _check_range(self) -> "SemanticQuery":
        if self.start_time and self.end_time and self.start_time > self.end_time:
            raise ValueError("start_time must not be after end_time")
        return self

    @property
    def has_event_filters(self) -> bool:
        return any(
            v is not None for v in (self.start_time, self.end_time, self.severity, self.event_type, self.host, self.user)
        )

    @property
    def has_filters(self) -> bool:
        return self.has_event_filters or self.source_type is not None


class SemanticSearchRequest(SemanticQuery):
    investigation_id: str

    @field_validator("investigation_id")
    @classmethod
    def _validate_investigation_id(cls, value: str) -> str:
        try:
            return str(uuid.UUID(value))
        except (ValueError, AttributeError, TypeError) as exc:
            raise ValueError("investigation_id must be a UUID") from exc


# --------------------------------------------------------------------------- #
# Response
# --------------------------------------------------------------------------- #
class AppliedFilters(BaseModel):
    start_time: datetime | None = None
    end_time: datetime | None = None
    severity: list[str] | None = None
    event_type: str | None = None
    host: str | None = None
    user: str | None = None
    source_type: list[str] | None = None


class ResultProvenance(BaseModel):
    """Result -> vector document -> Phase 1 source -> evidence -> original artifact.

    Every value is read from persisted records at query time; nothing here is generated."""

    investigation_id: str
    # vector document
    vector_document_id: str
    vector_id: int
    index_revision: int
    embedding_model: str
    text_sha256: str
    # Phase 1 source
    source_type: str
    source_id: str
    event_id: str | None
    relationship_id: str | None
    source_file: str | None
    raw_event_id: str | None
    # evidence -> original artifact
    evidence_id: str
    evidence_sha256: str
    evidence_filename: str
    evidence_download_path: str


class SemanticSearchResult(BaseModel):
    rank: int
    source_id: str
    source_type: str
    event_id: str | None
    evidence_id: str
    similarity_score: float = Field(description="Cosine similarity between query and document embeddings.")
    content: str = Field(description="The exact text that was embedded and indexed for this document.")
    timestamp: datetime | None
    # Persisted attributes of the event (for relationship documents: the evidencing event).
    severity: str | None
    event_type: str | None
    host: str | None
    user: str | None
    provenance: ResultProvenance
    investigation_id: str


class SemanticSearchResponse(BaseModel):
    investigation_id: str
    query: str
    top_k: int
    min_score: float = Field(description="The similarity cut-off that was actually applied (never relaxed).")
    filters: AppliedFilters
    embedding_model: str
    index_revision: int
    index_document_count: int
    candidates_considered: int = Field(description="Vectors eligible for ranking after filters were applied.")
    result_count: int
    results: list[SemanticSearchResult]
    empty_reason: EmptyReason | None = Field(
        default=None, description="Set only when results is empty; says which stage produced no hits."
    )
