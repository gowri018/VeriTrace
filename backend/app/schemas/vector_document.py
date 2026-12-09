"""
Canonical vector document (Phase 2.1).

A ``VectorDocument`` is the unit that will later be stored in a vector index.
It carries the embedding text plus the provenance needed to walk back:

    VectorDocument -> Phase 1 record (event / relationship)
                   -> EvidenceFile (upload, SHA-256)
                   -> original forensic artifact (source_file / raw_event_id)

It deliberately does NOT copy the raw event payload (``ForensicEvent.raw_event``);
only the short identifiers needed to find it again.

Naming note: ``event_id`` here is the primary key of the Phase 1 ``ForensicEvent``
row. The source system's own event id (``ForensicEvent.event_id``) is only part of
the embedding text.
"""
import hashlib
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.db_types import utcnow

# Fixed namespace so document ids are reproducible across processes / re-runs.
_DOCUMENT_ID_NAMESPACE = uuid.UUID("6f1d1c0e-7a52-4f0b-9a3c-5e2d8b9c4a11")

SOURCE_TYPE_EVENT = "forensic_event"
SOURCE_TYPE_RELATIONSHIP = "relationship"
VectorSourceType = Literal["forensic_event", "relationship"]


def make_document_id(investigation_id: str, source_type: str, source_id: str) -> str:
    """Deterministic id: the same Phase 1 record always maps to the same document id,
    so re-embedding is an upsert, never a duplicate."""
    return str(uuid.uuid5(_DOCUMENT_ID_NAMESPACE, f"{investigation_id}|{source_type}|{source_id}"))


def hash_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class VectorDocument(BaseModel):
    model_config = ConfigDict(frozen=True)

    document_id: str
    investigation_id: str

    # What Phase 1 record this document represents.
    source_type: VectorSourceType
    source_id: str

    # Typed references into Phase 1 (only those applicable to the source type).
    event_id: str | None = None          # ForensicEvent.id
    evidence_id: str | None = None       # EvidenceFile.id
    entity_id: str | None = None         # Entity.id (reserved; see related_entity_ids)
    relationship_id: str | None = None   # Relationship.id
    related_entity_ids: list[str] = Field(default_factory=list)

    # Link to the original artifact (small identifiers only - no raw payload).
    evidence_sha256: str
    source_file: str | None = None
    raw_event_id: str | None = None

    # Content.
    text: str
    text_sha256: str
    event_timestamp: datetime | None = None

    # Embedding state (all unset until embedded).
    embedding_model: str | None = None
    embedding_dimension: int | None = None
    embedding: list[float] | None = None
    embedded_at: datetime | None = None

    created_at: datetime = Field(default_factory=utcnow)

    @model_validator(mode="after")
    def _check_integrity(self) -> "VectorDocument":
        if not self.text.strip():
            raise ValueError("VectorDocument.text must not be empty")
        if self.text_sha256 != hash_text(self.text):
            raise ValueError("text_sha256 does not match text")
        if not (self.investigation_id and self.source_id and self.evidence_id and self.evidence_sha256):
            raise ValueError("VectorDocument requires investigation_id, source_id, evidence_id and evidence_sha256")
        if self.document_id != make_document_id(self.investigation_id, self.source_type, self.source_id):
            raise ValueError("document_id is not the deterministic id for this record")

        if self.source_type == SOURCE_TYPE_EVENT:
            if self.event_id != self.source_id:
                raise ValueError("forensic_event documents must have event_id == source_id")
        elif self.source_type == SOURCE_TYPE_RELATIONSHIP:
            if self.relationship_id != self.source_id:
                raise ValueError("relationship documents must have relationship_id == source_id")
            if not self.event_id:
                raise ValueError("relationship documents must reference the evidencing event (event_id)")

        model_fields = (self.embedding_model, self.embedding_dimension, self.embedding, self.embedded_at)
        if any(v is not None for v in model_fields):
            if any(v is None for v in model_fields):
                raise ValueError("embedding, embedding_model, embedding_dimension, embedded_at must be set together")
            if len(self.embedding) != self.embedding_dimension:  # type: ignore[arg-type]
                raise ValueError("embedding length does not match embedding_dimension")
        return self

    @property
    def is_embedded(self) -> bool:
        return self.embedding is not None

    def with_embedding(self, vector: list[float], model_id: str) -> "VectorDocument":
        """Return a copy carrying the embedding and the model that produced it."""
        data = self.model_dump()
        data.update(
            embedding=list(vector),
            embedding_model=model_id,
            embedding_dimension=len(vector),
            embedded_at=utcnow(),
        )
        return VectorDocument(**data)
