import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.db_types import UTCDateTime, utcnow
from app.models.constants import VECTOR_SOURCE_TYPES, sql_in


class VectorIndex(Base):
    """Persisted metadata for ONE investigation's FAISS index (one row per investigation).

    The FAISS binary lives on disk under VECTOR_INDEX_DIR/<investigation_id>/ and is
    referenced by `index_file`; `index_sha256` lets us detect a corrupt, truncated or
    swapped file before it is ever loaded. `revision` increases on every mutation and
    doubles as an optimistic-concurrency token. `next_vector_id` is a monotonic
    allocator for FAISS int64 ids - ids are never reused.
    """
    __tablename__ = "vector_indexes"
    __table_args__ = (
        CheckConstraint("embedding_dimension > 0", name="dimension_positive"),
        CheckConstraint("document_count >= 0", name="document_count_nonnegative"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    embedding_model: Mapped[str] = mapped_column(String(500), nullable=False)
    embedding_dimension: Mapped[int] = mapped_column(Integer, nullable=False)
    index_version: Mapped[int] = mapped_column(Integer, nullable=False)  # on-disk format/schema version
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_vector_id: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    document_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    index_file: Mapped[str] = mapped_column(String(255), nullable=False)  # file name inside the investigation dir
    index_sha256: Mapped[str] = mapped_column(String(64), nullable=False)

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)
    last_built_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)  # last full (re)build


class VectorIndexEntry(Base):
    """Maps one FAISS vector id to the real Phase 1 record it was built from.

    This table is the AUTHORITATIVE vector-position -> source-record mapping.
    `source_id` / `event_id` / `evidence_id` / `relationship_id` are deliberately NOT
    foreign keys: if a source record is later deleted the entry must survive so the
    index can report a `missing_source_record` inconsistency instead of the row
    silently vanishing.
    """
    __tablename__ = "vector_index_entries"
    __table_args__ = (
        UniqueConstraint("vector_index_id", "vector_id", name="uq_vector_index_entries_vector_id"),
        UniqueConstraint("vector_index_id", "document_id", name="uq_vector_index_entries_document_id"),
        CheckConstraint(sql_in("source_type", VECTOR_SOURCE_TYPES), name="source_type_valid"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    vector_index_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("vector_indexes.id", ondelete="CASCADE"), nullable=False, index=True
    )
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )

    vector_id: Mapped[int] = mapped_column(Integer, nullable=False)  # FAISS id
    document_id: Mapped[str] = mapped_column(String(36), nullable=False)  # VectorDocument.document_id (stable)

    source_type: Mapped[str] = mapped_column(String(30), nullable=False)
    source_id: Mapped[str] = mapped_column(String(36), nullable=False)
    event_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    relationship_id: Mapped[str | None] = mapped_column(String(36), nullable=True)

    evidence_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    text_sha256: Mapped[str] = mapped_column(String(64), nullable=False)  # change detection
    embedding_model: Mapped[str] = mapped_column(String(500), nullable=False)
    embedding_dimension: Mapped[int] = mapped_column(Integer, nullable=False)

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)
