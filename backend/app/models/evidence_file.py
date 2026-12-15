import uuid
from datetime import datetime

from sqlalchemy import JSON, CheckConstraint, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.db_types import UTCDateTime, utcnow
from app.models.constants import PARSE_STATUSES, sql_in


class EvidenceFile(Base):
    """Metadata about an uploaded raw evidence file. The raw file itself is
    stored on disk under UPLOAD_DIR; only metadata + path live in the DB.
    `sha256` + `uploaded_by_id` + `uploaded_at` form the chain-of-custody record."""
    __tablename__ = "evidence_files"
    __table_args__ = (
        CheckConstraint(sql_in("parse_status", PARSE_STATUSES), name="parse_status_valid"),
        CheckConstraint("size_bytes >= 0", name="size_bytes_nonnegative"),
        CheckConstraint("events_parsed_count >= 0", name="events_parsed_count_nonnegative"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    uploaded_by_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )

    original_filename: Mapped[str] = mapped_column(String(500), nullable=False)
    stored_path: Mapped[str] = mapped_column(String(1000), nullable=False)
    file_type: Mapped[str] = mapped_column(String(20), nullable=False)  # json/csv/txt/log
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # Client-declared MIME type at upload time (e.g. from the browser's file
    # picker). Informational + used for upload-time validation only - never
    # trusted as a determination of actual file safety, and never used to
    # decide how the file is served back (download always uses a fixed,
    # inert media type; see api/evidence.py).
    content_type: Mapped[str | None] = mapped_column(String(255), nullable=True)

    parse_status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    parse_error: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    events_parsed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)  # == records_accepted

    # Per-parser reporting (spec: "records processed / accepted / rejected").
    records_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_rejected: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    parse_warnings: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    parse_rejections: Mapped[list] = mapped_column(JSON, nullable=False, default=list)  # [{location, reason}, ...]
    parser_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    duplicate_of_evidence_id: Mapped[str | None] = mapped_column(String(36), nullable=True)

    uploaded_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)

    investigation = relationship("Investigation", back_populates="evidence_files")
    uploaded_by = relationship("User")
    events = relationship("ForensicEvent", back_populates="evidence_file", cascade="all", passive_deletes=True)
