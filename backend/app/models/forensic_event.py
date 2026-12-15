import uuid
from datetime import datetime

from sqlalchemy import JSON, CheckConstraint, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.db_types import UTCDateTime, utcnow
from app.models.constants import SEVERITIES, TRIAGE_VERIFICATION_STATUSES, sql_in


class ForensicEvent(Base):
    """
    A single NORMALIZED forensic event. Provenance is preserved via
    `evidence_file_id` (which upload it came from), `source_file`,
    `raw_event_id` and `raw_event` (the original, unmodified record).
    """
    __tablename__ = "forensic_events"
    __table_args__ = (
        Index("ix_forensic_events_investigation_id_timestamp", "investigation_id", "timestamp"),
        CheckConstraint(sql_in("severity", SEVERITIES), name="severity_valid"),
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="risk_score_range"),
        CheckConstraint(sql_in("triage_verified", TRIAGE_VERIFICATION_STATUSES), name="triage_verified_valid"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_file_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("evidence_files.id", ondelete="CASCADE"), nullable=True, index=True
    )

    timestamp: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True, index=True)
    event_type: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    host: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    user: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(20), nullable=True)
    process_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    parent_process: Mapped[str | None] = mapped_column(String(255), nullable=True)
    command_line: Mapped[str | None] = mapped_column(String(4000), nullable=True)
    file_path: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    hashes: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    event_id: Mapped[str | None] = mapped_column(String(255), nullable=True)   # source system's own event ID
    provider: Mapped[str | None] = mapped_column(String(255), nullable=True)
    log_source: Mapped[str | None] = mapped_column(String(255), nullable=True)

    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="informational", index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    triage_reasons: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    matched_rules: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    rule_version: Mapped[str | None] = mapped_column(String(20), nullable=True)
    triage_verified: Mapped[str] = mapped_column(String(30), nullable=False, default="UNREVIEWED")
    triage_verified_note: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    triage_verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    raw_event_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_file: Mapped[str | None] = mapped_column(String(500), nullable=True)
    raw_event: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)

    investigation = relationship("Investigation", back_populates="events")
    evidence_file = relationship("EvidenceFile", back_populates="events")
