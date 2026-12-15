import uuid
from datetime import datetime

from sqlalchemy import JSON, CheckConstraint, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.db_types import UTCDateTime, utcnow
from app.models.constants import INVESTIGATION_STATUSES, SEVERITIES, sql_in


class Investigation(Base):
    """
    A case an analyst is working. Every investigation is OWNED by exactly one
    user (`owner_id`); all evidence, events, entities and graph data hang off
    it, so ownership of the investigation is the authorization boundary.
    Risk level is derived from the max severity of associated events.
    """
    __tablename__ = "investigations"
    __table_args__ = (
        UniqueConstraint("owner_id", "case_id", name="uq_investigations_owner_id_case_id"),
        CheckConstraint(sql_in("status", INVESTIGATION_STATUSES), name="status_valid"),
        CheckConstraint(sql_in("risk_level", SEVERITIES), name="risk_level_valid"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    case_id: Mapped[str] = mapped_column(String(50), index=True, nullable=False)  # e.g. CASE-2026-A1B2C3
    case_name: Mapped[str] = mapped_column(String(255), nullable=False)
    host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    analyst: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(50), nullable=False, default="New")
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False, default="informational")
    description: Mapped[str | None] = mapped_column(String(2000), nullable=True)

    # Non-evidence investigation scoping & analyst context
    incident_start: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    incident_end: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    timezone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    investigation_question: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    tags: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)

    owner = relationship("User", back_populates="investigations")
    evidence_files = relationship(
        "EvidenceFile", back_populates="investigation", cascade="all", passive_deletes=True
    )
    events = relationship(
        "ForensicEvent", back_populates="investigation", cascade="all", passive_deletes=True
    )
    entities = relationship(
        "Entity", back_populates="investigation", cascade="all", passive_deletes=True
    )
    relationships = relationship(
        "Relationship", back_populates="investigation", cascade="all", passive_deletes=True
    )
