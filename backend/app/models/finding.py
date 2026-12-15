import uuid
from datetime import datetime

from sqlalchemy import JSON, CheckConstraint, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.db_types import UTCDateTime, utcnow
from app.models.constants import ANALYST_DISPOSITIONS, CLAIM_TYPES, FINDING_STATUSES, SEVERITIES, sql_in


class Finding(Base):
    """Evidence-backed forensic finding, observation, or threat hypothesis (Phase 3 & 4)."""

    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(sql_in("severity", SEVERITIES), name="finding_severity_valid"),
        CheckConstraint(sql_in("status", FINDING_STATUSES), name="finding_status_valid"),
        CheckConstraint(sql_in("claim_type", CLAIM_TYPES), name="finding_claim_type_valid"),
        CheckConstraint(sql_in("analyst_disposition", ANALYST_DISPOSITIONS), name="finding_analyst_disposition_valid"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    run_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("agent_runs.id", ondelete="SET NULL"), nullable=True, index=True
    )

    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(String(4000), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="informational", index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    claim_type: Mapped[str] = mapped_column(String(20), nullable=False, default="FINDING")
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="HYPOTHESIS", index=True)

    evidence_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    entity_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    relationship_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    mitre_techniques: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    source_agents: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    # Phase 4 verification, explainability, and Forensic Triage Risk Score
    verification_status: Mapped[str | None] = mapped_column(String(30), nullable=True, index=True)
    triage_risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    triage_breakdown: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    explanation: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    # Human-in-the-loop analyst review & disposition
    analyst_disposition: Mapped[str] = mapped_column(String(30), nullable=False, default="UNREVIEWED", index=True)
    analyst_notes: Mapped[str | None] = mapped_column(String(4000), nullable=True)
    corrected_severity: Mapped[str | None] = mapped_column(String(20), nullable=True)
    reviewed_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)
