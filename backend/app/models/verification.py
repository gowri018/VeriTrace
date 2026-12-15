import uuid
from datetime import datetime

from sqlalchemy import JSON, CheckConstraint, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.db_types import UTCDateTime, utcnow
from app.models.constants import VERIFICATION_STATUSES, sql_in


class VerificationClaim(Base):
    """Persisted formally checked claim with Z3 proof trace, provenance chain, and triage score (Phase 4)."""

    __tablename__ = "verification_claims"
    __table_args__ = (
        CheckConstraint(sql_in("verification_status", VERIFICATION_STATUSES), name="verification_status_valid"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    run_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("agent_runs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    finding_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=True, index=True
    )

    claim_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    predicate: Mapped[str] = mapped_column(String(255), nullable=False)
    object: Mapped[str] = mapped_column(String(500), nullable=False)
    claim_text: Mapped[str] = mapped_column(String(2000), nullable=False)

    timestamp_range: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    evidence_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    source_agent: Mapped[str] = mapped_column(String(100), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    verification_status: Mapped[str] = mapped_column(String(30), nullable=False, index=True)

    z3_result: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    evidence_chain: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    provenance: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    contradictions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    explanation: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    triage_risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    triage_breakdown: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)
