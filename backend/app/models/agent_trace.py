import uuid
from datetime import datetime

from sqlalchemy import JSON, CheckConstraint, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.db_types import UTCDateTime, utcnow
from app.models.constants import AGENT_RUN_STATUSES, AGENT_TRACE_STATUSES, sql_in


class AgentRun(Base):
    """Persisted multi-agent orchestration run with full state snapshot and research metrics."""

    __tablename__ = "agent_runs"
    __table_args__ = (
        CheckConstraint(sql_in("status", AGENT_RUN_STATUSES), name="agent_run_status_valid"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    owner_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )

    query: Mapped[str] = mapped_column(String(2000), nullable=False)
    status: Mapped[str] = mapped_column(String(40), nullable=False, default="running")

    llm_provider: Mapped[str] = mapped_column(String(100), nullable=False, default="deterministic")
    llm_model: Mapped[str] = mapped_column(String(255), nullable=False, default="deterministic-rule-synthesizer")
    llm_mode: Mapped[str] = mapped_column(String(30), nullable=False, default="deterministic")

    state_snapshot: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    research_metrics: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    error: Mapped[str | None] = mapped_column(String(2000), nullable=True)

    started_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class AgentTrace(Base):
    """Per-agent execution trace for reproducibility and research evaluation."""

    __tablename__ = "agent_traces"
    __table_args__ = (
        CheckConstraint(sql_in("status", AGENT_TRACE_STATUSES), name="agent_trace_status_valid"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agent_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )

    agent_name: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="completed")
    start_time: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utcnow)
    end_time: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    input_payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    tools_used: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    retrieved_evidence_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    output_payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    errors: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
