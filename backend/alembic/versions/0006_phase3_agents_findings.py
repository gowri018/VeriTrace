"""phase 3 multi-agent runs, agent traces, and findings

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-09
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: Union[str, None] = "0005"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "agent_runs",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("owner_id", sa.String(36), nullable=False),
        sa.Column("query", sa.String(2000), nullable=False),
        sa.Column("status", sa.String(40), nullable=False),
        sa.Column("llm_provider", sa.String(100), nullable=False),
        sa.Column("llm_model", sa.String(255), nullable=False),
        sa.Column("llm_mode", sa.String(30), nullable=False),
        sa.Column("state_snapshot", sa.JSON(), nullable=False),
        sa.Column("research_metrics", sa.JSON(), nullable=False),
        sa.Column("error", sa.String(2000), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('running', 'completed', 'insufficient_evidence', 'failed')",
            name=op.f("ck_agent_runs_agent_run_status_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"],
            name=op.f("fk_agent_runs_investigation_id_investigations"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"], ["users.id"],
            name=op.f("fk_agent_runs_owner_id_users"), ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_agent_runs")),
    )
    op.create_index(op.f("ix_agent_runs_investigation_id"), "agent_runs", ["investigation_id"])
    op.create_index(op.f("ix_agent_runs_owner_id"), "agent_runs", ["owner_id"])

    op.create_table(
        "agent_traces",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("run_id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("agent_name", sa.String(100), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("start_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("end_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("input_payload", sa.JSON(), nullable=False),
        sa.Column("tools_used", sa.JSON(), nullable=False),
        sa.Column("retrieved_evidence_ids", sa.JSON(), nullable=False),
        sa.Column("output_payload", sa.JSON(), nullable=False),
        sa.Column("errors", sa.JSON(), nullable=False),
        sa.CheckConstraint(
            "status IN ('completed', 'skipped', 'failed')",
            name=op.f("ck_agent_traces_agent_trace_status_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["run_id"], ["agent_runs.id"],
            name=op.f("fk_agent_traces_run_id_agent_runs"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"],
            name=op.f("fk_agent_traces_investigation_id_investigations"), ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_agent_traces")),
    )
    op.create_index(op.f("ix_agent_traces_run_id"), "agent_traces", ["run_id"])
    op.create_index(op.f("ix_agent_traces_investigation_id"), "agent_traces", ["investigation_id"])
    op.create_index(op.f("ix_agent_traces_agent_name"), "agent_traces", ["agent_name"])

    op.create_table(
        "findings",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("run_id", sa.String(36), nullable=True),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("description", sa.String(4000), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("claim_type", sa.String(20), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("evidence_ids", sa.JSON(), nullable=False),
        sa.Column("entity_ids", sa.JSON(), nullable=False),
        sa.Column("relationship_ids", sa.JSON(), nullable=False),
        sa.Column("mitre_techniques", sa.JSON(), nullable=False),
        sa.Column("source_agents", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'informational')",
            name=op.f("ck_findings_finding_severity_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('HYPOTHESIS', 'SUPPORTED', 'REQUIRES_REVIEW')",
            name=op.f("ck_findings_finding_status_valid"),
        ),
        sa.CheckConstraint(
            "claim_type IN ('OBSERVATION', 'HYPOTHESIS', 'FINDING')",
            name=op.f("ck_findings_finding_claim_type_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"],
            name=op.f("fk_findings_investigation_id_investigations"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["run_id"], ["agent_runs.id"],
            name=op.f("fk_findings_run_id_agent_runs"), ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_findings")),
    )
    op.create_index(op.f("ix_findings_investigation_id"), "findings", ["investigation_id"])
    op.create_index(op.f("ix_findings_run_id"), "findings", ["run_id"])
    op.create_index(op.f("ix_findings_severity"), "findings", ["severity"])
    op.create_index(op.f("ix_findings_status"), "findings", ["status"])


def downgrade() -> None:
    op.drop_table("findings")
    op.drop_table("agent_traces")
    op.drop_table("agent_runs")
