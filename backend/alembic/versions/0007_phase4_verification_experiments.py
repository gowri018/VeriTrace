"""phase 4 formal verification claims, triage/explanation fields, and experiment runs

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-09
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: Union[str, None] = "0006"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.add_column(sa.Column("verification_status", sa.String(30), nullable=True))
        batch_op.add_column(sa.Column("triage_risk_score", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("triage_breakdown", sa.JSON(), nullable=False, server_default="{}"))
        batch_op.add_column(sa.Column("explanation", sa.JSON(), nullable=False, server_default="{}"))
        batch_op.create_index(op.f("ix_findings_verification_status"), ["verification_status"], unique=False)

    op.create_table(
        "verification_claims",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("run_id", sa.String(36), nullable=True),
        sa.Column("finding_id", sa.String(36), nullable=True),
        sa.Column("claim_id", sa.String(64), nullable=False),
        sa.Column("subject", sa.String(255), nullable=False),
        sa.Column("predicate", sa.String(255), nullable=False),
        sa.Column("object", sa.String(500), nullable=False),
        sa.Column("claim_text", sa.String(2000), nullable=False),
        sa.Column("timestamp_range", sa.JSON(), nullable=False),
        sa.Column("evidence_ids", sa.JSON(), nullable=False),
        sa.Column("source_agent", sa.String(100), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("rule_id", sa.String(64), nullable=False),
        sa.Column("verification_status", sa.String(30), nullable=False),
        sa.Column("z3_result", sa.JSON(), nullable=False),
        sa.Column("evidence_chain", sa.JSON(), nullable=False),
        sa.Column("provenance", sa.JSON(), nullable=False),
        sa.Column("contradictions", sa.JSON(), nullable=False),
        sa.Column("explanation", sa.JSON(), nullable=False),
        sa.Column("triage_risk_score", sa.Integer(), nullable=False),
        sa.Column("triage_breakdown", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "verification_status IN ('SUPPORTED', 'PARTIALLY_SUPPORTED', 'UNSUPPORTED', 'CONTRADICTED', 'INSUFFICIENT_EVIDENCE')",
            name=op.f("ck_verification_claims_verification_status_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"],
            name=op.f("fk_verification_claims_investigation_id_investigations"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["run_id"], ["agent_runs.id"],
            name=op.f("fk_verification_claims_run_id_agent_runs"), ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"], ["findings.id"],
            name=op.f("fk_verification_claims_finding_id_findings"), ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_verification_claims")),
    )
    op.create_index(op.f("ix_verification_claims_investigation_id"), "verification_claims", ["investigation_id"])
    op.create_index(op.f("ix_verification_claims_run_id"), "verification_claims", ["run_id"])
    op.create_index(op.f("ix_verification_claims_finding_id"), "verification_claims", ["finding_id"])
    op.create_index(op.f("ix_verification_claims_claim_id"), "verification_claims", ["claim_id"])
    op.create_index(op.f("ix_verification_claims_rule_id"), "verification_claims", ["rule_id"])
    op.create_index(op.f("ix_verification_claims_verification_status"), "verification_claims", ["verification_status"])

    op.create_table(
        "experiment_runs",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("experiment_id", sa.String(64), nullable=False),
        sa.Column("owner_id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("dataset", sa.String(255), nullable=False),
        sa.Column("method", sa.String(100), nullable=False),
        sa.Column("query", sa.String(2000), nullable=False),
        sa.Column("retrieved_evidence", sa.JSON(), nullable=False),
        sa.Column("generated_claims", sa.Integer(), nullable=False),
        sa.Column("verified_claims", sa.Integer(), nullable=False),
        sa.Column("unsupported_claims", sa.Integer(), nullable=False),
        sa.Column("execution_time_ms", sa.Integer(), nullable=False),
        sa.Column("metrics", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["owner_id"], ["users.id"],
            name=op.f("fk_experiment_runs_owner_id_users"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"],
            name=op.f("fk_experiment_runs_investigation_id_investigations"), ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_experiment_runs")),
    )
    op.create_index(op.f("ix_experiment_runs_experiment_id"), "experiment_runs", ["experiment_id"])
    op.create_index(op.f("ix_experiment_runs_owner_id"), "experiment_runs", ["owner_id"])
    op.create_index(op.f("ix_experiment_runs_investigation_id"), "experiment_runs", ["investigation_id"])
    op.create_index(op.f("ix_experiment_runs_method"), "experiment_runs", ["method"])


def downgrade() -> None:
    op.drop_table("experiment_runs")
    op.drop_table("verification_claims")
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.drop_index(op.f("ix_findings_verification_status"))
        batch_op.drop_column("explanation")
        batch_op.drop_column("triage_breakdown")
        batch_op.drop_column("triage_risk_score")
        batch_op.drop_column("verification_status")
