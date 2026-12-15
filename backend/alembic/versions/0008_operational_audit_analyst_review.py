"""operational audit log, analyst review disposition, and evidence/investigation metadata

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-09
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: Union[str, None] = "0007"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "audit_logs",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("actor_user_id", sa.String(36), nullable=True),
        sa.Column("actor_email", sa.String(255), nullable=True),
        sa.Column("investigation_id", sa.String(36), nullable=True),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("target_type", sa.String(100), nullable=False),
        sa.Column("target_id", sa.String(100), nullable=True),
        sa.Column("outcome", sa.String(30), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_user_id"], ["users.id"],
            name=op.f("fk_audit_logs_actor_user_id_users"), ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"],
            name=op.f("fk_audit_logs_investigation_id_investigations"), ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_logs")),
    )
    op.create_index(op.f("ix_audit_logs_actor_user_id"), "audit_logs", ["actor_user_id"])
    op.create_index(op.f("ix_audit_logs_investigation_id"), "audit_logs", ["investigation_id"])
    op.create_index(op.f("ix_audit_logs_action"), "audit_logs", ["action"])
    op.create_index(op.f("ix_audit_logs_created_at"), "audit_logs", ["created_at"])

    with op.batch_alter_table("investigations", schema=None) as batch_op:
        batch_op.add_column(sa.Column("incident_start", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("incident_end", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("timezone", sa.String(64), nullable=True))
        batch_op.add_column(sa.Column("investigation_question", sa.String(1000), nullable=True))
        batch_op.add_column(sa.Column("tags", sa.JSON(), nullable=False, server_default="[]"))

    with op.batch_alter_table("evidence_files", schema=None) as batch_op:
        batch_op.add_column(sa.Column("parser_version", sa.String(40), nullable=True))
        batch_op.add_column(sa.Column("duplicate_of_evidence_id", sa.String(36), nullable=True))

    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("analyst_disposition", sa.String(30), nullable=False, server_default="UNREVIEWED")
        )
        batch_op.add_column(sa.Column("analyst_notes", sa.String(4000), nullable=True))
        batch_op.add_column(sa.Column("corrected_severity", sa.String(20), nullable=True))
        batch_op.add_column(sa.Column("reviewed_by_id", sa.String(36), nullable=True))
        batch_op.add_column(sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index(op.f("ix_findings_analyst_disposition"), ["analyst_disposition"], unique=False)
        batch_op.create_check_constraint(
            "finding_analyst_disposition_valid",
            "analyst_disposition IN ('UNREVIEWED', 'APPROVED', 'REJECTED', 'NEEDS_MORE_EVIDENCE')",
        )
        batch_op.create_foreign_key(
            op.f("fk_findings_reviewed_by_id_users"),
            "users",
            ["reviewed_by_id"],
            ["id"],
            ondelete="SET NULL",
        )


def downgrade() -> None:
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.drop_constraint(op.f("fk_findings_reviewed_by_id_users"), type_="foreignkey")
        batch_op.drop_constraint("finding_analyst_disposition_valid", type_="check")
        batch_op.drop_index(op.f("ix_findings_analyst_disposition"))
        batch_op.drop_column("reviewed_at")
        batch_op.drop_column("reviewed_by_id")
        batch_op.drop_column("corrected_severity")
        batch_op.drop_column("analyst_notes")
        batch_op.drop_column("analyst_disposition")

    with op.batch_alter_table("evidence_files", schema=None) as batch_op:
        batch_op.drop_column("duplicate_of_evidence_id")
        batch_op.drop_column("parser_version")

    with op.batch_alter_table("investigations", schema=None) as batch_op:
        batch_op.drop_column("tags")
        batch_op.drop_column("investigation_question")
        batch_op.drop_column("timezone")
        batch_op.drop_column("incident_end")
        batch_op.drop_column("incident_start")

    op.drop_index(op.f("ix_audit_logs_created_at"), table_name="audit_logs")
    op.drop_index(op.f("ix_audit_logs_action"), table_name="audit_logs")
    op.drop_index(op.f("ix_audit_logs_investigation_id"), table_name="audit_logs")
    op.drop_index(op.f("ix_audit_logs_actor_user_id"), table_name="audit_logs")
    op.drop_table("audit_logs")
