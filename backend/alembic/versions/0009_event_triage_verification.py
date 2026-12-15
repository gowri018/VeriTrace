"""event triage verification status and analyst note

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-10
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0009"
down_revision: Union[str, None] = "0008"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("forensic_events", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("triage_verified", sa.String(30), nullable=False, server_default="UNREVIEWED")
        )
        batch_op.add_column(sa.Column("triage_verified_note", sa.String(2000), nullable=True))
        batch_op.add_column(sa.Column("triage_verified_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_check_constraint(
            "triage_verified_valid",
            "triage_verified IN ('UNREVIEWED', 'CONFIRMED', 'FALSE_POSITIVE', 'NEEDS_REVIEW')",
        )


def downgrade() -> None:
    with op.batch_alter_table("forensic_events", schema=None) as batch_op:
        batch_op.drop_constraint("triage_verified_valid", type_="check")
        batch_op.drop_column("triage_verified_at")
        batch_op.drop_column("triage_verified_note")
        batch_op.drop_column("triage_verified")
