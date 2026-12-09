"""extended canonical event fields, parser reporting, investigation archive, hash/session entities

Revision ID: 0002
Revises: 0001
Create Date: 2026-09-24
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: Union[str, None] = "0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_STATUSES_OLD = "('New', 'Investigating', 'Contained', 'Resolved')"
_STATUSES_NEW = "('New', 'Investigating', 'Contained', 'Resolved', 'Archived')"
_ENTITY_TYPES_OLD = "('user', 'host', 'process', 'file', 'ip', 'domain')"
_ENTITY_TYPES_NEW = "('user', 'host', 'process', 'file', 'ip', 'domain', 'hash', 'session')"


def upgrade() -> None:
    # ------------------------------------------------------- forensic_events
    with op.batch_alter_table("forensic_events", schema=None) as batch_op:
        batch_op.add_column(sa.Column("source_port", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("destination_port", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("protocol", sa.String(20), nullable=True))
        batch_op.add_column(sa.Column("hashes", sa.JSON(), nullable=False, server_default="{}"))
        batch_op.add_column(sa.Column("event_id", sa.String(255), nullable=True))
        batch_op.add_column(sa.Column("provider", sa.String(255), nullable=True))
        batch_op.add_column(sa.Column("log_source", sa.String(255), nullable=True))
        batch_op.add_column(sa.Column("matched_rules", sa.JSON(), nullable=False, server_default="[]"))
        batch_op.add_column(sa.Column("rule_version", sa.String(20), nullable=True))

    # --------------------------------------------------------- evidence_files
    with op.batch_alter_table("evidence_files", schema=None) as batch_op:
        batch_op.add_column(sa.Column("records_processed", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("records_rejected", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("parse_warnings", sa.JSON(), nullable=False, server_default="[]"))
        batch_op.add_column(sa.Column("parse_rejections", sa.JSON(), nullable=False, server_default="[]"))

    # ---------------------------------------------------------- investigations
    # SQLite can't ALTER a CHECK constraint in place; batch mode rebuilds the table.
    with op.batch_alter_table("investigations", schema=None) as batch_op:
        batch_op.drop_constraint(op.f("ck_investigations_status_valid"), type_="check")
        batch_op.create_check_constraint(op.f("ck_investigations_status_valid"), f"status IN {_STATUSES_NEW}")

    # --------------------------------------------------------------- entities
    with op.batch_alter_table("entities", schema=None) as batch_op:
        batch_op.drop_constraint(op.f("ck_entities_entity_type_valid"), type_="check")
        batch_op.create_check_constraint(op.f("ck_entities_entity_type_valid"), f"entity_type IN {_ENTITY_TYPES_NEW}")


def downgrade() -> None:
    with op.batch_alter_table("entities", schema=None) as batch_op:
        batch_op.drop_constraint(op.f("ck_entities_entity_type_valid"), type_="check")
        batch_op.create_check_constraint(op.f("ck_entities_entity_type_valid"), f"entity_type IN {_ENTITY_TYPES_OLD}")

    with op.batch_alter_table("investigations", schema=None) as batch_op:
        batch_op.drop_constraint(op.f("ck_investigations_status_valid"), type_="check")
        batch_op.create_check_constraint(op.f("ck_investigations_status_valid"), f"status IN {_STATUSES_OLD}")

    with op.batch_alter_table("evidence_files", schema=None) as batch_op:
        batch_op.drop_column("parse_rejections")
        batch_op.drop_column("parse_warnings")
        batch_op.drop_column("records_rejected")
        batch_op.drop_column("records_processed")

    with op.batch_alter_table("forensic_events", schema=None) as batch_op:
        batch_op.drop_column("rule_version")
        batch_op.drop_column("matched_rules")
        batch_op.drop_column("log_source")
        batch_op.drop_column("provider")
        batch_op.drop_column("event_id")
        batch_op.drop_column("hashes")
        batch_op.drop_column("protocol")
        batch_op.drop_column("destination_port")
        batch_op.drop_column("source_port")
