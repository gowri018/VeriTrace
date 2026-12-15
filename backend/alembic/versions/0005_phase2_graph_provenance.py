"""entity risk/source metadata, event entity type, and relationship provenance

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-09
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: Union[str, None] = "0004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_ENTITY_TYPES_OLD = "('user', 'host', 'process', 'file', 'ip', 'domain', 'hash', 'session')"
_ENTITY_TYPES_NEW = "('user', 'host', 'process', 'file', 'ip', 'domain', 'hash', 'session', 'event')"


def upgrade() -> None:
    with op.batch_alter_table("entities", schema=None) as batch_op:
        batch_op.add_column(sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("max_severity", sa.String(20), nullable=False, server_default="informational"))
        batch_op.add_column(sa.Column("event_count", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("source_event_ids", sa.JSON(), nullable=False, server_default="[]"))
        batch_op.drop_constraint(op.f("ck_entities_entity_type_valid"), type_="check")
        batch_op.create_check_constraint(op.f("ck_entities_entity_type_valid"), f"entity_type IN {_ENTITY_TYPES_NEW}")

    with op.batch_alter_table("relationships", schema=None) as batch_op:
        batch_op.add_column(sa.Column("timestamp", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("confidence", sa.Float(), nullable=False, server_default="1.0"))
        batch_op.add_column(sa.Column("source", sa.String(255), nullable=True))
        batch_op.create_index(op.f("ix_relationships_timestamp"), ["timestamp"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("relationships", schema=None) as batch_op:
        batch_op.drop_index(op.f("ix_relationships_timestamp"))
        batch_op.drop_column("source")
        batch_op.drop_column("confidence")
        batch_op.drop_column("timestamp")

    with op.batch_alter_table("entities", schema=None) as batch_op:
        batch_op.drop_constraint(op.f("ck_entities_entity_type_valid"), type_="check")
        batch_op.create_check_constraint(op.f("ck_entities_entity_type_valid"), f"entity_type IN {_ENTITY_TYPES_OLD}")
        batch_op.drop_column("source_event_ids")
        batch_op.drop_column("event_count")
        batch_op.drop_column("max_severity")
        batch_op.drop_column("risk_score")
