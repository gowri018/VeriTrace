"""persistent vector index metadata (Phase 2.2)

Revision ID: 0004
Revises: 0003
Create Date: 2026-10-02
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: Union[str, None] = "0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "vector_indexes",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("embedding_model", sa.String(500), nullable=False),
        sa.Column("embedding_dimension", sa.Integer(), nullable=False),
        sa.Column("index_version", sa.Integer(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("next_vector_id", sa.Integer(), nullable=False),
        sa.Column("document_count", sa.Integer(), nullable=False),
        sa.Column("index_file", sa.String(255), nullable=False),
        sa.Column("index_sha256", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_built_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("embedding_dimension > 0", name=op.f("ck_vector_indexes_dimension_positive")),
        sa.CheckConstraint("document_count >= 0", name=op.f("ck_vector_indexes_document_count_nonnegative")),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"],
            name=op.f("fk_vector_indexes_investigation_id_investigations"), ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vector_indexes")),
        sa.UniqueConstraint("investigation_id", name=op.f("uq_vector_indexes_investigation_id")),
    )
    op.create_table(
        "vector_index_entries",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("vector_index_id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("vector_id", sa.Integer(), nullable=False),
        sa.Column("document_id", sa.String(36), nullable=False),
        sa.Column("source_type", sa.String(30), nullable=False),
        sa.Column("source_id", sa.String(36), nullable=False),
        sa.Column("event_id", sa.String(36), nullable=True),
        sa.Column("evidence_id", sa.String(36), nullable=False),
        sa.Column("relationship_id", sa.String(36), nullable=True),
        sa.Column("evidence_sha256", sa.String(64), nullable=False),
        sa.Column("text_sha256", sa.String(64), nullable=False),
        sa.Column("embedding_model", sa.String(500), nullable=False),
        sa.Column("embedding_dimension", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "source_type IN ('forensic_event', 'relationship')", name=op.f("ck_vector_index_entries_source_type_valid")
        ),
        sa.ForeignKeyConstraint(
            ["vector_index_id"], ["vector_indexes.id"],
            name=op.f("fk_vector_index_entries_vector_index_id_vector_indexes"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"],
            name=op.f("fk_vector_index_entries_investigation_id_investigations"), ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vector_index_entries")),
        sa.UniqueConstraint("vector_index_id", "vector_id", name="uq_vector_index_entries_vector_id"),
        sa.UniqueConstraint("vector_index_id", "document_id", name="uq_vector_index_entries_document_id"),
    )
    op.create_index(op.f("ix_vector_index_entries_vector_index_id"), "vector_index_entries", ["vector_index_id"])
    op.create_index(op.f("ix_vector_index_entries_investigation_id"), "vector_index_entries", ["investigation_id"])


def downgrade() -> None:
    op.drop_table("vector_index_entries")
    op.drop_table("vector_indexes")
