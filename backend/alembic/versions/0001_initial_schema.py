"""initial schema: users, investigations, evidence_files, forensic_events, entities, relationships

Revision ID: 0001
Revises:
Create Date: 2026-09-24
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_SEVERITIES = "('critical', 'high', 'medium', 'low', 'informational')"


def _ts(name: str, nullable: bool = False) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    # ------------------------------------------------------------------ users
    op.create_table(
        "users",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("full_name", sa.String(255), nullable=False),
        sa.Column("hashed_password", sa.String(255), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.true(), nullable=False),
        _ts("created_at"),
        _ts("updated_at"),
        _ts("last_login_at", nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.CheckConstraint("role IN ('admin', 'analyst')", name=op.f("ck_users_role_valid")),
    )
    op.create_index(op.f("ix_users_email"), "users", ["email"], unique=True)

    # --------------------------------------------------------- investigations
    op.create_table(
        "investigations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("owner_id", sa.String(36), nullable=False),
        sa.Column("case_id", sa.String(50), nullable=False),
        sa.Column("case_name", sa.String(255), nullable=False),
        sa.Column("host", sa.String(255), nullable=True),
        sa.Column("analyst", sa.String(255), nullable=True),
        sa.Column("status", sa.String(50), nullable=False),
        sa.Column("risk_level", sa.String(20), nullable=False),
        sa.Column("description", sa.String(2000), nullable=True),
        _ts("created_at"),
        _ts("updated_at"),
        sa.ForeignKeyConstraint(
            ["owner_id"], ["users.id"], name=op.f("fk_investigations_owner_id_users"), ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_investigations")),
        sa.UniqueConstraint("owner_id", "case_id", name=op.f("uq_investigations_owner_id_case_id")),
        sa.CheckConstraint(
            "status IN ('New', 'Investigating', 'Contained', 'Resolved')",
            name=op.f("ck_investigations_status_valid"),
        ),
        sa.CheckConstraint(f"risk_level IN {_SEVERITIES}", name=op.f("ck_investigations_risk_level_valid")),
    )
    op.create_index(op.f("ix_investigations_owner_id"), "investigations", ["owner_id"])
    op.create_index(op.f("ix_investigations_case_id"), "investigations", ["case_id"])

    # --------------------------------------------------------- evidence_files
    op.create_table(
        "evidence_files",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("uploaded_by_id", sa.String(36), nullable=False),
        sa.Column("original_filename", sa.String(500), nullable=False),
        sa.Column("stored_path", sa.String(1000), nullable=False),
        sa.Column("file_type", sa.String(20), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("parse_status", sa.String(20), nullable=False),
        sa.Column("parse_error", sa.String(2000), nullable=True),
        sa.Column("events_parsed_count", sa.Integer(), nullable=False),
        _ts("uploaded_at"),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"],
            name=op.f("fk_evidence_files_investigation_id_investigations"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["uploaded_by_id"], ["users.id"],
            name=op.f("fk_evidence_files_uploaded_by_id_users"), ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_evidence_files")),
        sa.CheckConstraint(
            "parse_status IN ('pending', 'parsed', 'failed')", name=op.f("ck_evidence_files_parse_status_valid")
        ),
        sa.CheckConstraint("size_bytes >= 0", name=op.f("ck_evidence_files_size_bytes_nonnegative")),
        sa.CheckConstraint(
            "events_parsed_count >= 0", name=op.f("ck_evidence_files_events_parsed_count_nonnegative")
        ),
    )
    op.create_index(op.f("ix_evidence_files_investigation_id"), "evidence_files", ["investigation_id"])
    op.create_index(op.f("ix_evidence_files_uploaded_by_id"), "evidence_files", ["uploaded_by_id"])
    op.create_index(op.f("ix_evidence_files_sha256"), "evidence_files", ["sha256"])

    # ------------------------------------------------------- forensic_events
    op.create_table(
        "forensic_events",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("evidence_file_id", sa.String(36), nullable=True),
        _ts("timestamp", nullable=True),
        sa.Column("event_type", sa.String(100), nullable=True),
        sa.Column("host", sa.String(255), nullable=True),
        sa.Column("user", sa.String(255), nullable=True),
        sa.Column("source_ip", sa.String(64), nullable=True),
        sa.Column("destination_ip", sa.String(64), nullable=True),
        sa.Column("process_name", sa.String(255), nullable=True),
        sa.Column("parent_process", sa.String(255), nullable=True),
        sa.Column("command_line", sa.String(4000), nullable=True),
        sa.Column("file_path", sa.String(1000), nullable=True),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("triage_reasons", sa.JSON(), nullable=False),
        sa.Column("raw_event_id", sa.String(255), nullable=True),
        sa.Column("source_file", sa.String(500), nullable=True),
        sa.Column("raw_event", sa.JSON(), nullable=True),
        _ts("created_at"),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"],
            name=op.f("fk_forensic_events_investigation_id_investigations"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_file_id"], ["evidence_files.id"],
            name=op.f("fk_forensic_events_evidence_file_id_evidence_files"), ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_forensic_events")),
        sa.CheckConstraint(f"severity IN {_SEVERITIES}", name=op.f("ck_forensic_events_severity_valid")),
        sa.CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100", name=op.f("ck_forensic_events_risk_score_range")
        ),
    )
    op.create_index(op.f("ix_forensic_events_investigation_id"), "forensic_events", ["investigation_id"])
    op.create_index(op.f("ix_forensic_events_evidence_file_id"), "forensic_events", ["evidence_file_id"])
    op.create_index(op.f("ix_forensic_events_timestamp"), "forensic_events", ["timestamp"])
    op.create_index(op.f("ix_forensic_events_event_type"), "forensic_events", ["event_type"])
    op.create_index(op.f("ix_forensic_events_host"), "forensic_events", ["host"])
    op.create_index(op.f("ix_forensic_events_user"), "forensic_events", ["user"])
    op.create_index(op.f("ix_forensic_events_severity"), "forensic_events", ["severity"])
    op.create_index(
        op.f("ix_forensic_events_investigation_id_timestamp"),
        "forensic_events",
        ["investigation_id", "timestamp"],
    )

    # --------------------------------------------------------------- entities
    op.create_table(
        "entities",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("entity_type", sa.String(50), nullable=False),
        sa.Column("name", sa.String(1000), nullable=False),
        _ts("first_seen", nullable=True),
        _ts("last_seen", nullable=True),
        _ts("created_at"),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"],
            name=op.f("fk_entities_investigation_id_investigations"), ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_entities")),
        sa.UniqueConstraint(
            "investigation_id", "entity_type", "name", name=op.f("uq_entities_investigation_id_entity_type_name")
        ),
        sa.CheckConstraint(
            "entity_type IN ('user', 'host', 'process', 'file', 'ip', 'domain')",
            name=op.f("ck_entities_entity_type_valid"),
        ),
    )
    op.create_index(op.f("ix_entities_investigation_id"), "entities", ["investigation_id"])
    op.create_index(op.f("ix_entities_entity_type"), "entities", ["entity_type"])

    # ---------------------------------------------------------- relationships
    op.create_table(
        "relationships",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("source_entity_id", sa.String(36), nullable=False),
        sa.Column("target_entity_id", sa.String(36), nullable=False),
        sa.Column("relationship_type", sa.String(50), nullable=False),
        sa.Column("source_event_id", sa.String(36), nullable=True),
        _ts("created_at"),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"],
            name=op.f("fk_relationships_investigation_id_investigations"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["source_entity_id"], ["entities.id"],
            name=op.f("fk_relationships_source_entity_id_entities"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["target_entity_id"], ["entities.id"],
            name=op.f("fk_relationships_target_entity_id_entities"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["source_event_id"], ["forensic_events.id"],
            name=op.f("fk_relationships_source_event_id_forensic_events"), ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_relationships")),
        sa.UniqueConstraint(
            "investigation_id", "source_entity_id", "target_entity_id", "relationship_type",
            name=op.f("uq_relationships_edge"),
        ),
        sa.CheckConstraint("source_entity_id <> target_entity_id", name=op.f("ck_relationships_no_self_loop")),
    )
    op.create_index(op.f("ix_relationships_investigation_id"), "relationships", ["investigation_id"])
    op.create_index(op.f("ix_relationships_source_entity_id"), "relationships", ["source_entity_id"])
    op.create_index(op.f("ix_relationships_target_entity_id"), "relationships", ["target_entity_id"])
    op.create_index(op.f("ix_relationships_source_event_id"), "relationships", ["source_event_id"])


def downgrade() -> None:
    op.drop_table("relationships")
    op.drop_table("entities")
    op.drop_table("forensic_events")
    op.drop_table("evidence_files")
    op.drop_table("investigations")
    op.drop_table("users")
