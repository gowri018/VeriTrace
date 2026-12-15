"""The Alembic migration history must produce exactly the schema the models describe."""
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect

from app.core.config import get_settings
from app.database import Base
from app.db_migrations import SchemaNotCurrentError, check_schema_is_current, get_head_revision
import app.models  # noqa: F401
import pytest


def test_migrated_schema_matches_models():
    engine = create_engine(get_settings().database_url)
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
    assert diff == [], f"Models and migrations have drifted: {diff}"


def test_required_tables_exist_and_schema_check_passes():
    engine = create_engine(get_settings().database_url)
    tables = set(inspect(engine).get_table_names())
    assert {"users", "investigations", "evidence_files", "forensic_events", "entities", "relationships"} <= tables
    check_schema_is_current(engine)  # must not raise
    assert get_head_revision() == "0009"


def test_schema_check_fails_on_unmigrated_database(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'empty.db'}")
    with pytest.raises(SchemaNotCurrentError):
        check_schema_is_current(engine)


def test_foreign_keys_are_enforced_on_sqlite():
    from sqlalchemy import text
    from app.database import engine

    with engine.connect() as conn:
        assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1
