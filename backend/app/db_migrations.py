"""Non-destructive migration helpers: locate Alembic config and verify the schema is current."""
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy.engine import Engine

from app.core.config import BACKEND_DIR


class SchemaNotCurrentError(RuntimeError):
    pass


def alembic_config() -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["skip_logging_config"] = True
    return cfg


def get_head_revision() -> str | None:
    return ScriptDirectory.from_config(alembic_config()).get_current_head()


def check_schema_is_current(engine: Engine) -> None:
    """Raises SchemaNotCurrentError unless the DB is at the Alembic head revision.
    Never modifies the database."""
    head = get_head_revision()
    with engine.connect() as conn:
        current = MigrationContext.configure(conn).get_current_revision()
    if current != head:
        raise SchemaNotCurrentError(
            f"Database schema revision is {current!r} but the application requires {head!r}. "
            "Run `alembic upgrade head` from the backend/ directory "
            "(an existing pre-Alembic dev database must be backed up and recreated)."
        )
