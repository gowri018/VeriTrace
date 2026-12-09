"""
Operator commands. Run from backend/:

    python -m app.cli create-admin --email admin@example.org --full-name "Jane Admin"
    python -m app.cli vector-index status  --investigation-id <uuid>
    python -m app.cli vector-index build   --investigation-id <uuid>   # full build, or incremental sync
    python -m app.cli vector-index rebuild --investigation-id <uuid>   # discard + re-embed everything

The password is read from an interactive prompt (or, for automation, from the
BOOTSTRAP_ADMIN_PASSWORD environment variable). It is never accepted on the
command line and never has a default value.
"""
import argparse
import getpass
import os
import sys

from app.database import SessionLocal
from app.db_migrations import SchemaNotCurrentError, check_schema_is_current
from app.database import engine
from app.services import user_service


def create_admin(args: argparse.Namespace) -> int:
    email = args.email or os.environ.get("BOOTSTRAP_ADMIN_EMAIL")
    full_name = args.full_name or os.environ.get("BOOTSTRAP_ADMIN_NAME") or "Administrator"
    password = os.environ.get("BOOTSTRAP_ADMIN_PASSWORD")
    if not email:
        print("error: --email (or BOOTSTRAP_ADMIN_EMAIL) is required", file=sys.stderr)
        return 2
    if not password:
        if not sys.stdin.isatty():
            print("error: set BOOTSTRAP_ADMIN_PASSWORD or run interactively", file=sys.stderr)
            return 2
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Confirm password: "):
            print("error: passwords do not match", file=sys.stderr)
            return 2

    try:
        check_schema_is_current(engine)
    except SchemaNotCurrentError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    db = SessionLocal()
    try:
        user = user_service.create_user(db, email=email, full_name=full_name, password=password, role="admin")
    except user_service.UserServiceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()
    print(f"Created admin user {user.email}")
    return 0


def vector_index(args: argparse.Namespace) -> int:
    """Operator-level index maintenance (no user context: ownership checks apply to the HTTP API only)."""
    import json
    from dataclasses import asdict

    from app.services.embedding_service import EmbeddingError, get_embedding_service
    from app.services.vector_index_service import IndexInconsistentError, VectorIndexError, VectorIndexService

    try:
        check_schema_is_current(engine)
    except SchemaNotCurrentError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    svc = VectorIndexService()
    db = SessionLocal()
    try:
        if args.action == "status":
            from app.core.config import get_settings

            result = svc.get_status(db, args.investigation_id, expected_model=get_settings().embedding_model_name).to_dict()
        else:
            op = svc.build_index if args.action == "build" else svc.rebuild_index
            result = asdict(op(db, args.investigation_id, get_embedding_service()))
        print(json.dumps(result, indent=2, default=str))
        return 0
    except IndexInconsistentError as exc:
        print(f"error: {exc}\nhint: run `vector-index rebuild` to repair structural problems", file=sys.stderr)
        return 1
    except (VectorIndexError, EmbeddingError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("create-admin", help="Create an administrator account")
    p.add_argument("--email")
    p.add_argument("--full-name")
    p.set_defaults(func=create_admin)
    v = sub.add_parser("vector-index", help="Build, rebuild or inspect an investigation's vector index")
    v.add_argument("action", choices=["status", "build", "rebuild"])
    v.add_argument("--investigation-id", required=True)
    v.set_defaults(func=vector_index)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
