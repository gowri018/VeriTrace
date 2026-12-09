"""Shared enumerations (kept as plain tuples so they can back DB CHECK constraints)."""

USER_ROLES = ("admin", "analyst")
INVESTIGATION_STATUSES = ("New", "Investigating", "Contained", "Resolved", "Archived")
SEVERITIES = ("critical", "high", "medium", "low", "informational")
PARSE_STATUSES = ("pending", "parsed", "failed")
ENTITY_TYPES = ("user", "host", "process", "file", "ip", "domain", "hash", "session")
RELATIONSHIP_TYPES = (
    "logged_into", "spawned", "executed", "created", "connected_to",
    "has_hash", "has_session", "session_on_host",
)

VECTOR_SOURCE_TYPES = ("forensic_event", "relationship")


def sql_in(column: str, values: tuple[str, ...]) -> str:
    """Builds `column IN ('a','b')` for CHECK constraints (values are code constants)."""
    return f"{column} IN ({', '.join(repr(v) for v in values)})"
