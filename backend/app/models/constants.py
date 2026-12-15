"""Shared enumerations (kept as plain tuples so they can back DB CHECK constraints)."""

USER_ROLES = ("admin", "analyst")
INVESTIGATION_STATUSES = ("New", "Investigating", "Contained", "Resolved", "Archived")
SEVERITIES = ("critical", "high", "medium", "low", "informational")
PARSE_STATUSES = ("pending", "parsed", "failed")
ENTITY_TYPES = ("user", "host", "process", "file", "ip", "domain", "hash", "session", "event")
RELATIONSHIP_TYPES = (
    "logged_into", "spawned", "executed", "created", "connected_to",
    "downloaded", "modified", "has_hash", "has_session", "session_on_host",
)

VECTOR_SOURCE_TYPES = ("forensic_event", "relationship")

FINDING_STATUSES = ("HYPOTHESIS", "SUPPORTED", "REQUIRES_REVIEW")
CLAIM_TYPES = ("OBSERVATION", "HYPOTHESIS", "FINDING")
ANALYST_DISPOSITIONS = ("UNREVIEWED", "APPROVED", "REJECTED", "NEEDS_MORE_EVIDENCE")
TRIAGE_VERIFICATION_STATUSES = ("UNREVIEWED", "CONFIRMED", "FALSE_POSITIVE", "NEEDS_REVIEW")
AGENT_RUN_STATUSES = ("running", "completed", "insufficient_evidence", "failed")
AGENT_TRACE_STATUSES = ("completed", "skipped", "failed")
VERIFICATION_STATUSES = (
    "SUPPORTED",
    "PARTIALLY_SUPPORTED",
    "UNSUPPORTED",
    "CONTRADICTED",
    "INSUFFICIENT_EVIDENCE",
)


def sql_in(column: str, values: tuple[str, ...]) -> str:
    """Builds `column IN ('a','b')` for CHECK constraints (values are code constants)."""
    return f"{column} IN ({', '.join(repr(v) for v in values)})"
