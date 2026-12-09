"""Derives ONE user-facing index state from the real ``IndexStatus`` (Phase 2.5).

The vector-index service reports facts (``exists``, ``issues``, ``pending_*``). The analyst UI needs a
single honest label. It is derived here, on the server, so the frontend never has to guess - and so a
state is never "ready" unless the backend verified it.

States
------
``not_indexed``  no index exists for the investigation.
``ready``        the index exists, passed every structural check, and Phase 1 holds nothing the index lacks
                 (no pending add / update / remove).
``stale``        the index is intact but out of step with Phase 1 (new/changed/removed records) or with the
                 configured embedding model/dimension/format. Build (sync) or rebuild fixes it.
``failed``       the index is damaged (missing/corrupt file, count or id mismatch). Rebuild is required.

``indexing`` is deliberately NOT a backend state: index builds are synchronous request/response
operations, so the server has no in-flight job to report. The UI may show "indexing" only while its own
build request is actually in flight.
"""
from __future__ import annotations

from typing import Literal

from app.services.vector_index_service import (
    ConsistencyIssue,
    CORRUPT_INDEX_FILE,
    COUNT_MISMATCH,
    DIMENSION_MISMATCH,
    ID_MISMATCH,
    MISSING_INDEX,
    MISSING_INDEX_FILE,
    MISSING_SOURCE_RECORD,
    MODEL_MISMATCH,
    STALE_METADATA,
    VERSION_INCOMPATIBLE,
    IndexStatus,
)

IndexState = Literal["not_indexed", "ready", "stale", "failed"]

# The index itself is damaged: searching it is unsafe until it is rebuilt.
_FAILED_CODES = {MISSING_INDEX_FILE, CORRUPT_INDEX_FILE, COUNT_MISMATCH, ID_MISMATCH}
# The index is intact but no longer matches the data or the configured model.
_STALE_CODES = {MODEL_MISMATCH, DIMENSION_MISMATCH, VERSION_INCOMPATIBLE, STALE_METADATA, MISSING_SOURCE_RECORD}


def derive_index_state(status: IndexStatus) -> tuple[IndexState, str | None]:
    """Return ``(state, reason)``. ``reason`` is None only for ``ready``."""
    if not status.exists:
        return "not_indexed", "No vector index has been built for this investigation."

    codes = {i.code for i in status.issues}
    if MISSING_INDEX in codes:  # defensive: exists=False already handled
        return "not_indexed", "No vector index has been built for this investigation."

    damaged = sorted(codes & _FAILED_CODES)
    if damaged:
        return "failed", f"The index is damaged ({', '.join(damaged)}). Rebuild it."

    unknown = codes - _FAILED_CODES - _STALE_CODES
    if unknown:  # an issue code this mapping does not know is never reported as "ready"
        return "failed", f"The index reported an unrecognised problem ({', '.join(sorted(unknown))})."

    pending = {"new": status.pending_add, "changed": status.pending_update, "removed": status.pending_remove}
    if any(v is None for v in pending.values()):
        return "stale", "The index could not be compared with the current evidence data."
    drift = [f"{v} {k}" for k, v in pending.items() if v]
    if codes or drift:
        parts = [*sorted(codes & _STALE_CODES), *drift]
        return "stale", "The index is out of date with the investigation data: " + ", ".join(parts) + "."

    return "ready", None


# --------------------------------------------------------------------------- #
# Client-safe issue messages
# --------------------------------------------------------------------------- #
# ``ConsistencyIssue.message`` is written for the server log. It can contain the index file name
# (``index-r3.faiss``), a FAISS/OS exception text that names a full path, or an embedding model id that is
# a local directory. None of that may reach a client, so the API forwards the stable ``code`` plus one of
# these fixed texts and never the raw message. The raw message stays in the server log.
SAFE_ISSUE_MESSAGES: dict[str, str] = {
    MISSING_INDEX: "No vector index has been built for this investigation.",
    MISSING_INDEX_FILE: "The index data is missing from storage; rebuild the index.",
    CORRUPT_INDEX_FILE: "The index data is damaged or unreadable; rebuild the index.",
    COUNT_MISMATCH: "The index does not contain the number of entries it should; rebuild the index.",
    ID_MISMATCH: "The index contains entries that do not belong to this investigation; rebuild the index.",
    MODEL_MISMATCH: "The index was built with a different embedding model than the one configured; rebuild the index.",
    DIMENSION_MISMATCH: "The index vectors do not match the configured embedding model; rebuild the index.",
    VERSION_INCOMPATIBLE: "The index uses an unsupported format version; rebuild the index.",
    STALE_METADATA: "Some indexed records no longer match the investigation data; sync or rebuild the index.",
    MISSING_SOURCE_RECORD: "Some indexed records refer to data that no longer exists; sync or rebuild the index.",
}
_UNKNOWN_ISSUE_MESSAGE = "The index reported a problem; rebuild the index."


def safe_issue_message(code: str) -> str:
    return SAFE_ISSUE_MESSAGES.get(code, _UNKNOWN_ISSUE_MESSAGE)


def sanitize_issue(issue: ConsistencyIssue) -> dict:
    """The client-facing form of one issue: code, fixed message, repair hint, affected document ids."""
    return {
        "code": issue.code,
        "message": safe_issue_message(issue.code),
        "repairable_by_sync": issue.repairable_by_sync,
        "document_ids": list(issue.document_ids),
    }
