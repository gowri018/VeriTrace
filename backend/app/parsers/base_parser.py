"""
Common parser interface. Every concrete parser turns a raw uploaded file
into a `ParseResult`: a list of `NormalizedEventDraft`s PLUS reporting
metadata (records processed/accepted/rejected, errors, warnings) so a
malformed record is always accounted for rather than silently vanishing.

Fields that can't be determined are left as None - callers must not assume
any field is always present. Not every parser can populate every field
(e.g. a syslog-style .log line rarely carries destination_port); parsers
should simply leave what they cannot determine as None rather than guessing.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


class EncodingError(Exception):
    """Raised when uploaded bytes cannot be safely decoded as text.

    Deliberately NOT swallowed with ``errors="replace"``: a file with
    malformed byte sequences is rejected (and the reason recorded) rather
    than silently converted into valid-looking-but-corrupted text.
    """


def decode_text(raw_bytes: bytes) -> str:
    """Strictly decode uploaded bytes as UTF-8 text.

    Evidence formats supported in Phase 1 (JSON/CSV/TXT/LOG) are all
    expected to be UTF-8 (optionally with a BOM). Anything that isn't -
    binary data mislabeled with a text extension, a non-UTF-8 legacy
    encoding, truncated multi-byte sequences, etc. - raises `EncodingError`
    with the exact byte offset and reason, which callers propagate up so
    the failure is recorded on the evidence file and surfaced through the
    API rather than hidden.
    """
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise EncodingError(
            f"File is not valid UTF-8 text: invalid byte sequence at position {exc.start} ({exc.reason})"
        ) from exc


@dataclass
class NormalizedEventDraft:
    """One canonical forensic event, prior to DB persistence/triage."""

    timestamp: str | None = None
    event_type: str | None = None
    host: str | None = None
    user: str | None = None

    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None

    process_name: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    file_path: str | None = None
    hashes: dict[str, str] = field(default_factory=dict)  # e.g. {"sha256": "...", "md5": "..."}

    event_id: str | None = None        # source system's own event/record ID (e.g. Windows Event ID)
    provider: str | None = None        # e.g. "Microsoft-Windows-Sysmon", "sshd"
    log_source: str | None = None      # logical origin, e.g. "windows_security", "auth.log", "firewall"

    raw_event_id: str | None = None    # VeriTrace-internal identifier for provenance (e.g. "line-42")
    raw_event: dict[str, Any] = field(default_factory=dict)


@dataclass
class ParseIssue:
    """A single rejected/malformed record. Never dropped without a trace."""

    location: str          # e.g. "line 14", "row 3", "record index 2"
    reason: str
    raw_fragment: str | None = None  # short, truncated excerpt of the offending input, for triage


@dataclass
class ParseResult:
    """
    What every parser returns. Required by project spec section "PARSER
    ARCHITECTURE": each parser must report records processed / accepted /
    rejected, plus parsing errors and warnings - never a silent drop.
    """

    events: list[NormalizedEventDraft] = field(default_factory=list)
    records_processed: int = 0
    records_accepted: int = 0
    records_rejected: int = 0
    errors: list[ParseIssue] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def reject(self, location: str, reason: str, raw_fragment: str | None = None) -> None:
        self.records_processed += 1
        self.records_rejected += 1
        fragment = (raw_fragment or "")[:200]
        self.errors.append(ParseIssue(location=location, reason=reason, raw_fragment=fragment or None))

    def accept(self, draft: NormalizedEventDraft) -> None:
        self.records_processed += 1
        self.records_accepted += 1
        self.events.append(draft)


class BaseParser(ABC):
    """All parsers implement parse(raw_bytes) -> ParseResult."""

    #: Short machine-readable name used in warnings/errors and logs.
    format_name: str = "base"

    @abstractmethod
    def parse(self, raw_bytes: bytes) -> ParseResult:
        raise NotImplementedError

    @staticmethod
    def _get_first(record: dict, *keys: str):
        """Helper: return the first present, non-empty key from a record,
        so parsers tolerate slightly different field naming conventions
        across log sources (e.g. 'src_ip' vs 'source_ip')."""
        for key in keys:
            if key in record and record[key] not in (None, ""):
                return record[key]
        return None

    @staticmethod
    def _get_int(record: dict, *keys: str) -> int | None:
        value = BaseParser._get_first(record, *keys)
        if value is None:
            return None
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _get_hashes(record: dict) -> dict[str, str]:
        """Collects any of the common hash-algorithm fields present on a record."""
        hashes: dict[str, str] = {}
        for algo, keys in (
            ("md5", ("md5", "hash_md5", "md5_hash")),
            ("sha1", ("sha1", "hash_sha1", "sha1_hash")),
            ("sha256", ("sha256", "hash_sha256", "sha256_hash", "file_hash")),
        ):
            value = BaseParser._get_first(record, *keys)
            if value:
                hashes[algo] = str(value)
        return hashes
