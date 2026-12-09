"""
Deterministic conversion of Phase 1 records to embedding text (Phase 2.1).

Rules:
  * Pure functions: same record in -> byte-identical text out. No clock, no
    randomness, no I/O.
  * Only fields that exist on the record are emitted, as ``label: value`` lines in
    a fixed order. Absent / blank fields are omitted entirely.
  * No narrative, no interpretation. The text never says what an attacker "did";
    it restates recorded values.
  * Derived Phase 1 judgements (severity, risk_score, matched_rules,
    triage_reasons) are NOT included. They are rule-engine output, not evidence,
    and embedding them would bake heuristics into semantic search.
  * Values are not truncated here; the embedding model applies its own max
    sequence length (see ``EmbeddingModelInfo.max_seq_length``).
"""
from datetime import datetime, timezone

from app.models.entity import Entity
from app.models.forensic_event import ForensicEvent
from app.models.relationship import Relationship

# (label, ForensicEvent attribute) in emission order.
EVENT_TEXT_FIELDS: tuple[tuple[str, str], ...] = (
    ("timestamp", "timestamp"),
    ("event_type", "event_type"),
    ("host", "host"),
    ("user", "user"),
    ("process_name", "process_name"),
    ("parent_process", "parent_process"),
    ("command_line", "command_line"),
    ("file_path", "file_path"),
    ("source_ip", "source_ip"),
    ("source_port", "source_port"),
    ("destination_ip", "destination_ip"),
    ("destination_port", "destination_port"),
    ("protocol", "protocol"),
    ("provider", "provider"),
    ("log_source", "log_source"),
    ("event_id", "event_id"),
)


def _format_value(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    text = str(value).strip()
    return text or None


def _format_hashes(hashes) -> str | None:
    if not hashes or not isinstance(hashes, dict):
        return None
    parts = []
    for algo in sorted(hashes, key=str):
        value = _format_value(hashes[algo])
        if value:
            parts.append(f"{str(algo).strip()}={value}")
    return ", ".join(parts) or None


def event_to_text(event: ForensicEvent) -> str:
    """Embedding text for a ForensicEvent. Returns "" if it has no embeddable fields."""
    lines: list[str] = []
    for label, attr in EVENT_TEXT_FIELDS:
        value = _format_value(getattr(event, attr, None))
        if value is not None:
            lines.append(f"{label}: {value}")
        if label == "file_path":
            hashes = _format_hashes(getattr(event, "hashes", None))
            if hashes is not None:
                lines.append(f"hashes: {hashes}")
    return "\n".join(lines)


def relationship_to_text(relationship: Relationship, source: Entity, target: Entity) -> str:
    """Embedding text for a Relationship edge, stated exactly as stored."""
    lines = [
        f"relationship_type: {relationship.relationship_type}",
        f"source_entity: {source.entity_type} {source.name}",
        f"target_entity: {target.entity_type} {target.name}",
    ]
    return "\n".join(lines)
