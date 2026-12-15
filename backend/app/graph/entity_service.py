"""
Deterministic Entity Extraction & CRUD Service (Phase 2 Module 1 & Module 3).

Extracts entities from normalized forensic events without depending on an LLM:
  USER, HOST, PROCESS, FILE, IP_ADDRESS ("ip"), DOMAIN, EVENT, SESSION, HASH.

Every persisted Entity maintains:
  - id, type, name
  - first_seen, last_seen
  - risk information (risk_score, max_severity)
  - source events (event_count, source_event_ids)
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.constants import ENTITY_TYPES
from app.models.entity import Entity
from app.models.forensic_event import ForensicEvent

SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "informational": 0,
}

# Entity types whose identity is case-insensitive in forensic environments.
CASE_INSENSITIVE_ENTITY_TYPES: frozenset[str] = frozenset({"user", "host", "process", "domain", "hash"})

# Map external/uppercase aliases (e.g. IP_ADDRESS, USER) to canonical DB entity_type values.
ENTITY_TYPE_ALIASES: dict[str, str] = {
    "user": "user",
    "host": "host",
    "process": "process",
    "file": "file",
    "ip": "ip",
    "ip_address": "ip",
    "domain": "domain",
    "hash": "hash",
    "session": "session",
    "event": "event",
}

CANONICAL_TYPE_LABELS: dict[str, str] = {
    "user": "USER",
    "host": "HOST",
    "process": "PROCESS",
    "file": "FILE",
    "ip": "IP_ADDRESS",
    "domain": "DOMAIN",
    "hash": "HASH",
    "session": "SESSION",
    "event": "EVENT",
}

_FILE_EXTENSIONS: frozenset[str] = frozenset(
    "exe dll sys bat cmd ps1 psm1 vbs vbe js jse wsf hta sct msi msc scr com lnk txt log csv json xml ini cfg conf "
    "dat tmp bin doc docx xls xlsx ppt pptx pdf zip rar tar gz py sh php asp aspx jar class so evtx reg".split()
)

# Deterministic hostname/domain pattern (supports 2+ labels like evil.com or c2.evil.example.com).
DOMAIN_RE = re.compile(
    r"(?P<scheme>https?://)?(?P<domain>[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SESSION_KEYS = ("session_id", "sessionid", "logon_id", "logonid")
_ENCODED_CMD_RE = re.compile(
    r"(?:^|\s)(?:-enc|-encodedcommand)(?:\s|$)|frombase64string|\bpowershell(?:\.exe)?\s+-e\s+[A-Za-z0-9+/=]{8,}",
    re.IGNORECASE,
)
_DOWNLOAD_MARKERS = ("curl", "wget", "invoke-webrequest", "iwr ", "downloadfile", "downloadstring", "bitsadmin", "certutil")
_OUTFILE_RE = re.compile(r"(?:-outfile|-o|--output)\s+[\"']?([^\s\"']+)[\"']?", re.IGNORECASE)
_URL_FILE_RE = re.compile(r"https?://[^/\s\"']+/([^\s\"'?#]+\.[A-Za-z0-9]{1,8})")
_WIN_OR_UNIX_PATH_RE = re.compile(r"([a-z]:\\[^\s\"']+|/(?:tmp|var|etc|home|users|opt|usr)/[^\s\"']+)", re.IGNORECASE)


@dataclass(frozen=True)
class ExtractedEntitySpec:
    entity_type: str
    name: str
    role: str
    confidence: float = 1.0


@dataclass
class ExtractedEventEntities:
    user: Entity | None = None
    host: Entity | None = None
    process: Entity | None = None
    parent_process: Entity | None = None
    file: Entity | None = None
    source_file_entity: Entity | None = None
    source_ip: Entity | None = None
    destination_ip: Entity | None = None
    domain: Entity | None = None
    session: Entity | None = None
    encoded_command: Entity | None = None
    hashes: list[Entity] = field(default_factory=list)


def normalize_entity_type(entity_type: str) -> str:
    cleaned = (entity_type or "").strip().lower()
    normalized = ENTITY_TYPE_ALIASES.get(cleaned, cleaned)
    if normalized not in ENTITY_TYPES:
        raise ValueError(f"Unsupported entity type '{entity_type}'. Allowed: {', '.join(ENTITY_TYPES)}")
    return normalized


def lookup_key(entity_type: str, name: str) -> str:
    key = name.strip()
    if entity_type in CASE_INSENSITIVE_ENTITY_TYPES:
        key = key.casefold()
    return key


def _is_valid_ip(token: str) -> bool:
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


def extract_domain(*texts: str | None) -> str | None:
    """Returns the first valid domain token found across the given texts, ignoring IPs and filenames."""
    for text in texts:
        if not text:
            continue
        for match in DOMAIN_RE.finditer(text):
            has_scheme = bool(match.group("scheme"))
            candidate = match.group("domain").lower().rstrip(".")
            if "." not in candidate:
                continue
            if _is_valid_ip(candidate):
                continue
            tld = candidate.rsplit(".", 1)[-1]
            if not tld.isalpha() or len(tld) < 2:
                continue
            if not has_scheme and tld in _FILE_EXTENSIONS:
                continue
            return candidate
    return None


def extract_session_id(raw_event: dict | None) -> str | None:
    if not isinstance(raw_event, dict):
        return None
    for source in (raw_event, raw_event.get("parsed_fields") if isinstance(raw_event.get("parsed_fields"), dict) else None):
        if not source:
            continue
        for key in _SESSION_KEYS:
            if source.get(key):
                return str(source[key])
    return None


def has_encoded_command(command_line: str | None) -> bool:
    if not command_line:
        return False
    return bool(_ENCODED_CMD_RE.search(command_line))


def extract_command_ip(command_line: str | None) -> str | None:
    if not command_line:
        return None
    for match in _IPV4_RE.finditer(command_line):
        ip = match.group(0)
        if _is_valid_ip(ip):
            return ip
    return None


def is_download_event(event: ForensicEvent) -> bool:
    et = (event.event_type or "").lower()
    if "download" in et:
        return True
    cmd = (event.command_line or "").lower()
    return any(marker in cmd for marker in _DOWNLOAD_MARKERS)


def extract_file_paths(event: ForensicEvent) -> tuple[str | None, str | None]:
    """Returns (primary_file_path, source_file_path_for_modification)."""
    primary = event.file_path.strip() if event.file_path and event.file_path.strip() else None
    source_file_path: str | None = None

    raw = event.raw_event if isinstance(event.raw_event, dict) else {}
    for key in ("source_file_path", "old_path", "source_path", "original_path"):
        val = raw.get(key)
        if isinstance(val, str) and val.strip():
            source_file_path = val.strip()
            break
    if primary is None:
        for key in ("target_file_path", "new_path", "destination_path", "target_file"):
            val = raw.get(key)
            if isinstance(val, str) and val.strip():
                primary = val.strip()
                break

    if primary is None and event.command_line:
        m = _OUTFILE_RE.search(event.command_line)
        if m:
            primary = m.group(1).strip()
        elif is_download_event(event):
            path_m = _WIN_OR_UNIX_PATH_RE.search(event.command_line)
            if path_m:
                primary = path_m.group(1).strip()
            else:
                url_m = _URL_FILE_RE.search(event.command_line)
                if url_m:
                    primary = url_m.group(1).strip()

    if source_file_path and primary and source_file_path == primary:
        source_file_path = None
    return primary, source_file_path


def _merge_entity_risk_and_provenance(
    entity: Entity,
    ts: datetime | None,
    *,
    event_id: str | None = None,
    severity: str | None = None,
    risk_score: int | None = None,
) -> None:
    if ts is not None:
        if entity.first_seen is None or ts < entity.first_seen:
            entity.first_seen = ts
        if entity.last_seen is None or ts > entity.last_seen:
            entity.last_seen = ts

    if risk_score is not None and risk_score > (entity.risk_score or 0):
        entity.risk_score = risk_score

    if severity and SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(entity.max_severity or "informational", 0):
        entity.max_severity = severity

    if event_id:
        existing_ids = list(entity.source_event_ids or [])
        if event_id not in existing_ids:
            existing_ids.append(event_id)
            entity.source_event_ids = existing_ids
        entity.event_count = len(existing_ids)


def create_entity(
    db: Session,
    investigation_id: str,
    entity_type: str,
    name: str,
    *,
    first_seen: datetime | None = None,
    last_seen: datetime | None = None,
    risk_score: int = 0,
    max_severity: str = "informational",
    source_event_id: str | None = None,
    cache: dict | None = None,
) -> Entity | None:
    """Idempotently creates or updates an Entity within an investigation."""
    if not name or not str(name).strip():
        return None
    norm_type = normalize_entity_type(entity_type)
    clean_name = str(name).strip()
    key_str = lookup_key(norm_type, clean_name)
    cache_key = (norm_type, key_str)

    entity: Entity | None = cache.get(cache_key) if cache is not None else None
    if entity is None:
        stmt = select(Entity).where(Entity.investigation_id == investigation_id, Entity.entity_type == norm_type)
        if norm_type in CASE_INSENSITIVE_ENTITY_TYPES:
            stmt = stmt.filter(func.lower(Entity.name) == key_str)
        else:
            stmt = stmt.filter(Entity.name == clean_name)
        entity = db.execute(stmt).scalar_one_or_none()
        if entity is None:
            entity = Entity(
                investigation_id=investigation_id,
                entity_type=norm_type,
                name=clean_name,
                first_seen=first_seen,
                last_seen=last_seen or first_seen,
                risk_score=risk_score,
                max_severity=max_severity,
                event_count=1 if source_event_id else 0,
                source_event_ids=[source_event_id] if source_event_id else [],
            )
            db.add(entity)
            db.flush()
        if cache is not None:
            cache[cache_key] = entity

    ts = last_seen or first_seen
    _merge_entity_risk_and_provenance(
        entity,
        first_seen,
        event_id=source_event_id,
        severity=max_severity,
        risk_score=risk_score,
    )
    if ts is not None and ts != first_seen:
        _merge_entity_risk_and_provenance(entity, ts)
    return entity


def find_entity(
    db: Session,
    investigation_id: str,
    *,
    entity_id: str | None = None,
    entity_type: str | None = None,
    name: str | None = None,
) -> Entity | None:
    """Find a single Entity inside an investigation by id or (entity_type, name) or name."""
    stmt = select(Entity).where(Entity.investigation_id == investigation_id)
    if entity_id:
        return db.execute(stmt.where(Entity.id == entity_id)).scalar_one_or_none()
    if entity_type:
        norm_type = normalize_entity_type(entity_type)
        stmt = stmt.where(Entity.entity_type == norm_type)
        if name:
            clean = name.strip()
            if norm_type in CASE_INSENSITIVE_ENTITY_TYPES:
                stmt = stmt.where(func.lower(Entity.name) == clean.casefold())
            else:
                stmt = stmt.where(Entity.name == clean)
        return db.execute(stmt).scalar_one_or_none()
    if name:
        clean = name.strip()
        return db.execute(stmt.where(func.lower(Entity.name) == clean.casefold())).scalars().first()
    return None


def extract_entities_from_event(
    db: Session,
    event: ForensicEvent,
    *,
    cache: dict | None = None,
) -> ExtractedEventEntities:
    """Deterministically extract and upsert all entities from a single normalized ForensicEvent."""
    inv_id = event.investigation_id
    ts = event.timestamp
    sev = event.severity or "informational"
    score = event.risk_score or 0

    def upsert(etype: str, val: str | None) -> Entity | None:
        if not val:
            return None
        return create_entity(
            db,
            inv_id,
            etype,
            val,
            first_seen=ts,
            last_seen=ts,
            risk_score=score,
            max_severity=sev,
            source_event_id=event.id,
            cache=cache,
        )

    primary_file, source_file_path = extract_file_paths(event)
    dst_ip_val = event.destination_ip or extract_command_ip(event.command_line)
    domain_val = extract_domain(event.command_line, event.file_path)
    session_val = extract_session_id(event.raw_event)
    encoded_val = "Encoded Command" if has_encoded_command(event.command_line) else None

    extracted = ExtractedEventEntities(
        user=upsert("user", event.user),
        host=upsert("host", event.host),
        process=upsert("process", event.process_name),
        parent_process=upsert("process", event.parent_process),
        file=upsert("file", primary_file),
        source_file_entity=upsert("file", source_file_path),
        source_ip=upsert("ip", event.source_ip),
        destination_ip=upsert("ip", dst_ip_val),
        domain=upsert("domain", domain_val),
        session=upsert("session", session_val),
        encoded_command=upsert("event", encoded_val),
    )

    for _algo, value in (event.hashes or {}).items():
        h = upsert("hash", value)
        if h is not None:
            extracted.hashes.append(h)

    return extracted


class EntityExtractionService:
    """Reusable deterministic entity extraction service (Module 1)."""

    def extract_for_event(self, db: Session, event: ForensicEvent, cache: dict | None = None) -> ExtractedEventEntities:
        return extract_entities_from_event(db, event, cache=cache)

    def create_entity(self, db: Session, investigation_id: str, entity_type: str, name: str, **kwargs) -> Entity | None:
        return create_entity(db, investigation_id, entity_type, name, **kwargs)

    def find_entity(self, db: Session, investigation_id: str, **kwargs) -> Entity | None:
        return find_entity(db, investigation_id, **kwargs)
