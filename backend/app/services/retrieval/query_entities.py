"""
Query entity resolution (Phase 2.4).

    query text -> candidate tokens -> lookup in THIS investigation's Entity table -> matches

What it does
------------
Finds concrete entities named in the query - IP address, hostname, username, process, domain, hash,
file path, session id - by looking each candidate token up among the investigation's REAL
``Entity`` rows. A hostname or username cannot be recognised by its shape, so resolution is by
LOOKUP, not by pattern: a token is an entity only if that entity exists in the graph.

What it deliberately does not do
--------------------------------
* No fabrication. A token that matches nothing produces no entity and no graph seed. IP-, hash- and
  domain-shaped tokens that are NOT in the graph are reported as ``unresolved`` (transparency only).
* No fuzzy matching, NER, embeddings or LLM. Matching is exact, plus two documented rules that mirror
  how Phase 1 itself defines identity:
    - user/host/process/domain/hash identity is case-insensitive (``entity_service``), so
      "host-a" resolves HOST-A;
    - a bare process name resolves its executable ("powershell" -> powershell.exe), with a lower
      match quality (0.8, see ``scoring.MATCH_QUALITY``).
* Lexical ambiguity is real and unsolved: if the query contains the word "system" and a user named
  SYSTEM exists, that user is matched. Every match reports the exact ``matched_text`` so a consumer
  can see why.
* Every query is scoped by ``investigation_id``; another investigation's entities are unreachable.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.entity import Entity
from app.schemas.hybrid_retrieval import EntityRef, QueryEntityMatch, UnresolvedQueryEntity
from app.services.entity_service import _CASE_INSENSITIVE_ENTITY_TYPES, _DOMAIN_RE  # same definitions Phase 1 used
from app.services.retrieval.scoring import MATCH_QUALITY

MAX_CANDIDATES = 64
MIN_CANDIDATE_CHARS = 2
PROCESS_STEM_EXTENSIONS = (".exe", ".com", ".bat", ".cmd", ".scr", ".msc")

_CASE_INSENSITIVE_TYPES = tuple(sorted(_CASE_INSENSITIVE_ENTITY_TYPES))
_CASE_SENSITIVE_TYPES = ("file", "ip", "session")
_STRIP_CHARS = "\"'`()[]{}<>,;!?"
_QUOTED_RE = re.compile(r"\"([^\"]+)\"|'([^']+)'")
_HASH_RE = re.compile(r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})")
# A domain-shaped token whose "TLD" is really a file extension is a file name, not a domain.
_FILE_EXTENSIONS = frozenset(
    "exe dll sys bat cmd ps1 psm1 vbs vbe js jse wsf hta sct msi msc scr com lnk txt log csv json xml ini cfg conf "
    "dat tmp bin doc docx xls xlsx ppt pptx pdf zip rar tar gz py sh php asp aspx jar class so evtx reg".split()
)


@dataclass
class QueryEntityResolution:
    matches: list[QueryEntityMatch] = field(default_factory=list)
    unresolved: list[UnresolvedQueryEntity] = field(default_factory=list)
    candidates_examined: int = 0


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def extract_candidates(query: str) -> list[str]:
    """Candidate entity strings in the query, in first-seen order, de-duplicated, bounded."""
    seen: set[str] = set()
    out: list[str] = []

    def add(text: str | None) -> None:
        if not text:
            return
        text = text.strip()
        if len(text) >= MIN_CANDIDATE_CHARS and text not in seen:
            seen.add(text)
            out.append(text)

    for m in _QUOTED_RE.finditer(query):  # quoted spans (e.g. a file path containing spaces)
        add(m.group(1) or m.group(2))

    for raw in query.split():
        token = raw.strip(_STRIP_CHARS)
        if not token:
            continue
        if not _is_ip(token):  # "::1" must keep its colons; "alice:" / "alice." must lose theirs
            token = token.rstrip(".:")
        add(token)
        if "=" in token:  # key=value forms, as in log lines: user=alice
            add(token.split("=", 1)[1].strip(_STRIP_CHARS))
        if "://" in token:  # URL -> host
            try:
                add(urlsplit(token).hostname)
            except ValueError:
                pass
        if "\\" in token or "/" in token:  # path -> basename (a process may be recorded by file name)
            add(re.split(r"[\\/]", token)[-1].strip(_STRIP_CHARS))

    for m in _DOMAIN_RE.finditer(query):  # domains embedded in larger text, e.g. /i:http://evil.example/a.sct
        add(m.group("domain"))
    return out[:MAX_CANDIDATES]


def _detected_kind(text: str) -> str | None:
    if _is_ip(text):
        return "ip"
    if _HASH_RE.fullmatch(text):
        return "hash"
    m = _DOMAIN_RE.fullmatch(text)
    if m and text.rsplit(".", 1)[-1].lower() not in _FILE_EXTENSIONS:
        return "domain"
    return None


def resolve_query_entities(db: Session, investigation_id: str, query: str) -> QueryEntityResolution:
    candidates = extract_candidates(query)
    result = QueryEntityResolution(candidates_examined=len(candidates))
    if not candidates:
        return result

    by_lower: dict[str, str] = {}
    for c in candidates:
        by_lower.setdefault(c.lower(), c)

    found: dict[str, QueryEntityMatch] = {}

    def ref(e: Entity) -> EntityRef:
        return EntityRef(id=e.id, entity_type=e.entity_type, name=e.name)

    # 1. identity-insensitive types (user/host/process/domain/hash)
    rows = db.scalars(
        select(Entity).where(
            Entity.investigation_id == investigation_id,
            Entity.entity_type.in_(_CASE_INSENSITIVE_TYPES),
            func.lower(Entity.name).in_(list(by_lower)),
        )
    ).all()
    for e in rows:
        text = by_lower.get(e.name.lower())
        if text is None:  # SQLite lower() and Python lower() disagree on exotic characters; skip, never guess
            continue
        method = "exact" if text == e.name else "case_insensitive"
        found[e.id] = QueryEntityMatch(entity=ref(e), matched_text=text, match_method=method, match_quality=MATCH_QUALITY[method])

    # 2. case-sensitive types (file/ip/session)
    for e in db.scalars(
        select(Entity).where(
            Entity.investigation_id == investigation_id,
            Entity.entity_type.in_(_CASE_SENSITIVE_TYPES),
            Entity.name.in_(candidates),
        )
    ):
        found[e.id] = QueryEntityMatch(entity=ref(e), matched_text=e.name, match_method="exact", match_quality=MATCH_QUALITY["exact"])

    # 3. process stem: "powershell" -> powershell.exe (only if that entity was not already matched)
    stems = {f"{low}{ext}": text for low, text in by_lower.items() for ext in PROCESS_STEM_EXTENSIONS}
    for e in db.scalars(
        select(Entity).where(
            Entity.investigation_id == investigation_id,
            Entity.entity_type == "process",
            func.lower(Entity.name).in_(list(stems)),
        )
    ):
        text = stems.get(e.name.lower())
        if text is None or e.id in found:
            continue
        found[e.id] = QueryEntityMatch(
            entity=ref(e), matched_text=text, match_method="process_stem", match_quality=MATCH_QUALITY["process_stem"]
        )

    result.matches = sorted(
        found.values(),
        key=lambda m: (-m.match_quality, m.entity.entity_type, m.entity.name.lower(), m.entity.id),
    )

    matched_text = {m.matched_text.lower() for m in result.matches}
    for c in candidates:
        if c.lower() in matched_text:
            continue
        kind = _detected_kind(c)
        if kind:
            result.unresolved.append(UnresolvedQueryEntity(text=c, detected_kind=kind))
    return result
