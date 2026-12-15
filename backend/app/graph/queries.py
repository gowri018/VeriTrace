"""
Knowledge Graph Queries (Phase 2 Module 3 & Module 6).

Provides clean, backend-agnostic graph query functions:
  - create_entity
  - create_relationship
  - find_entity
  - find_neighbors
  - find_path
  - find_attack_path
  - find_events_associated_with_entity

Plus forensic investigation query helpers:
  - find_events_for_host
  - find_processes_executed_by_user
  - find_processes_spawned_by
  - find_network_connections_for_process
  - find_paths_between_entities
  - find_events_surrounding_process
"""
from __future__ import annotations

import hashlib
from datetime import timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.graph.entity_service import SEVERITY_RANK
from app.graph.graph_service import (
    GraphBackend,
    NeighborHit,
    _events_for_entity,
    get_graph_backend,
)
from app.models.entity import Entity
from app.models.forensic_event import ForensicEvent
from app.models.relationship import Relationship
from app.schemas.graph import (
    AttackPathOut,
    AttackPathStepOut,
    EntityOut,
)


def _entity_out(e: Entity, events: list[ForensicEvent] | None = None) -> EntityOut:
    if events is not None and events:
        max_sev = max(events, key=lambda ev: (_SEVERITY_RANK.get(ev.severity, 0), ev.risk_score or 0)).severity
        max_risk = max((ev.risk_score or 0) for ev in events)
        ev_ids = [ev.id for ev in events]
        ev_count = len(events)
    else:
        max_sev = e.max_severity or "informational"
        max_risk = e.risk_score or 0
        ev_ids = list(e.source_event_ids or [])
        ev_count = e.event_count or len(ev_ids)
    return EntityOut(
        id=e.id,
        investigation_id=e.investigation_id,
        entity_type=e.entity_type,
        name=e.name,
        first_seen=e.first_seen,
        last_seen=e.last_seen,
        risk_score=max_risk,
        max_severity=max_sev,
        event_count=ev_count,
        source_event_ids=ev_ids,
    )


def create_entity(
    db: Session,
    investigation_id: str,
    entity_type: str,
    name: str,
    *,
    backend: GraphBackend | None = None,
    **kwargs,
) -> Entity | None:
    gb = backend or get_graph_backend()
    return gb.create_entity(db, investigation_id, entity_type, name, **kwargs)


def create_relationship(
    db: Session,
    investigation_id: str,
    source: Entity,
    target: Entity,
    relationship_type: str,
    *,
    backend: GraphBackend | None = None,
    **kwargs,
) -> Relationship | None:
    gb = backend or get_graph_backend()
    return gb.create_relationship(db, investigation_id, source, target, relationship_type, **kwargs)


def find_entity(
    db: Session,
    investigation_id: str,
    *,
    entity_id: str | None = None,
    entity_type: str | None = None,
    name: str | None = None,
    backend: GraphBackend | None = None,
) -> Entity | None:
    gb = backend or get_graph_backend()
    return gb.find_entity(db, investigation_id, entity_id=entity_id, entity_type=entity_type, name=name)


def find_neighbors(
    db: Session,
    investigation_id: str,
    entity_id: str,
    *,
    direction: str = "both",
    relationship_types: set[str] | None = None,
    max_depth: int = 1,
    backend: GraphBackend | None = None,
) -> list[NeighborHit]:
    gb = backend or get_graph_backend()
    return gb.find_neighbors(
        db,
        investigation_id,
        entity_id,
        direction=direction,
        relationship_types=relationship_types,
        max_depth=max_depth,
    )


def find_path(
    db: Session,
    investigation_id: str,
    source_entity_id: str,
    target_entity_id: str,
    *,
    max_depth: int = 6,
    directed: bool = False,
    backend: GraphBackend | None = None,
) -> list[AttackPathOut]:
    gb = backend or get_graph_backend()
    raw_paths = gb.find_path(
        db,
        investigation_id,
        source_entity_id,
        target_entity_id,
        max_depth=max_depth,
        directed=directed,
    )
    return [_build_attack_path_out(db, investigation_id, p) for p in raw_paths]


def find_events_associated_with_entity(
    db: Session,
    investigation_id: str,
    entity_id: str,
    *,
    backend: GraphBackend | None = None,
) -> list[ForensicEvent]:
    gb = backend or get_graph_backend()
    return gb.find_events_associated_with_entity(db, investigation_id, entity_id)


def _build_attack_path_out(
    db: Session,
    investigation_id: str,
    steps_raw: list[tuple[Entity, Relationship, Entity, str]],
) -> AttackPathOut:
    nodes_seq: list[Entity] = [steps_raw[0][0]]
    steps_out: list[AttackPathStepOut] = []
    max_sev = "informational"
    max_risk = 0

    event_ids = {rel.source_event_id for _, rel, _, _ in steps_raw if rel.source_event_id}
    events_by_id = {
        e.id: e
        for e in db.scalars(
            select(ForensicEvent).where(ForensicEvent.investigation_id == investigation_id, ForensicEvent.id.in_(event_ids))
        )
    } if event_ids else {}

    for src, rel, tgt, direction in steps_raw:
        nodes_seq.append(tgt)
        ev = events_by_id.get(rel.source_event_id or "")
        if ev is not None:
            if SEVERITY_RANK.get(ev.severity, 0) > SEVERITY_RANK.get(max_sev, 0):
                max_sev = ev.severity
            max_risk = max(max_risk, ev.risk_score or 0)
        for ent in (src, tgt):
            if SEVERITY_RANK.get(ent.max_severity or "informational", 0) > SEVERITY_RANK.get(max_sev, 0):
                max_sev = ent.max_severity
            max_risk = max(max_risk, ent.risk_score or 0)
        steps_out.append(
            AttackPathStepOut(
                from_entity_id=src.id,
                from_entity_type=src.entity_type,
                from_entity_name=src.name,
                relationship_id=rel.id,
                relationship_type=rel.relationship_type,
                to_entity_id=tgt.id,
                to_entity_type=tgt.entity_type,
                to_entity_name=tgt.name,
                direction=direction,
                source_event_id=rel.source_event_id,
                timestamp=rel.timestamp,
                confidence=rel.confidence if rel.confidence is not None else 1.0,
            )
        )

    summary_parts = [f"{nodes_seq[0].name} ({nodes_seq[0].entity_type})"]
    for st in steps_out:
        arrow = f"-[{st.relationship_type}]->" if st.direction == "forward" else f"<-[{st.relationship_type}]-"
        summary_parts.append(f"{arrow} {st.to_entity_name} ({st.to_entity_type})")
    summary = " ".join(summary_parts)

    path_sig = "|".join(f"{s.from_entity_id}:{s.relationship_id}:{s.to_entity_id}" for s in steps_out)
    path_id = hashlib.sha256(path_sig.encode("utf-8")).hexdigest()[:16]
    # Score blends severity/risk + causal chain length
    score = round(min(1.0, (max_risk / 100.0) * 0.65 + min(len(steps_out), 6) / 6.0 * 0.35), 4)

    return AttackPathOut(
        path_id=path_id,
        nodes=[_entity_out(n) for n in nodes_seq],
        steps=steps_out,
        score=score,
        max_severity=max_sev,
        summary=summary,
    )


def find_attack_path(
    db: Session,
    investigation_id: str,
    *,
    start_entity_id: str | None = None,
    target_entity_id: str | None = None,
    max_depth: int = 8,
    max_paths: int = 5,
) -> list[AttackPathOut]:
    """Discovers causal multi-hop attack chains in the investigation's knowledge graph.

    Follows directed causal relationships (`logged_into`, `executed`, `spawned`,
    `connected_to`, `downloaded`, `created`, `modified`) and ranks chains by
    severity/risk and length, suppressing strict prefixes of longer paths.
    """
    entities = {
        e.id: e
        for e in db.scalars(select(Entity).where(Entity.investigation_id == investigation_id))
    }
    if not entities:
        return []

    causal_types = {"logged_into", "executed", "spawned", "connected_to", "downloaded", "created", "modified"}
    rels = [
        r
        for r in db.scalars(
            select(Relationship)
            .where(Relationship.investigation_id == investigation_id)
            .order_by(Relationship.timestamp.asc(), Relationship.id.asc())
        )
        if r.relationship_type in causal_types
        and r.source_entity_id in entities
        and r.target_entity_id in entities
    ]
    if not rels:
        return []

    adj: dict[str, list[tuple[str, Relationship]]] = {}
    in_degree: dict[str, int] = {eid: 0 for eid in entities}
    for rel in rels:
        adj.setdefault(rel.source_entity_id, []).append((rel.target_entity_id, rel))
        in_degree[rel.target_entity_id] = in_degree.get(rel.target_entity_id, 0) + 1

    if start_entity_id and start_entity_id in entities:
        starts = [entities[start_entity_id]]
    else:
        # Prefer user/host origins or zero-in-degree nodes
        starts = sorted(
            [e for e in entities.values() if e.entity_type in {"user", "host"} or in_degree.get(e.id, 0) == 0],
            key=lambda e: (0 if e.entity_type == "user" else 1 if e.entity_type == "host" else 2, e.name.lower()),
        )
        if not starts:
            starts = list(entities.values())[:5]

    raw_chains: list[list[tuple[Entity, Relationship, Entity, str]]] = []

    def dfs(curr_id: str, path: list[tuple[Entity, Relationship, Entity, str]], visited: set[str]) -> None:
        if len(raw_chains) >= 40:
            return
        if target_entity_id and curr_id == target_entity_id and path:
            raw_chains.append(list(path))
            return
        outgoing = [edge for edge in adj.get(curr_id, []) if edge[0] not in visited]
        if not outgoing or len(path) >= max_depth:
            if not target_entity_id and len(path) >= 2:
                raw_chains.append(list(path))
            return
        for nxt_id, rel in outgoing:
            step = (entities[curr_id], rel, entities[nxt_id], "forward")
            path.append(step)
            visited.add(nxt_id)
            dfs(nxt_id, path, visited)
            visited.remove(nxt_id)
            path.pop()

    for s in starts:
        dfs(s.id, [], {s.id})

    if not raw_chains:
        return []

    built = [_build_attack_path_out(db, investigation_id, c) for c in raw_chains]
    built.sort(
        key=lambda p: (
            -SEVERITY_RANK.get(p.max_severity, 0),
            -p.score,
            -len(p.steps),
            p.path_id,
        )
    )

    # Deduplicate and suppress strict prefixes of higher-ranked/longer chains
    selected: list[AttackPathOut] = []
    seen_sigs: set[tuple[str, ...]] = set()
    for p in built:
        sig = tuple(s.relationship_id for s in p.steps)
        if sig in seen_sigs:
            continue
        if any(len(sig) < len(other) and other[: len(sig)] == sig for other in seen_sigs):
            continue
        seen_sigs.add(sig)
        selected.append(p)
        if len(selected) >= max_paths:
            break
    return selected


# --------------------------------------------------------------------------- #
# Module 6 Forensic Graph Query Helpers
# --------------------------------------------------------------------------- #
def find_events_for_host(db: Session, investigation_id: str, host_name: str) -> list[ForensicEvent]:
    """Find all events related to HOST-01 (via graph entity + direct column lookup)."""
    host = find_entity(db, investigation_id, entity_type="host", name=host_name)
    if host is not None:
        return _events_for_entity(db, investigation_id, host)
    return list(
        db.scalars(
            select(ForensicEvent)
            .where(ForensicEvent.investigation_id == investigation_id, func.lower(ForensicEvent.host) == host_name.strip().lower())
            .order_by(ForensicEvent.timestamp.asc(), ForensicEvent.id.asc())
        )
    )


def find_processes_executed_by_user(db: Session, investigation_id: str, user_name: str) -> list[Entity]:
    """Find all processes executed by USER-A (via User -> Host -> Process graph traversal + events)."""
    user = find_entity(db, investigation_id, entity_type="user", name=user_name)
    proc_map: dict[str, Entity] = {}
    if user is not None:
        # Graph traversal: user -[logged_into]-> host -[executed]-> process
        host_hits = find_neighbors(db, investigation_id, user.id, direction="outbound", relationship_types={"logged_into"}, max_depth=1)
        for h in host_hits:
            proc_hits = find_neighbors(db, investigation_id, h.entity.id, direction="outbound", relationship_types={"executed"}, max_depth=1)
            for p in proc_hits:
                if p.entity.entity_type == "process":
                    proc_map[p.entity.id] = p.entity
        # Filter down or augment from actual user events so shared hosts don't hide user-specific processes
        events = _events_for_entity(db, investigation_id, user)
        user_proc_names = {
            (ev.process_name or "").strip().lower()
            for ev in events
            if ev.process_name
        }
        if user_proc_names:
            for e in db.scalars(
                select(Entity).where(
                    Entity.investigation_id == investigation_id,
                    Entity.entity_type == "process",
                    func.lower(Entity.name).in_(list(user_proc_names)),
                )
            ):
                proc_map[e.id] = e
    return sorted(proc_map.values(), key=lambda e: (e.name.lower(), e.id))


def find_processes_spawned_by(db: Session, investigation_id: str, process_name: str) -> list[Entity]:
    """Find processes spawned by a parent process (e.g. PowerShell or Winword)."""
    parent = find_entity(db, investigation_id, entity_type="process", name=process_name)
    if parent is None and "." not in process_name:
        parent = find_entity(db, investigation_id, entity_type="process", name=f"{process_name}.exe")
    if parent is None:
        return []
    hits = find_neighbors(db, investigation_id, parent.id, direction="outbound", relationship_types={"spawned"}, max_depth=2)
    seen: dict[str, Entity] = {}
    for h in hits:
        if h.entity.entity_type == "process":
            seen[h.entity.id] = h.entity
    return sorted(seen.values(), key=lambda e: (e.name.lower(), e.id))


def find_network_connections_for_process(
    db: Session, investigation_id: str, process_name: str
) -> list[tuple[Entity, Relationship, ForensicEvent | None]]:
    """Find network connections (IP / Domain) associated with PROCESS-X."""
    proc = find_entity(db, investigation_id, entity_type="process", name=process_name)
    if proc is None and "." not in process_name:
        proc = find_entity(db, investigation_id, entity_type="process", name=f"{process_name}.exe")
    if proc is None:
        return []
    hits = find_neighbors(db, investigation_id, proc.id, direction="outbound", relationship_types={"connected_to"}, max_depth=1)
    # Also traverse through Encoded Command event nodes attached to this process
    encoded_hits = find_neighbors(db, investigation_id, proc.id, direction="outbound", relationship_types={"executed"}, max_depth=1)
    for eh in encoded_hits:
        if eh.entity.entity_type == "event":
            hits.extend(
                find_neighbors(db, investigation_id, eh.entity.id, direction="outbound", relationship_types={"connected_to"}, max_depth=1)
            )
    ev_ids = {h.relationship.source_event_id for h in hits if h.relationship.source_event_id}
    events = {
        e.id: e
        for e in db.scalars(select(ForensicEvent).where(ForensicEvent.investigation_id == investigation_id, ForensicEvent.id.in_(ev_ids)))
    } if ev_ids else {}
    out: list[tuple[Entity, Relationship, ForensicEvent | None]] = []
    seen_rel: set[str] = set()
    for h in hits:
        if h.entity.entity_type in {"ip", "domain"} and h.relationship.id not in seen_rel:
            seen_rel.add(h.relationship.id)
            out.append((h.entity, h.relationship, events.get(h.relationship.source_event_id or "")))
    return out


def find_paths_between_entities(
    db: Session,
    investigation_id: str,
    source_name: str,
    target_name: str,
    *,
    max_depth: int = 6,
) -> list[AttackPathOut]:
    """Find paths between two entities identified by name or type:name (e.g. USER and IP)."""
    src = find_entity(db, investigation_id, name=source_name)
    tgt = find_entity(db, investigation_id, name=target_name)
    if src is None or tgt is None:
        return []
    return find_path(db, investigation_id, src.id, tgt.id, max_depth=max_depth, directed=False)


def find_events_surrounding_process(
    db: Session,
    investigation_id: str,
    process_name: str,
    *,
    window_minutes: int = 15,
) -> list[ForensicEvent]:
    """Find events temporally and structurally surrounding a suspicious process."""
    proc = find_entity(db, investigation_id, entity_type="process", name=process_name)
    if proc is None and "." not in process_name:
        proc = find_entity(db, investigation_id, entity_type="process", name=f"{process_name}.exe")
    if proc is None:
        return []
    proc_events = _events_for_entity(db, investigation_id, proc)
    if not proc_events:
        return []

    hosts = {e.host for e in proc_events if e.host}
    timestamps = [e.timestamp for e in proc_events if e.timestamp is not None]
    matched: dict[str, ForensicEvent] = {e.id: e for e in proc_events}

    if timestamps:
        lo = min(timestamps) - timedelta(minutes=window_minutes)
        hi = max(timestamps) + timedelta(minutes=window_minutes)
        stmt = select(ForensicEvent).where(
            ForensicEvent.investigation_id == investigation_id,
            ForensicEvent.timestamp >= lo,
            ForensicEvent.timestamp <= hi,
        )
        if hosts:
            stmt = stmt.where(or_(ForensicEvent.host.in_(list(hosts)), ForensicEvent.host.is_(None)))
        for ev in db.scalars(stmt):
            matched[ev.id] = ev

    return sorted(
        matched.values(),
        key=lambda e: (e.timestamp is None, e.timestamp.timestamp() if e.timestamp else 0.0, e.id),
    )
