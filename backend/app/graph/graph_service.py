"""
Knowledge Graph Service & Backend Abstraction (Phase 2 Module 3).

Provides a clean `GraphBackend` abstraction:
  - `Neo4jGraphBackend`: used when NEO4J_URI is configured and reachable.
  - `SQLAlchemyGraphBackend`: development/test fallback backed by SQLAlchemy + NetworkX.

Nothing in the application is hardwired directly to Neo4j; callers use
`get_graph_backend()` or the functions in `app.graph.queries` / `build_investigation_graph`.
"""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.graph.entity_service import (
    CASE_INSENSITIVE_ENTITY_TYPES as _CASE_INSENSITIVE_ENTITY_TYPES,
    SEVERITY_RANK as _SEVERITY_RANK,
    create_entity as _create_entity,
    extract_domain,
    extract_session_id,
    find_entity as _find_entity,
    has_encoded_command,
)
from app.graph.relationship_service import create_relationship as _create_relationship
from app.models.entity import Entity
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.models.relationship import Relationship
from app.schemas.graph import GraphEdge, GraphNode, InvestigationGraph

logger = logging.getLogger(__name__)

_ENTITY_EVENT_COLUMNS = {
    "user": (ForensicEvent.user,),
    "host": (ForensicEvent.host,),
    "process": (ForensicEvent.process_name, ForensicEvent.parent_process),
    "file": (ForensicEvent.file_path,),
    "ip": (ForensicEvent.source_ip, ForensicEvent.destination_ip),
}


@dataclass(frozen=True)
class NeighborHit:
    entity: Entity
    relationship: Relationship
    direction: str  # "outbound" | "inbound"


def _events_for_entity(db: Session, investigation_id: str, entity: Entity) -> list[ForensicEvent]:
    """Return all ForensicEvent rows in this investigation associated with `entity`."""
    columns = _ENTITY_EVENT_COLUMNS.get(entity.entity_type)
    matched: dict[str, ForensicEvent] = {}

    if columns:
        if entity.entity_type in _CASE_INSENSITIVE_ENTITY_TYPES:
            name_match = or_(*(func.lower(col) == entity.name.lower() for col in columns))
        else:
            name_match = or_(*(col == entity.name for col in columns))
        for ev in db.scalars(
            select(ForensicEvent).where(ForensicEvent.investigation_id == investigation_id, name_match)
        ):
            matched[ev.id] = ev

    # Include events recorded in entity.source_event_ids or referenced by relationships
    # (covers domain, session, hash, event, and command-extracted file/ip entities).
    extra_ids = set(entity.source_event_ids or [])
    rel_event_ids = db.scalars(
        select(Relationship.source_event_id).where(
            Relationship.investigation_id == investigation_id,
            Relationship.source_event_id.is_not(None),
            or_(Relationship.source_entity_id == entity.id, Relationship.target_entity_id == entity.id),
        )
    ).all()
    extra_ids.update(eid for eid in rel_event_ids if eid)
    missing_ids = [eid for eid in extra_ids if eid not in matched]
    if missing_ids:
        for ev in db.scalars(
            select(ForensicEvent).where(
                ForensicEvent.investigation_id == investigation_id,
                ForensicEvent.id.in_(missing_ids),
            )
        ):
            matched[ev.id] = ev

    # Fallback deterministic scan for legacy rows lacking source_event_ids
    if not matched and entity.entity_type in {"domain", "hash", "session", "event"}:
        all_events = db.scalars(
            select(ForensicEvent).where(ForensicEvent.investigation_id == investigation_id)
        ).all()
        for ev in all_events:
            if entity.entity_type == "domain" and extract_domain(ev.command_line, ev.file_path) == entity.name.lower():
                matched[ev.id] = ev
            elif entity.entity_type == "session" and extract_session_id(ev.raw_event) == entity.name:
                matched[ev.id] = ev
            elif entity.entity_type == "hash" and any(str(v).strip().lower() == entity.name.lower() for v in (ev.hashes or {}).values()):
                matched[ev.id] = ev
            elif entity.entity_type == "event" and entity.name == "Encoded Command" and has_encoded_command(ev.command_line):
                matched[ev.id] = ev

    return sorted(
        matched.values(),
        key=lambda e: (e.timestamp is None, e.timestamp.timestamp() if e.timestamp else 0.0, e.id),
    )


def _entity_event_stats(db: Session, investigation_id: str, entity: Entity) -> tuple[int, str, int, list[str], list[str]]:
    """Returns (event_count, max_severity, max_risk_score, source_event_ids, evidence_filenames)."""
    events = _events_for_entity(db, investigation_id, entity)
    if not events:
        return (
            entity.event_count or 0,
            entity.max_severity or "informational",
            entity.risk_score or 0,
            list(entity.source_event_ids or []),
            [],
        )
    max_ev = max(events, key=lambda e: (_SEVERITY_RANK.get(e.severity, 0), e.risk_score or 0))
    max_risk = max((e.risk_score or 0) for e in events)
    ev_ids = [e.id for e in events]
    prov_files = sorted({e.source_file for e in events if e.source_file})
    return len(events), max_ev.severity, max_risk, ev_ids, prov_files


class GraphBackend(ABC):
    """Abstract Knowledge Graph storage/query backend."""

    backend_name: str = "abstract"

    @abstractmethod
    def create_entity(self, db: Session, investigation_id: str, entity_type: str, name: str, **kwargs) -> Entity | None:
        ...

    @abstractmethod
    def create_relationship(
        self,
        db: Session,
        investigation_id: str,
        source: Entity,
        target: Entity,
        relationship_type: str,
        **kwargs,
    ) -> Relationship | None:
        ...

    @abstractmethod
    def find_entity(
        self,
        db: Session,
        investigation_id: str,
        *,
        entity_id: str | None = None,
        entity_type: str | None = None,
        name: str | None = None,
    ) -> Entity | None:
        ...

    @abstractmethod
    def find_neighbors(
        self,
        db: Session,
        investigation_id: str,
        entity_id: str,
        *,
        direction: str = "both",
        relationship_types: set[str] | None = None,
        max_depth: int = 1,
    ) -> list[NeighborHit]:
        ...

    @abstractmethod
    def find_path(
        self,
        db: Session,
        investigation_id: str,
        source_entity_id: str,
        target_entity_id: str,
        *,
        max_depth: int = 6,
        directed: bool = False,
    ) -> list[list[tuple[Entity, Relationship, Entity, str]]]:
        ...

    @abstractmethod
    def find_events_associated_with_entity(
        self,
        db: Session,
        investigation_id: str,
        entity_id: str,
    ) -> list[ForensicEvent]:
        ...

    def build_graph(self, db: Session, investigation_id: str) -> InvestigationGraph:
        return build_investigation_graph(db, investigation_id, backend_name=self.backend_name)


class SQLAlchemyGraphBackend(GraphBackend):
    """Development/production-ready relational + in-memory graph traversal backend."""

    backend_name: str = "sqlalchemy"

    def create_entity(self, db: Session, investigation_id: str, entity_type: str, name: str, **kwargs) -> Entity | None:
        return _create_entity(db, investigation_id, entity_type, name, **kwargs)

    def create_relationship(
        self,
        db: Session,
        investigation_id: str,
        source: Entity,
        target: Entity,
        relationship_type: str,
        **kwargs,
    ) -> Relationship | None:
        return _create_relationship(db, investigation_id, source, target, relationship_type, **kwargs)

    def find_entity(
        self,
        db: Session,
        investigation_id: str,
        *,
        entity_id: str | None = None,
        entity_type: str | None = None,
        name: str | None = None,
    ) -> Entity | None:
        return _find_entity(db, investigation_id, entity_id=entity_id, entity_type=entity_type, name=name)

    def find_neighbors(
        self,
        db: Session,
        investigation_id: str,
        entity_id: str,
        *,
        direction: str = "both",
        relationship_types: set[str] | None = None,
        max_depth: int = 1,
    ) -> list[NeighborHit]:
        entities = {
            e.id: e
            for e in db.scalars(select(Entity).where(Entity.investigation_id == investigation_id))
        }
        if entity_id not in entities:
            return []
        rels = list(
            db.scalars(
                select(Relationship)
                .where(Relationship.investigation_id == investigation_id)
                .order_by(Relationship.timestamp.asc(), Relationship.id.asc())
            )
        )
        visited_entities = {entity_id}
        frontier = [entity_id]
        hits: list[NeighborHit] = []
        seen_rel_ids: set[str] = set()

        for _depth in range(max(1, max_depth)):
            if not frontier:
                break
            frontier_set = set(frontier)
            next_frontier: list[str] = []
            for rel in rels:
                if relationship_types and rel.relationship_type not in relationship_types:
                    continue
                if rel.id in seen_rel_ids:
                    continue
                match_out = direction in ("both", "outbound") and rel.source_entity_id in frontier_set
                match_in = direction in ("both", "inbound") and rel.target_entity_id in frontier_set
                if not (match_out or match_in):
                    continue
                other_id = rel.target_entity_id if match_out else rel.source_entity_id
                other = entities.get(other_id)
                if other is None:
                    continue
                seen_rel_ids.add(rel.id)
                hits.append(
                    NeighborHit(
                        entity=other,
                        relationship=rel,
                        direction="outbound" if match_out else "inbound",
                    )
                )
                if other_id not in visited_entities:
                    visited_entities.add(other_id)
                    next_frontier.append(other_id)
            frontier = next_frontier
        return hits

    def find_path(
        self,
        db: Session,
        investigation_id: str,
        source_entity_id: str,
        target_entity_id: str,
        *,
        max_depth: int = 6,
        directed: bool = False,
    ) -> list[list[tuple[Entity, Relationship, Entity, str]]]:
        entities = {
            e.id: e
            for e in db.scalars(select(Entity).where(Entity.investigation_id == investigation_id))
        }
        if source_entity_id not in entities or target_entity_id not in entities:
            return []
        if source_entity_id == target_entity_id:
            return []

        rels = list(
            db.scalars(
                select(Relationship)
                .where(Relationship.investigation_id == investigation_id)
                .order_by(Relationship.timestamp.asc(), Relationship.id.asc())
            )
        )
        adj: dict[str, list[tuple[str, Relationship, str]]] = {}
        for rel in rels:
            if rel.source_entity_id not in entities or rel.target_entity_id not in entities:
                continue
            adj.setdefault(rel.source_entity_id, []).append((rel.target_entity_id, rel, "forward"))
            if not directed:
                adj.setdefault(rel.target_entity_id, []).append((rel.source_entity_id, rel, "reverse"))

        # BFS for shortest and near-shortest simple paths (bounded)
        found_paths: list[list[tuple[Entity, Relationship, Entity, str]]] = []
        queue: deque[tuple[str, list[tuple[Entity, Relationship, Entity, str]], set[str]]] = deque()
        queue.append((source_entity_id, [], {source_entity_id}))
        best_len: int | None = None

        while queue and len(found_paths) < 5:
            curr_id, path, visited = queue.popleft()
            if best_len is not None and len(path) >= best_len:
                continue
            if len(path) >= max_depth:
                continue
            for nxt_id, rel, direction in adj.get(curr_id, []):
                if nxt_id in visited:
                    continue
                step = (entities[curr_id], rel, entities[nxt_id], direction)
                new_path = [*path, step]
                if nxt_id == target_entity_id:
                    found_paths.append(new_path)
                    best_len = len(new_path) if best_len is None else min(best_len, len(new_path))
                    if len(found_paths) >= 5:
                        break
                else:
                    queue.append((nxt_id, new_path, visited | {nxt_id}))
        return found_paths

    def find_events_associated_with_entity(
        self,
        db: Session,
        investigation_id: str,
        entity_id: str,
    ) -> list[ForensicEvent]:
        entity = _find_entity(db, investigation_id, entity_id=entity_id)
        if entity is None:
            return []
        return _events_for_entity(db, investigation_id, entity)


class Neo4jGraphBackend(SQLAlchemyGraphBackend):
    """Neo4j-backed Knowledge Graph implementation using the `neo4j` Bolt driver.

    Mirrors investigation entities & relationships into Neo4j labeled nodes
    (`:ForensicEntity`) and typed directed edges, while keeping SQLAlchemy as
    the authoritative transactional record store for forensic provenance.
    """

    backend_name: str = "neo4j"

    def __init__(self, uri: str, user: str, password: str, database: str = "neo4j"):
        from neo4j import GraphDatabase

        self._driver = GraphDatabase.driver(uri, auth=(user, password))
        self._database = database
        self._driver.verify_connectivity()

    def close(self) -> None:
        self._driver.close()

    def sync_investigation(self, db: Session, investigation_id: str) -> None:
        entities = list(db.scalars(select(Entity).where(Entity.investigation_id == investigation_id)))
        relationships = list(db.scalars(select(Relationship).where(Relationship.investigation_id == investigation_id)))
        with self._driver.session(database=self._database) as session:
            for e in entities:
                session.run(
                    """
                    MERGE (n:ForensicEntity {id: $id, investigation_id: $inv_id})
                    SET n.entity_type = $etype,
                        n.name = $name,
                        n.risk_score = $risk_score,
                        n.max_severity = $max_severity,
                        n.event_count = $event_count
                    """,
                    id=e.id,
                    inv_id=investigation_id,
                    etype=e.entity_type,
                    name=e.name,
                    risk_score=e.risk_score or 0,
                    max_severity=e.max_severity or "informational",
                    event_count=e.event_count or 0,
                )
            for r in relationships:
                session.run(
                    """
                    MATCH (s:ForensicEntity {id: $src, investigation_id: $inv_id})
                    MATCH (t:ForensicEntity {id: $tgt, investigation_id: $inv_id})
                    MERGE (s)-[rel:FORENSIC_REL {id: $id, relationship_type: $rtype}]->(t)
                    SET rel.source_event_id = $event_id,
                        rel.confidence = $confidence,
                        rel.source = $source,
                        rel.timestamp = $ts
                    """,
                    src=r.source_entity_id,
                    tgt=r.target_entity_id,
                    inv_id=investigation_id,
                    id=r.id,
                    rtype=r.relationship_type,
                    event_id=r.source_event_id,
                    confidence=r.confidence,
                    source=r.source,
                    ts=r.timestamp.isoformat() if r.timestamp else None,
                )


def get_graph_backend(settings: Settings | None = None) -> GraphBackend:
    """Returns Neo4jGraphBackend when configured and reachable; otherwise SQLAlchemyGraphBackend."""
    cfg = settings or get_settings()
    if cfg.graph_backend == "sqlalchemy":
        return SQLAlchemyGraphBackend()
    if cfg.neo4j_uri and cfg.neo4j_user and cfg.neo4j_password:
        try:
            return Neo4jGraphBackend(cfg.neo4j_uri, cfg.neo4j_user, cfg.neo4j_password, cfg.neo4j_database)
        except Exception as exc:
            if cfg.graph_backend == "neo4j":
                raise
            logger.warning("Neo4j unavailable (%s); falling back to SQLAlchemy graph backend", exc)
    return SQLAlchemyGraphBackend()


def build_investigation_graph(
    db: Session,
    investigation_id: str,
    *,
    backend_name: str = "sqlalchemy",
) -> InvestigationGraph:
    entities = (
        db.query(Entity)
        .filter(Entity.investigation_id == investigation_id)
        .order_by(Entity.entity_type, Entity.name, Entity.id)
        .all()
    )
    relationships = (
        db.query(Relationship)
        .filter(Relationship.investigation_id == investigation_id)
        .order_by(Relationship.id)
        .all()
    )

    nodes: list[GraphNode] = []
    for entity in entities:
        event_count, max_severity, max_risk, ev_ids, prov_files = _entity_event_stats(db, investigation_id, entity)
        nodes.append(
            GraphNode(
                id=entity.id,
                type=entity.entity_type,
                label=entity.name,
                first_seen=entity.first_seen,
                last_seen=entity.last_seen,
                event_count=event_count,
                max_severity=max_severity,
                risk_score=max_risk,
                source_event_ids=ev_ids,
                provenance=prov_files,
            )
        )

    edges = [
        GraphEdge(
            id=rel.id,
            source=rel.source_entity_id,
            target=rel.target_entity_id,
            relationship_type=rel.relationship_type,
            event_id=rel.source_event_id,
            timestamp=rel.timestamp,
            confidence=rel.confidence if rel.confidence is not None else 1.0,
            provenance_source=rel.source,
        )
        for rel in relationships
    ]

    return InvestigationGraph(
        investigation_id=investigation_id,
        nodes=nodes,
        edges=edges,
        backend=backend_name,
    )
