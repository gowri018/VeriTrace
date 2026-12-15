"""
Graph retrieval over the ACTUAL Phase 1 forensic graph (Phase 2.4).

    query -> resolve concrete entities (real Entity rows) -> bounded traversal of real Relationship
          rows -> the event that evidences each relationship -> the evidence file it was parsed from

The "graph" is the relational Entity / Relationship / ForensicEvent / EvidenceFile model that Phase 1
builds from real uploads. Nothing is simulated and nothing is loaded wholesale: each hop is one SQL
query over the frontier, scoped by ``investigation_id``.

Traversal
---------
For every seed (a query-matched entity):

  depth 0   the events that directly reference the entity           -> ``entity_event`` results
  depth 1   relationships touching the seed + their evidencing event -> ``relationship`` results
  depth 2   relationships touching the entities reached at depth 1   ...
  ...up to ``max_depth`` (default GRAPH_MAX_DEPTH=2, hard ceiling 4).

Relationships are followed in BOTH directions (the walk records which way, per step). Each
relationship is reported once per seed, at the shallowest depth it is reachable.

Bounds (all hard stops; hitting one sets ``stats.truncated`` and names the limit - never silent):
``max_depth``, ``max_nodes`` (entities visited per seed), ``max_relationships`` (examined per seed),
``max_direct_events`` (per seed entity), ``max_results`` (total), ``max_seeds``.

Traceability and isolation
--------------------------
* A result is only returned if its evidencing event exists, belongs to THIS investigation and has an
  evidence file that exists in THIS investigation. Anything else is skipped and counted
  (``untraceable_relationships_skipped``); it is never returned half-traced.
* Every query filters ``investigation_id``. A relationship whose endpoint entity is not in this
  investigation is never followed (``foreign_references_skipped``), even if the row exists.
* Event filters (time / severity / event_type / host / user) apply to the EVIDENCING event of each
  relationship, and a relationship whose event fails them is not traversed through either.

Known limits (Phase 1 data model, not choices made here):
* A Relationship stores ONE ``source_event_id`` (the first event that produced the edge); later
  events repeating the same edge are not linked to it. Events directly referencing the seed entity
  are still found at depth 0 through the event columns.
* Hash / domain / session entities have no event column; their events are found by a substring
  pre-filter then verified with the SAME extraction functions Phase 1 used.

``subgraph_for_investigation`` / ``neighbors_of`` (the Phase 1 whole-graph helpers) are kept.
"""
from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field

from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.graph import queries as graph_queries
from app.graph.entity_service import extract_domain as _extract_domain, extract_session_id as _extract_session_id, has_encoded_command
from app.graph.graph_service import _CASE_INSENSITIVE_ENTITY_TYPES, _ENTITY_EVENT_COLUMNS, build_investigation_graph
from app.models.entity import Entity
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.models.investigation import Investigation
from app.models.relationship import Relationship
from app.schemas.graph import AttackPathOut, InvestigationGraph
from app.schemas.hybrid_retrieval import (
    MAX_GRAPH_DEPTH_HARD_LIMIT,
    EntityRef,
    EventRef,
    EvidenceRef,
    GraphFilters,
    GraphResult,
    GraphRetrievalRequest,
    GraphRetrievalResponse,
    GraphScoreComponents,
    GraphTraversalStats,
    PathStep,
    QueryEntityMatch,
    RelationshipRef,
)
from app.schemas.vector_document import SOURCE_TYPE_EVENT, SOURCE_TYPE_RELATIONSHIP
from app.services.retrieval.query_entities import resolve_query_entities
from app.services.retrieval.scoring import GraphScoringConfig, graph_path_score
from app.services.retrieval.semantic_retriever import InvestigationAccessDeniedError, InvestigationNotFoundError
from app.services.vector_text import event_to_text, relationship_to_text

logger = logging.getLogger(__name__)

_RESULT_NAMESPACE = uuid.UUID("0b8c3a52-91d4-4f7e-b6a1-3c2f5d7e9a40")


@dataclass(frozen=True)
class GraphLimits:
    max_depth: int = 2
    max_nodes: int = 200
    max_relationships: int = 1000
    max_results: int = 100
    max_direct_events: int = 50
    max_seeds: int = 10

    @classmethod
    def from_settings(cls, s: Settings) -> "GraphLimits":
        return cls(
            max_depth=s.graph_max_depth, max_nodes=s.graph_max_nodes, max_relationships=s.graph_max_relationships,
            max_results=s.graph_max_results, max_direct_events=s.graph_max_direct_events,
        )


@dataclass
class _Hit:
    seed: QueryEntityMatch
    kind: str  # entity_event | relationship
    event: ForensicEvent
    path: tuple[PathStep, ...]
    path_length: int
    relationship: Relationship | None = None
    near: Entity | None = None
    far: Entity | None = None


@dataclass
class _Run:
    """Mutable bookkeeping shared by all seeds of one retrieval."""

    entities: dict[str, Entity] = field(default_factory=dict)
    untraceable: set[str] = field(default_factory=set)
    foreign: set[str] = field(default_factory=set)
    visited: int = 0
    examined: int = 0
    depth_reached: int = 0
    truncation: list[str] = field(default_factory=list)

    def truncate(self, reason: str) -> None:
        if reason not in self.truncation:
            self.truncation.append(reason)


# --------------------------------------------------------------------------- #
def _ref(e: Entity) -> EntityRef:
    return EntityRef(id=e.id, entity_type=e.entity_type, name=e.name)


def _rel_ref(r: Relationship) -> RelationshipRef:
    return RelationshipRef(
        id=r.id, relationship_type=r.relationship_type, source_entity_id=r.source_entity_id,
        target_entity_id=r.target_entity_id, source_event_id=r.source_event_id,
    )


def _event_ref(ev: ForensicEvent) -> EventRef:
    return EventRef(
        id=ev.id, timestamp=ev.timestamp, event_type=ev.event_type, host=ev.host, user=ev.user,
        severity=ev.severity, source_file=ev.source_file, raw_event_id=ev.raw_event_id, evidence_id=ev.evidence_file_id,
    )


def _apply_event_filters(stmt, f: GraphFilters):
    """Same semantics as semantic search: inclusive time bounds (events with no timestamp cannot satisfy
    one), any-of severity, case-insensitive exact event_type / host / user."""
    if f.start_time:
        stmt = stmt.where(ForensicEvent.timestamp >= f.start_time)
    if f.end_time:
        stmt = stmt.where(ForensicEvent.timestamp <= f.end_time)
    if f.severity:
        stmt = stmt.where(ForensicEvent.severity.in_(f.severity))
    for column, value in ((ForensicEvent.event_type, f.event_type), (ForensicEvent.host, f.host), (ForensicEvent.user, f.user)):
        if value is not None:
            stmt = stmt.where(func.lower(column) == value.lower())
    return stmt


_TS_ORDER = (case((ForensicEvent.timestamp.is_(None), 1), else_=0), ForensicEvent.timestamp)


def _sort_key(r: GraphResult):
    ts = r.event.timestamp
    return (
        -round(r.graph_score, 9), r.path_length, ts is None, ts.timestamp() if ts else 0.0,
        r.source_type, r.source_id, r.seed_entity.id,
    )


class GraphRetriever:
    def __init__(
        self, settings: Settings | None = None, limits: GraphLimits | None = None, scoring: GraphScoringConfig | None = None
    ):
        self._settings = settings
        self._limits = limits
        self._scoring = scoring or GraphScoringConfig()

    @property
    def settings(self) -> Settings:
        return self._settings or get_settings()

    @property
    def limits(self) -> GraphLimits:
        return self._limits or GraphLimits.from_settings(self.settings)

    @property
    def scoring(self) -> GraphScoringConfig:
        return self._scoring

    # ------------------------------------------------------------------ #
    # Phase 1 whole-graph helpers (unchanged behaviour)
    # ------------------------------------------------------------------ #
    def subgraph_for_investigation(self, db: Session, investigation_id: str) -> InvestigationGraph:
        return build_investigation_graph(db, investigation_id)

    def neighbors_of(self, db: Session, investigation_id: str, entity_id: str) -> InvestigationGraph:
        graph = build_investigation_graph(db, investigation_id)
        neighbor_ids = {entity_id}
        edges = [e for e in graph.edges if entity_id in (e.source, e.target)]
        for e in edges:
            neighbor_ids.add(e.source)
            neighbor_ids.add(e.target)
        nodes = [n for n in graph.nodes if n.id in neighbor_ids]
        return InvestigationGraph(investigation_id=investigation_id, nodes=nodes, edges=edges)

    # ------------------------------------------------------------------ #
    # Module 6 structured graph queries (with ownership enforcement)
    # ------------------------------------------------------------------ #
    def find_events_related_to(
        self, db: Session, investigation_id: str, entity_name: str, *, requester_id: str
    ) -> list[ForensicEvent]:
        self._authorize(db, investigation_id, requester_id)
        entity = graph_queries.find_entity(db, investigation_id, name=entity_name)
        if entity is None:
            return []
        return graph_queries.find_events_associated_with_entity(db, investigation_id, entity.id)

    def find_processes_executed_by(
        self, db: Session, investigation_id: str, user_name: str, *, requester_id: str
    ) -> list[Entity]:
        self._authorize(db, investigation_id, requester_id)
        return graph_queries.find_processes_executed_by_user(db, investigation_id, user_name)

    def find_processes_spawned_by(
        self, db: Session, investigation_id: str, process_name: str, *, requester_id: str
    ) -> list[Entity]:
        self._authorize(db, investigation_id, requester_id)
        return graph_queries.find_processes_spawned_by(db, investigation_id, process_name)

    def find_network_connections_for_process(
        self, db: Session, investigation_id: str, process_name: str, *, requester_id: str
    ):
        self._authorize(db, investigation_id, requester_id)
        return graph_queries.find_network_connections_for_process(db, investigation_id, process_name)

    def find_paths_between(
        self,
        db: Session,
        investigation_id: str,
        source_name: str,
        target_name: str,
        *,
        requester_id: str,
        max_depth: int = 6,
    ) -> list[AttackPathOut]:
        self._authorize(db, investigation_id, requester_id)
        return graph_queries.find_paths_between_entities(
            db, investigation_id, source_name, target_name, max_depth=max_depth
        )

    def find_events_surrounding_process(
        self,
        db: Session,
        investigation_id: str,
        process_name: str,
        *,
        requester_id: str,
        window_minutes: int = 15,
    ) -> list[ForensicEvent]:
        self._authorize(db, investigation_id, requester_id)
        return graph_queries.find_events_surrounding_process(
            db, investigation_id, process_name, window_minutes=window_minutes
        )

    # ------------------------------------------------------------------ #
    # Phase 2.4 retrieval
    # ------------------------------------------------------------------ #
    def retrieve(self, db: Session, request: GraphRetrievalRequest, *, requester_id: str) -> GraphRetrievalResponse:
        """Raises InvestigationNotFoundError / InvestigationAccessDeniedError. Never raises for an empty
        graph or an unresolvable query: those are reported through ``status`` / ``reason``."""
        inv_id = request.investigation_id
        self._authorize(db, inv_id, requester_id)
        limits = self.limits
        max_depth = min(request.max_depth or limits.max_depth, MAX_GRAPH_DEPTH_HARD_LIMIT)
        max_results = request.max_results or limits.max_results
        flt = request.filters

        entity_count = db.scalar(select(func.count()).select_from(Entity).where(Entity.investigation_id == inv_id)) or 0
        run = _Run()

        def stats(seeds_used: int = 0, rejected: list[str] | None = None) -> GraphTraversalStats:
            return GraphTraversalStats(
                max_depth=max_depth, depth_reached=run.depth_reached, seeds_used=seeds_used,
                entities_visited=run.visited, relationships_examined=run.examined, graph_entity_count=entity_count,
                untraceable_relationships_skipped=len(run.untraceable), foreign_references_skipped=len(run.foreign),
                rejected_seed_entity_ids=rejected or [], truncated=bool(run.truncation),
                truncation_reasons=list(run.truncation),
            )

        if entity_count == 0:
            return GraphRetrievalResponse(
                investigation_id=inv_id, status="unavailable", reason="investigation_graph_empty",
                seeds=[], unresolved_query_entities=[], results=[], stats=stats(),
            )

        # ---- seeds: real entities only -------------------------------------------------------
        resolution = resolve_query_entities(db, inv_id, request.query) if request.query and request.query.strip() else None
        seeds: dict[str, QueryEntityMatch] = {m.entity.id: m for m in (resolution.matches if resolution else [])}
        rejected: list[str] = []
        if request.seed_entity_ids:
            wanted = list(dict.fromkeys(request.seed_entity_ids))
            owned = {
                e.id: e for e in db.scalars(select(Entity).where(Entity.investigation_id == inv_id, Entity.id.in_(wanted)))
            }
            for eid in wanted:
                if eid in owned:
                    e = owned[eid]
                    seeds[eid] = QueryEntityMatch(
                        entity=_ref(e), matched_text=e.name, match_method="explicit", match_quality=1.0
                    )
                else:
                    rejected.append(eid)  # not in this investigation (or nonexistent): never traversed
        ordered = sorted(
            seeds.values(), key=lambda m: (-m.match_quality, m.entity.entity_type, m.entity.name.lower(), m.entity.id)
        )
        if len(ordered) > limits.max_seeds:
            run.truncate("max_seeds")
            ordered = ordered[: limits.max_seeds]
        unresolved = resolution.unresolved if resolution else []

        if not ordered:
            return GraphRetrievalResponse(
                investigation_id=inv_id, status="empty", reason="no_query_entities_resolved", seeds=[],
                unresolved_query_entities=unresolved, results=[], stats=stats(0, rejected),
            )

        # ---- traversal --------------------------------------------------------------------------
        want_events = not flt.source_type or SOURCE_TYPE_EVENT in flt.source_type
        want_rels = not flt.source_type or SOURCE_TYPE_RELATIONSHIP in flt.source_type
        hits: list[_Hit] = []
        for seed in ordered:
            entity = db.scalar(select(Entity).where(Entity.id == seed.entity.id, Entity.investigation_id == inv_id))
            if entity is None:  # pragma: no cover - seeds were just read from this investigation
                continue
            run.entities[entity.id] = entity
            if want_events:
                hits.extend(self._direct_event_hits(db, inv_id, entity, seed, flt, limits, run))
            if want_rels:  # when only events are wanted no relationship can be a result: skip the walk entirely
                hits.extend(self._traverse(db, inv_id, entity, seed, flt, max_depth, limits, run))

        results = self._assemble(db, inv_id, hits, run)
        results.sort(key=_sort_key)
        if len(results) > max_results:
            run.truncate("max_results")
            results = results[:max_results]

        status, reason = ("ok", None) if results else ("empty", "no_graph_results_after_traversal_and_filters")
        logger.info(
            "Graph retrieval investigation=%s seeds=%d results=%d visited=%d examined=%d truncated=%s",
            inv_id, len(ordered), len(results), run.visited, run.examined, bool(run.truncation),
        )
        return GraphRetrievalResponse(
            investigation_id=inv_id, status=status, reason=reason, seeds=ordered, unresolved_query_entities=unresolved,
            results=results, stats=stats(len(ordered), rejected),
        )

    # ------------------------------------------------------------------ #
    @staticmethod
    def _authorize(db: Session, investigation_id: str, requester_id: str) -> Investigation:
        inv = db.get(Investigation, investigation_id)
        if inv is None:
            raise InvestigationNotFoundError(f"Investigation '{investigation_id}' does not exist")
        if inv.owner_id != requester_id:
            raise InvestigationAccessDeniedError("You do not have access to this investigation")
        return inv

    # ---- depth 0 ---------------------------------------------------------------------------------
    def _direct_event_hits(
        self, db: Session, inv_id: str, entity: Entity, seed: QueryEntityMatch, flt: GraphFilters,
        limits: GraphLimits, run: _Run,
    ) -> list[_Hit]:
        clause, verify = self._entity_event_clause(entity)
        if clause is None:
            return []
        stmt = select(ForensicEvent).where(
            ForensicEvent.investigation_id == inv_id, ForensicEvent.evidence_file_id.is_not(None), clause
        )
        stmt = _apply_event_filters(stmt, flt).order_by(*_TS_ORDER, ForensicEvent.id)
        events = list(db.scalars(stmt))
        if verify is not None:
            events = [e for e in events if verify(e)]
        if len(events) > limits.max_direct_events:
            run.truncate("max_direct_events")
            events = events[: limits.max_direct_events]
        return [_Hit(seed=seed, kind="entity_event", event=e, path=(), path_length=0, near=entity) for e in events]

    @staticmethod
    def _entity_event_clause(entity: Entity):
        """(SQL clause, optional python verifier) for events that reference the entity."""
        name = entity.name
        cols = _ENTITY_EVENT_COLUMNS.get(entity.entity_type)
        if cols:
            if entity.entity_type in _CASE_INSENSITIVE_ENTITY_TYPES:
                return or_(*(func.lower(c) == name.lower() for c in cols)), None
            return or_(*(c == name for c in cols)), None
        if entity.entity_type == "hash":
            def has_hash(e: ForensicEvent) -> bool:
                return any(str(v).strip().lower() == name.lower() for v in (e.hashes or {}).values())

            return cast(ForensicEvent.hashes, String).icontains(name, autoescape=True), has_hash
        if entity.entity_type == "domain":
            def has_domain(e: ForensicEvent) -> bool:
                return _extract_domain(e.command_line, e.file_path) == name.lower()

            return or_(
                ForensicEvent.command_line.icontains(name, autoescape=True),
                ForensicEvent.file_path.icontains(name, autoescape=True),
            ), has_domain
        if entity.entity_type == "session":
            def has_session(e: ForensicEvent) -> bool:
                return _extract_session_id(e.raw_event) == name

            return cast(ForensicEvent.raw_event, String).icontains(name, autoescape=True), has_session
        if entity.entity_type == "event":
            if name == "Encoded Command":
                def has_enc(e: ForensicEvent) -> bool:
                    return has_encoded_command(e.command_line)

                return ForensicEvent.command_line.is_not(None), has_enc
            return ForensicEvent.event_type == name, None
        return None, None

    # ---- depth >= 1 ------------------------------------------------------------------------------
    def _traverse(
        self, db: Session, inv_id: str, seed_entity: Entity, seed: QueryEntityMatch, flt: GraphFilters,
        max_depth: int, limits: GraphLimits, run: _Run,
    ) -> list[_Hit]:
        depth_of = {seed_entity.id: 0}
        path_to: dict[str, tuple[PathStep, ...]] = {seed_entity.id: ()}
        seen_rel: set[str] = set()
        frontier = [seed_entity.id]
        hits: list[_Hit] = []
        examined = 0
        run.visited += 1

        for depth in range(1, max_depth + 1):
            if not frontier:
                break
            budget = limits.max_relationships - examined
            if budget <= 0:
                run.truncate("max_relationships")
                break
            rows = self._edge_rows(db, inv_id, frontier, flt, budget + 1)
            self._note_untraceable(db, inv_id, frontier, run)
            if len(rows) > budget:
                run.truncate("max_relationships")
                rows = rows[:budget]

            # Entities at the far end of these relationships must belong to THIS investigation.
            need = {x for rel, _ in rows for x in (rel.source_entity_id, rel.target_entity_id) if x not in run.entities}
            if need:
                for e in db.scalars(select(Entity).where(Entity.investigation_id == inv_id, Entity.id.in_(need))):
                    run.entities[e.id] = e

            in_frontier = set(frontier)
            next_frontier: list[str] = []
            for rel, ev in rows:
                examined += 1
                run.examined += 1
                if rel.id in seen_rel:
                    continue
                src, tgt = run.entities.get(rel.source_entity_id), run.entities.get(rel.target_entity_id)
                if src is None or tgt is None:
                    run.foreign.add(rel.id)
                    continue
                seen_rel.add(rel.id)
                # Walk with the edge when the source is nearer the seed; both endpoints in the frontier
                # is a same-depth edge: reported once, forward.
                forward = rel.source_entity_id in in_frontier
                near, far = (src, tgt) if forward else (tgt, src)
                step = PathStep(
                    from_entity=_ref(near), relationship=_rel_ref(rel), to_entity=_ref(far),
                    direction="forward" if forward else "reverse",
                )
                path = path_to[near.id] + (step,)
                hits.append(_Hit(
                    seed=seed, kind="relationship", event=ev, path=path, path_length=depth,
                    relationship=rel, near=near, far=far,
                ))
                run.depth_reached = max(run.depth_reached, depth)
                if far.id not in depth_of:
                    if len(depth_of) >= limits.max_nodes:
                        run.truncate("max_nodes")
                    else:
                        depth_of[far.id] = depth
                        path_to[far.id] = path
                        next_frontier.append(far.id)
                        run.visited += 1
            frontier = next_frontier
        return hits

    @staticmethod
    def _edge_rows(db: Session, inv_id: str, frontier: list[str], flt: GraphFilters, limit: int):
        touching = or_(Relationship.source_entity_id.in_(frontier), Relationship.target_entity_id.in_(frontier))
        stmt = (
            select(Relationship, ForensicEvent)
            .join(ForensicEvent, ForensicEvent.id == Relationship.source_event_id)
            .where(
                Relationship.investigation_id == inv_id,
                ForensicEvent.investigation_id == inv_id,
                ForensicEvent.evidence_file_id.is_not(None),
                touching,
            )
        )
        stmt = _apply_event_filters(stmt, flt).order_by(*_TS_ORDER, Relationship.id).limit(limit)
        return db.execute(stmt).all()

    @staticmethod
    def _note_untraceable(db: Session, inv_id: str, frontier: list[str], run: _Run) -> None:
        """Relationships touching the frontier that have NO usable evidencing event (never returned)."""
        touching = or_(Relationship.source_entity_id.in_(frontier), Relationship.target_entity_id.in_(frontier))
        stmt = (
            select(Relationship.id, ForensicEvent.id, ForensicEvent.investigation_id)
            .outerjoin(ForensicEvent, ForensicEvent.id == Relationship.source_event_id)
            .where(
                Relationship.investigation_id == inv_id,
                touching,
                or_(
                    ForensicEvent.id.is_(None),
                    ForensicEvent.evidence_file_id.is_(None),
                    ForensicEvent.investigation_id != inv_id,
                ),
            )
        )
        for rel_id, ev_id, ev_inv in db.execute(stmt):
            if ev_id is not None and ev_inv != inv_id:
                run.foreign.add(rel_id)
            else:
                run.untraceable.add(rel_id)

    # ---- assembly --------------------------------------------------------------------------------
    def _assemble(self, db: Session, inv_id: str, hits: list[_Hit], run: _Run) -> list[GraphResult]:
        if not hits:
            return []
        evidence_ids = {h.event.evidence_file_id for h in hits}
        evidence = {
            e.id: e
            for e in db.scalars(
                select(EvidenceFile).where(EvidenceFile.investigation_id == inv_id, EvidenceFile.id.in_(evidence_ids))
            )
        }
        api_prefix = self.settings.api_prefix
        out: list[GraphResult] = []
        for h in hits:
            ev, evid = h.event, evidence.get(h.event.evidence_file_id)
            if evid is None:  # evidence file missing, or belongs to another investigation: not traceable
                run.untraceable.add(h.relationship.id if h.relationship else ev.id)
                continue
            rel = h.relationship
            score, mq, prox, rw = graph_path_score(
                h.seed.match_method, h.path_length, rel.relationship_type if rel else None, self._scoring
            )
            if rel is None:
                source_type, source_id, content = SOURCE_TYPE_EVENT, ev.id, event_to_text(ev)
                entity, connected = h.near, None
            else:
                src = h.near if rel.source_entity_id == h.near.id else h.far
                tgt = h.far if src is h.near else h.near
                source_type, source_id, content = SOURCE_TYPE_RELATIONSHIP, rel.id, relationship_to_text(rel, src, tgt)
                entity, connected = h.near, h.far
            out.append(GraphResult(
                result_id=str(uuid.uuid5(_RESULT_NAMESPACE, f"{inv_id}|{h.seed.entity.id}|{source_type}|{source_id}")),
                result_type=h.kind,
                investigation_id=inv_id,
                source_type=source_type,
                source_id=source_id,
                seed_entity=h.seed.entity,
                query_match=h.seed,
                entity=_ref(entity),
                relationship=_rel_ref(rel) if rel else None,
                connected_entity=_ref(connected) if connected else None,
                event=_event_ref(ev),
                evidence=EvidenceRef(
                    id=evid.id, sha256=evid.sha256, original_filename=evid.original_filename,
                    download_path=f"{api_prefix}/evidence/{evid.id}/download",
                ),
                path=list(h.path),
                path_length=h.path_length,
                graph_score=score,
                score_components=GraphScoreComponents(
                    match_quality=mq, proximity=prox, relationship_weight=rw, path_score=score
                ),
                content=content,
            ))
        return out
