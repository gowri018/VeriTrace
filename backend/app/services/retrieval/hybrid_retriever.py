"""
Hybrid GraphRAG retrieval (Phase 2.4).

    Query
      ├─────────────────┐
      ▼                 ▼
    Semantic          Graph
    retrieval         retrieval         (independent: neither leg's output feeds the other)
      │                 │
      └────────┬────────┘
               ▼
        Candidate fusion  ->  Deduplication  ->  Ranking  ->  top-k
               ▼
    StructuredForensicContext   (the Phase 3 handoff object; NO natural-language answer)

Legs
----
* Semantic: Phase 2.3 ``SemanticRetriever`` unchanged (own-investigation FAISS index only, filters
  before ranking, every hit verified against its live Phase 1 source). Asked for its full candidate
  pool (``MAX_TOP_K``) so fusion has material to merge; ``top_k`` applies AFTER fusion.
* Graph: ``GraphRetriever`` - concrete entities named in the query are resolved against the real
  graph, then a bounded traversal collects relationships, events and evidence.

Fusion, dedup and the ranking formula are in ``fusion.py`` / ``scoring.py`` and are echoed in
``retrieval_metadata.hybrid``.

Availability (never silent)
---------------------------
* No query entity resolves: the graph leg is ``empty`` (``no_query_entities_resolved``); the semantic
  leg still runs. Nothing is invented.
* Vector index missing / stale / incompatible, or the embedding model unavailable: the semantic leg is
  ``unavailable`` with a machine-readable ``reason`` and the result is flagged ``degraded``; the graph
  leg still runs.
* Investigation has no graph at all: the graph leg is ``unavailable`` (``investigation_graph_empty``);
  the semantic leg still runs.
* BOTH legs unavailable: ``HybridRetrievalUnavailableError``. A retrieval that could not look anywhere
  must not look like "nothing found".
* Unknown investigation / not the owner: ``InvestigationNotFoundError`` /
  ``InvestigationAccessDeniedError`` - before anything is read.

Isolation
---------
Both legs are scoped to the investigation. As a last, independent safeguard, every identifier in the
returned context (entities, relationships, events, evidence, vector documents) is re-checked against
the database; if any does not exist inside this investigation ``IsolationViolationError`` is raised and
nothing is returned.
"""
from __future__ import annotations

import logging
from collections import defaultdict

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.models.entity import Entity
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.models.investigation import Investigation
from app.models.relationship import Relationship
from app.models.vector_index import VectorIndexEntry
from app.schemas.hybrid_retrieval import (
    MAX_GRAPH_DEPTH_HARD_LIMIT,
    EntityRef,
    EvidenceSource,
    FusionInfo,
    GraphFilters,
    GraphLegInfo,
    GraphRetrievalRequest,
    GraphRetrievalResponse,
    HybridResult,
    HybridRetrievalRequest,
    HybridScoringInfo,
    InvestigationInfo,
    QueryInfo,
    RelatedEntity,
    RelatedEvent,
    RelatedRelationship,
    RetrievalMetadata,
    SemanticLegInfo,
    StructuredForensicContext,
)
from app.schemas.semantic_search import MAX_TOP_K, AppliedFilters, SemanticSearchRequest, SemanticSearchResponse
from app.schemas.vector_document import SOURCE_TYPE_RELATIONSHIP
from app.services.embedding_service import EmbeddingError, EmbeddingModelLoadError, EmbeddingService
from app.services.retrieval.fusion import fuse_candidates
from app.services.retrieval.graph_retriever import GraphRetriever
from app.services.retrieval.scoring import (
    FORMULA,
    SCORE_NOTE,
    GraphScoringConfig,
    HybridWeights,
)
from app.services.retrieval.semantic_retriever import (
    InvestigationAccessDeniedError,
    InvestigationNotFoundError,
    SemanticRetriever,
)
from app.services.vector_index_service import (
    DIMENSION_MISMATCH,
    MISSING_INDEX,
    MODEL_MISMATCH,
    VERSION_INCOMPATIBLE,
    IndexInconsistentError,
)

logger = logging.getLogger(__name__)

# The semantic leg is asked for its full pool; the final ``top_k`` is applied after fusion.
SEMANTIC_CANDIDATE_POOL = MAX_TOP_K
_INCOMPATIBLE = {MODEL_MISMATCH, DIMENSION_MISMATCH, VERSION_INCOMPATIBLE}

__all__ = [
    "HybridRetriever", "HybridRetrievalUnavailableError", "IsolationViolationError",
    "InvestigationAccessDeniedError", "InvestigationNotFoundError", "SEMANTIC_CANDIDATE_POOL",
]


class HybridRetrievalUnavailableError(RuntimeError):
    """Neither the semantic leg nor the graph leg could search this investigation."""

    def __init__(self, semantic: SemanticLegInfo, graph: GraphLegInfo):
        self.semantic = semantic
        self.graph = graph
        super().__init__(
            f"Hybrid retrieval is unavailable: semantic leg {semantic.reason or semantic.status} "
            f"({semantic.message or 'no detail'}); graph leg {graph.reason or graph.status}"
        )


class IsolationViolationError(RuntimeError):
    """An identifier in an assembled context is not a record of the queried investigation."""


# Raw exception text from the index / embedding layers can contain on-disk locations (for example a FAISS
# read error names the index file's full path; a local embedding model is identified by its directory).
# The API therefore never forwards it: it exposes the machine-readable reason code plus one of these fixed
# messages. The raw text stays in the server log.
SAFE_REASON_MESSAGES: dict[str, str] = {
    "vector_index_missing": "No vector index has been built for this investigation.",
    "vector_index_incompatible": "The vector index was built with a different embedding model or format and must be rebuilt.",
    "vector_index_inconsistent": "The vector index is damaged or out of date with the evidence data; sync or rebuild it.",
    "embedding_unavailable": "The embedding model is unavailable.",
    "embedding_failed": "Embedding the query failed.",
}


def safe_message(reason: str | None) -> str | None:
    if reason is None:
        return None
    return SAFE_REASON_MESSAGES.get(reason, "The semantic leg could not run.")


def _semantic_unavailable_reason(exc: Exception) -> str:
    if isinstance(exc, IndexInconsistentError):
        codes = {i.code for i in exc.issues}
        if MISSING_INDEX in codes:
            return "vector_index_missing"
        if codes & _INCOMPATIBLE:
            return "vector_index_incompatible"
        return "vector_index_inconsistent"
    if isinstance(exc, EmbeddingModelLoadError):
        return "embedding_unavailable"
    return "embedding_failed"


class HybridRetriever:
    def __init__(
        self,
        semantic_retriever: SemanticRetriever | None = None,
        graph_retriever: GraphRetriever | None = None,
        weights: HybridWeights | None = None,
        scoring: GraphScoringConfig | None = None,
        settings: Settings | None = None,
    ):
        self._settings = settings
        self.scoring = scoring or (graph_retriever.scoring if graph_retriever else GraphScoringConfig())
        self.semantic_retriever = semantic_retriever or SemanticRetriever(settings=settings)
        self.graph_retriever = graph_retriever or GraphRetriever(settings=settings, scoring=self.scoring)
        self._weights = weights

    @property
    def settings(self) -> Settings:
        return self._settings or get_settings()

    @property
    def weights(self) -> HybridWeights:
        return self._weights or HybridWeights.from_settings(self.settings)

    # ------------------------------------------------------------------ #
    def retrieve(
        self, db: Session, request: HybridRetrievalRequest, *, requester_id: str, embedder: EmbeddingService
    ) -> StructuredForensicContext:
        """Raises: InvestigationNotFoundError, InvestigationAccessDeniedError, HybridRetrievalUnavailableError,
        IsolationViolationError. Component failures that leave the other leg usable are reported in
        ``retrieval_metadata`` instead (see module docstring)."""
        inv = self._authorize(db, request.investigation_id, requester_id)
        weights = self.weights
        settings = self.settings
        min_score = request.min_score if request.min_score is not None else settings.retrieval_min_score
        max_depth = min(request.graph_max_depth or self.graph_retriever.limits.max_depth, MAX_GRAPH_DEPTH_HARD_LIMIT)
        filters = AppliedFilters(**request.model_dump(include=set(AppliedFilters.model_fields)))

        # ---- leg 1: semantic ----------------------------------------------------------------------
        semantic, sem_info = self._run_semantic(db, request, requester_id, embedder, min_score)

        # ---- leg 2: graph -------------------------------------------------------------------------
        graph = self.graph_retriever.retrieve(
            db,
            GraphRetrievalRequest(
                investigation_id=inv.id, query=request.query, max_depth=max_depth,
                filters=GraphFilters(**filters.model_dump()),
            ),
            requester_id=requester_id,
        )
        graph_info = GraphLegInfo(
            status=graph.status, reason=graph.reason, stats=graph.stats, seeds=graph.seeds,
            unresolved_query_entities=graph.unresolved_query_entities, result_count=len(graph.results),
        )

        if sem_info.status == "unavailable" and graph.status == "unavailable":
            raise HybridRetrievalUnavailableError(sem_info, graph_info)

        # ---- fuse / dedupe / rank / top-k ---------------------------------------------------------
        ranked, fstats = fuse_candidates(
            semantic.results if semantic else [], graph.results,
            investigation_id=inv.id, weights=weights, scoring=self.scoring,
        )
        top = ranked[: request.top_k]

        related_entities, related_events, related_relationships, evidence_sources = self._related(db, inv.id, top)

        degraded = sem_info.status == "unavailable" or graph.status == "unavailable"
        empty_reason = None
        if not top:
            empty_reason = (
                "semantic_unavailable_and_no_graph_results" if sem_info.status == "unavailable"
                else "graph_unavailable_and_no_semantic_results" if graph.status == "unavailable"
                else "no_semantic_or_graph_results"
            )

        context = StructuredForensicContext(
            query=QueryInfo(text=request.query, top_k=request.top_k, min_score=min_score, graph_max_depth=max_depth, filters=filters),
            investigation=InvestigationInfo(
                id=inv.id, case_id=inv.case_id, case_name=inv.case_name, status=inv.status, risk_level=inv.risk_level
            ),
            semantic_results=semantic.results if semantic else [],
            graph_results=graph.results,
            hybrid_results=top,
            related_entities=related_entities,
            related_events=related_events,
            related_relationships=related_relationships,
            evidence_sources=evidence_sources,
            retrieval_metadata=RetrievalMetadata(
                hybrid=HybridScoringInfo(
                    formula=FORMULA, semantic_weight=weights.semantic, graph_weight=weights.graph,
                    metadata_weight=weights.metadata, hybrid_score_range=(0.0, 1.0), note=SCORE_NOTE,
                ),
                semantic=sem_info,
                graph=graph_info,
                fusion=FusionInfo(
                    semantic_candidates=fstats.semantic_candidates, graph_candidates=fstats.graph_candidates,
                    merged_candidates=fstats.merged_candidates, duplicates_removed=fstats.duplicates_removed,
                    found_by_both=fstats.found_by_both, returned=len(top),
                ),
                filters=filters,
                empty_reason=empty_reason,
                degraded=degraded,
            ),
        )
        self._verify_isolation(db, inv.id, context)
        logger.info(
            "Hybrid retrieval investigation=%s semantic=%s/%d graph=%s/%d merged=%d returned=%d degraded=%s",
            inv.id, sem_info.status, sem_info.result_count, graph.status, len(graph.results),
            fstats.merged_candidates, len(top), degraded,
        )
        return context

    # ------------------------------------------------------------------ #
    @staticmethod
    def _authorize(db: Session, investigation_id: str, requester_id: str) -> Investigation:
        inv = db.get(Investigation, investigation_id)
        if inv is None:
            raise InvestigationNotFoundError(f"Investigation '{investigation_id}' does not exist")
        if inv.owner_id != requester_id:
            raise InvestigationAccessDeniedError("You do not have access to this investigation")
        return inv

    def _run_semantic(
        self, db: Session, request: HybridRetrievalRequest, requester_id: str, embedder: EmbeddingService, min_score: float
    ) -> tuple[SemanticSearchResponse | None, SemanticLegInfo]:
        data = request.model_dump(exclude={"graph_max_depth"})
        data.update(top_k=SEMANTIC_CANDIDATE_POOL, min_score=min_score)
        sem_request = SemanticSearchRequest(**data)
        try:
            resp = self.semantic_retriever.search(db, sem_request, requester_id=requester_id, embedder=embedder)
        except (InvestigationNotFoundError, InvestigationAccessDeniedError):
            raise
        except (IndexInconsistentError, EmbeddingError) as exc:
            reason = _semantic_unavailable_reason(exc)
            logger.warning("Semantic leg unavailable (%s): %s", reason, exc)
            return None, SemanticLegInfo(
                status="unavailable", reason=reason, message=safe_message(reason), min_score=min_score,
                candidate_pool=SEMANTIC_CANDIDATE_POOL,
            )
        return resp, SemanticLegInfo(
            status="ok" if resp.results else "empty", reason=resp.empty_reason, embedding_model=resp.embedding_model,
            index_revision=resp.index_revision, min_score=resp.min_score, candidate_pool=SEMANTIC_CANDIDATE_POOL,
            result_count=len(resp.results),
        )

    # ------------------------------------------------------------------ #
    # Related records: everything the returned results refer to, each once, read from the database.
    # ------------------------------------------------------------------ #
    def _related(self, db: Session, inv_id: str, results: list[HybridResult]):
        if not results:
            return [], [], [], []

        rel_ids: set[str] = set()
        for r in results:
            if r.source_type == SOURCE_TYPE_RELATIONSHIP:
                rel_ids.add(r.source_id)
            rel_ids.update(r.provenance.graph_path_relationship_ids)
        rels = {
            x.id: x for x in db.scalars(select(Relationship).where(Relationship.investigation_id == inv_id, Relationship.id.in_(rel_ids)))
        } if rel_ids else {}

        entity_ids: set[str] = set(x for r in results for x in r.provenance.graph_path_entity_ids)
        for rel in rels.values():
            entity_ids.update((rel.source_entity_id, rel.target_entity_id))
        for r in results:
            if r.graph:
                entity_ids.update(e.id for e in (r.graph.seed_entity, r.graph.entity) )
                if r.graph.connected_entity:
                    entity_ids.add(r.graph.connected_entity.id)
        entities = {
            e.id: e for e in db.scalars(select(Entity).where(Entity.investigation_id == inv_id, Entity.id.in_(entity_ids)))
        } if entity_ids else {}

        event_ids = {r.event.id for r in results} | {rel.source_event_id for rel in rels.values() if rel.source_event_id}
        events = {
            e.id: e for e in db.scalars(select(ForensicEvent).where(ForensicEvent.investigation_id == inv_id, ForensicEvent.id.in_(event_ids)))
        } if event_ids else {}

        evidence_ids = {r.evidence.id for r in results} | {e.evidence_file_id for e in events.values() if e.evidence_file_id}
        evidence = {
            e.id: e for e in db.scalars(select(EvidenceFile).where(EvidenceFile.investigation_id == inv_id, EvidenceFile.id.in_(evidence_ids)))
        } if evidence_ids else {}

        # ---- entities ---------------------------------------------------------------------------
        roles: dict[str, set[str]] = defaultdict(set)
        hops: dict[str, int] = {}
        by_result: dict[str, set[str]] = defaultdict(set)

        def note(entity_id: str, role: str, result_id: str, hop: int | None = None) -> None:
            roles[entity_id].add(role)
            by_result[entity_id].add(result_id)
            if hop is not None:
                hops[entity_id] = min(hop, hops.get(entity_id, hop))

        for r in results:
            if r.graph:
                note(r.graph.seed_entity.id, "seed", r.result_id, 0)
                for i, step in enumerate(r.graph.path, start=1):
                    note(step.to_entity.id, "path", r.result_id, i)
                if r.graph.connected_entity:
                    note(r.graph.connected_entity.id, "connected", r.result_id, r.graph.path_length)
            if r.source_type == SOURCE_TYPE_RELATIONSHIP and r.source_id in rels:
                rel = rels[r.source_id]
                note(rel.source_entity_id, "relationship_endpoint", r.result_id)
                note(rel.target_entity_id, "relationship_endpoint", r.result_id)

        order = ("seed", "path", "connected", "relationship_endpoint")
        related_entities = [
            RelatedEntity(
                id=e.id, entity_type=e.entity_type, name=e.name, first_seen=e.first_seen, last_seen=e.last_seen,
                roles=[x for x in order if x in roles[e.id]], min_path_length=hops.get(e.id),
                result_ids=sorted(by_result[e.id]),
            )
            for e in sorted((entities[i] for i in roles if i in entities), key=lambda e: (e.entity_type, e.name.lower(), e.id))
        ]

        # ---- relationships ----------------------------------------------------------------------
        rel_results: dict[str, set[str]] = defaultdict(set)
        for r in results:
            if r.source_type == SOURCE_TYPE_RELATIONSHIP:
                rel_results[r.source_id].add(r.result_id)
            for rid in r.provenance.graph_path_relationship_ids:
                rel_results[rid].add(r.result_id)
        related_relationships = []
        for rid in sorted(rel_results):
            rel = rels.get(rid)
            if rel is None or rel.source_entity_id not in entities or rel.target_entity_id not in entities:
                continue
            s, t = entities[rel.source_entity_id], entities[rel.target_entity_id]
            related_relationships.append(RelatedRelationship(
                id=rel.id, relationship_type=rel.relationship_type,
                source_entity=EntityRef(id=s.id, entity_type=s.entity_type, name=s.name),
                target_entity=EntityRef(id=t.id, entity_type=t.entity_type, name=t.name),
                source_event_id=rel.source_event_id, result_ids=sorted(rel_results[rid]),
            ))

        # ---- events -----------------------------------------------------------------------------
        ev_results: dict[str, set[str]] = defaultdict(set)
        for r in results:
            ev_results[r.event.id].add(r.result_id)
        for rid, res_ids in rel_results.items():
            rel = rels.get(rid)
            if rel is not None and rel.source_event_id:
                ev_results[rel.source_event_id].update(res_ids)
        related_events = [
            RelatedEvent(
                id=e.id, timestamp=e.timestamp, event_type=e.event_type, host=e.host, user=e.user,
                process_name=e.process_name, parent_process=e.parent_process, command_line=e.command_line,
                file_path=e.file_path, source_ip=e.source_ip, destination_ip=e.destination_ip,
                severity=e.severity, risk_score=e.risk_score, matched_rules=[str(x) for x in (e.matched_rules or [])],
                source_file=e.source_file, raw_event_id=e.raw_event_id, evidence_id=e.evidence_file_id,
                result_ids=sorted(ev_results[e.id]),
            )
            for e in sorted(
                (events[i] for i in ev_results if i in events),
                key=lambda e: (e.timestamp is None, e.timestamp.timestamp() if e.timestamp else 0.0, e.id),
            )
        ]

        # ---- evidence ---------------------------------------------------------------------------
        prefix = self.settings.api_prefix
        evidence_events: dict[str, set[str]] = defaultdict(set)
        evidence_results: dict[str, set[str]] = defaultdict(set)
        for ev in related_events:
            if ev.evidence_id:
                evidence_events[ev.evidence_id].add(ev.id)
                evidence_results[ev.evidence_id].update(ev.result_ids)
        for r in results:
            evidence_results[r.evidence.id].add(r.result_id)
            evidence_events[r.evidence.id].add(r.event.id)
        evidence_sources = [
            EvidenceSource(
                id=e.id, sha256=e.sha256, original_filename=e.original_filename, file_type=e.file_type,
                size_bytes=e.size_bytes, download_path=f"{prefix}/evidence/{e.id}/download",
                event_ids=sorted(evidence_events[e.id]), result_ids=sorted(evidence_results[e.id]),
            )
            for e in sorted((evidence[i] for i in evidence_results if i in evidence), key=lambda e: (e.original_filename, e.id))
        ]
        return related_entities, related_events, related_relationships, evidence_sources

    # ------------------------------------------------------------------ #
    # Independent isolation safeguard
    # ------------------------------------------------------------------ #
    @staticmethod
    def _verify_isolation(db: Session, inv_id: str, ctx: StructuredForensicContext) -> None:
        ent: set[str] = {e.id for e in ctx.related_entities}
        rel: set[str] = {r.id for r in ctx.related_relationships}
        evt: set[str] = {e.id for e in ctx.related_events}
        evd: set[str] = {e.id for e in ctx.evidence_sources}
        vdoc: set[str] = set()
        bad_investigation_ids: list[str] = []

        for s in ctx.semantic_results:
            bad_investigation_ids += [s.investigation_id, s.provenance.investigation_id]
            evt.add(s.provenance.event_id or "")
            evd.add(s.provenance.evidence_id)
            vdoc.add(s.provenance.vector_document_id)
            if s.provenance.relationship_id:
                rel.add(s.provenance.relationship_id)
        for g in ctx.graph_results:
            bad_investigation_ids.append(g.investigation_id)
            evt.add(g.event.id)
            evd.add(g.evidence.id)
            ent.update((g.seed_entity.id, g.entity.id))
            if g.connected_entity:
                ent.add(g.connected_entity.id)
            if g.relationship:
                rel.add(g.relationship.id)
            for step in g.path:
                ent.update((step.from_entity.id, step.to_entity.id))
                rel.add(step.relationship.id)
        for h in ctx.hybrid_results:
            bad_investigation_ids += [h.investigation_id, h.provenance.investigation_id]
            evt.add(h.event.id)
            evd.add(h.evidence.id)
            ent.update(h.provenance.graph_path_entity_ids)
            rel.update(h.provenance.graph_path_relationship_ids)
            if h.provenance.relationship_id:
                rel.add(h.provenance.relationship_id)
            if h.provenance.vector_document_id:
                vdoc.add(h.provenance.vector_document_id)
        evt.discard("")

        problems = [f"result stamped with investigation '{i}'" for i in bad_investigation_ids if i != inv_id]
        for label, model, ids in (
            ("entity", Entity, ent), ("relationship", Relationship, rel), ("event", ForensicEvent, evt), ("evidence", EvidenceFile, evd),
        ):
            if not ids:
                continue
            ok = db.scalar(select(func.count()).select_from(model).where(model.investigation_id == inv_id, model.id.in_(ids))) or 0
            if ok != len(ids):
                problems.append(f"{len(ids) - ok} {label} id(s) are not records of this investigation")
        if vdoc:
            ok = db.scalar(
                select(func.count()).select_from(VectorIndexEntry).where(
                    VectorIndexEntry.investigation_id == inv_id, VectorIndexEntry.document_id.in_(vdoc)
                )
            ) or 0
            if ok != len(vdoc):
                problems.append(f"{len(vdoc) - ok} vector document id(s) are not records of this investigation")
        if problems:
            logger.error("Isolation violation for investigation %s: %s", inv_id, "; ".join(problems))
            raise IsolationViolationError(
                f"Retrieval context for investigation '{inv_id}' referenced records outside it: " + "; ".join(problems)
            )
