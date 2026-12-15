"""
Semantic retrieval over the persistent vector index (Phase 2.3).

    QUERY -> QUERY EMBEDDING -> VECTOR SEARCH -> METADATA RESOLUTION -> REAL FORENSIC SOURCES

Guarantees
----------
* Isolation. Authorization is checked first (owner only). The search then runs on ONLY that
  investigation's own FAISS index (a separate file per investigation) and every metadata
  query is scoped by ``investigation_id``. Nothing from another case is ever loaded.
* Filters run BEFORE ranking. Event-level filters are resolved in the database into the set
  of eligible FAISS ids, and FAISS searches only those ids (``IDSelectorBatch``). Top-k is
  therefore the best k *within the filter*, not a post-filtered slice of the global top-k.
* Same model as the index. The query is embedded by the supplied ``EmbeddingService`` and the
  index is loaded with that service's model id / dimension as the expectation; a mismatch
  raises ``IndexModelMismatchError`` / ``IndexDimensionMismatchError`` instead of searching
  vectors from a different embedding space.
* Honest emptiness. One fixed ``min_score`` is applied once. There is no relaxing, retrying,
  padding or fallback. An empty result carries ``empty_reason`` saying which stage produced it.
  Failures are exceptions, never empty results.
* Every hit is verified against its live Phase 1 source before it is returned: the record
  must exist in this investigation, its evidence file and SHA-256 must match what was indexed,
  and its text must hash to what was embedded. Otherwise ``MissingSourceRecordError`` /
  ``IndexStaleError`` is raised (sync/rebuild the index) rather than returning a result whose
  score no longer describes its content.
* ``content`` is the exact text that was embedded (re-derived with the same deterministic
  functions and hash-checked), not a generated summary. Nothing is explained or invented.

Known limits: Phase 1 records added after the last index sync are invisible to search until
the index is synced (``GET .../vector-index`` reports ``pending_add``). A search racing a
concurrent index write can report a spurious inconsistency; retrying resolves it.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

import numpy as np
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.models.entity import Entity
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.models.investigation import Investigation
from app.models.relationship import Relationship
from app.models.vector_index import VectorIndexEntry
from app.schemas.semantic_search import (
    AppliedFilters,
    ResultProvenance,
    SemanticSearchRequest,
    SemanticSearchResponse,
    SemanticSearchResult,
)
from app.schemas.vector_document import SOURCE_TYPE_EVENT, SOURCE_TYPE_RELATIONSHIP
from app.services.embedding_service import EmbeddingService
from app.services.vector_document_service import hash_text
from app.services.vector_index_service import (
    MISSING_SOURCE_RECORD,
    STALE_METADATA,
    ConsistencyIssue,
    InvestigationNotFoundError,
    VectorIndexService,
    raise_for_issues,
)
from app.services.vector_text import event_to_text, relationship_to_text

logger = logging.getLogger(__name__)

__all__ = ["SemanticRetriever", "InvestigationAccessDeniedError", "InvestigationNotFoundError"]


class InvestigationAccessDeniedError(PermissionError):
    """The investigation exists but belongs to another user."""


@dataclass
class _Hit:
    entry: VectorIndexEntry
    score: float


class SemanticRetriever:
    def __init__(self, index_service: VectorIndexService | None = None, settings: Settings | None = None, vector_store=None):
        self._index = index_service or VectorIndexService()
        self._settings = settings
        self._vector_store = vector_store

    @property
    def vector_store(self):
        if self._vector_store is None:
            from app.services.retrieval.vector_store import FAISSVectorStore

            self._vector_store = FAISSVectorStore(
                index_service=self._index,
                retriever=self,
                settings=self._settings,
            )
        return self._vector_store

    def index_evidence(
        self, db: Session, investigation_id: str, embedder: EmbeddingService, *, rebuild: bool = False
    ):
        return self.vector_store.index_evidence(db, investigation_id, embedder, rebuild=rebuild)

    def search_evidence(
        self, db: Session, request: SemanticSearchRequest, *, requester_id: str, embedder: EmbeddingService
    ) -> SemanticSearchResponse:
        return self.search(db, request, requester_id=requester_id, embedder=embedder)

    def retrieve_top_k_evidence(
        self,
        db: Session,
        investigation_id: str,
        query: str,
        *,
        requester_id: str,
        embedder: EmbeddingService,
        top_k: int = 10,
        min_score: float | None = None,
    ) -> list[SemanticSearchResult]:
        return self.vector_store.retrieve_top_k_evidence(
            db,
            investigation_id,
            query,
            requester_id=requester_id,
            embedder=embedder,
            top_k=top_k,
            min_score=min_score,
        )

    @property
    def settings(self) -> Settings:
        return self._settings or get_settings()

    # ------------------------------------------------------------------ #
    def search(
        self, db: Session, request: SemanticSearchRequest, *, requester_id: str, embedder: EmbeddingService
    ) -> SemanticSearchResponse:
        """Raises: InvestigationNotFoundError, InvestigationAccessDeniedError, IndexInconsistentError
        (and subclasses: missing / corrupt / model-dimension-version mismatch / stale / missing source),
        EmbeddingModelLoadError, EmbeddingError. Never returns an empty result for a failure."""
        inv = self._authorize(db, request.investigation_id, requester_id)

        loaded = self._index.load_for_search(db, inv.id, embedder)
        info = embedder.info

        # Embedded before any filtering so a broken embedder always surfaces as an error.
        query_vector = np.asarray(
            [embedder.embed_text(self.settings.embedding_query_instruction + request.query)], dtype="float32"
        )
        if query_vector.shape != (1, loaded.record.embedding_dimension):  # pragma: no cover - guarded by verify
            raise AssertionError("query vector does not match the index dimension")

        min_score = request.min_score if request.min_score is not None else self.settings.retrieval_min_score
        entries = loaded.entries
        by_vector_id = {e.vector_id: e for e in entries}

        allowed_ids: list[int] | None = None
        candidates = len(entries)
        if request.has_filters:
            allowed_ids = self._eligible_vector_ids(db, inv.id, loaded.record.id, request)
            candidates = len(allowed_ids)

        hits: list[_Hit] = []
        if candidates:
            hits = self._rank(loaded.faiss_index, query_vector, min(request.top_k, candidates), allowed_ids, by_vector_id, min_score)

        results = self._resolve(db, inv.id, hits, loaded.record.revision, info.model_id)

        empty_reason = None
        if not results:
            empty_reason = (
                "index_empty" if not entries
                else "no_documents_match_filters" if candidates == 0
                else "no_results_above_min_score"
            )
        logger.info(
            "Semantic search investigation=%s query_chars=%d filters=%s candidates=%d results=%d",
            inv.id, len(request.query), request.has_filters, candidates, len(results),
        )
        return SemanticSearchResponse(
            investigation_id=inv.id,
            query=request.query,
            top_k=request.top_k,
            min_score=min_score,
            filters=AppliedFilters(**request.model_dump(include=set(AppliedFilters.model_fields))),
            embedding_model=info.model_id,
            index_revision=loaded.record.revision,
            index_document_count=len(entries),
            candidates_considered=candidates,
            result_count=len(results),
            results=results,
            empty_reason=empty_reason,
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

    @staticmethod
    def _eligible_vector_ids(db: Session, investigation_id: str, vector_index_id: str, req: SemanticSearchRequest) -> list[int]:
        """FAISS ids allowed by the filters, resolved from persisted metadata, scoped to this investigation."""
        stmt = select(VectorIndexEntry.vector_id).where(
            VectorIndexEntry.investigation_id == investigation_id,
            VectorIndexEntry.vector_index_id == vector_index_id,
        )
        if req.source_type:
            stmt = stmt.where(VectorIndexEntry.source_type.in_(req.source_type))
        if req.has_event_filters:
            # Inner join: an entry whose evidencing event is gone cannot satisfy an event filter.
            stmt = stmt.join(ForensicEvent, ForensicEvent.id == VectorIndexEntry.event_id).where(
                ForensicEvent.investigation_id == investigation_id
            )
            if req.start_time:
                stmt = stmt.where(ForensicEvent.timestamp >= req.start_time)
            if req.end_time:
                stmt = stmt.where(ForensicEvent.timestamp <= req.end_time)
            if req.severity:
                stmt = stmt.where(ForensicEvent.severity.in_(req.severity))
            for column, value in (
                (ForensicEvent.event_type, req.event_type), (ForensicEvent.host, req.host), (ForensicEvent.user, req.user),
            ):
                if value is not None:
                    stmt = stmt.where(func.lower(column) == value.lower())
        return sorted(set(db.scalars(stmt)))

    @staticmethod
    def _rank(index, query_vector, k: int, allowed_ids: list[int] | None, by_vector_id, min_score: float) -> list[_Hit]:
        import faiss

        params = None
        selector = None  # must outlive the search call
        if allowed_ids is not None:
            selector = faiss.IDSelectorBatch(np.asarray(allowed_ids, dtype="int64"))
            params = faiss.SearchParameters()
            params.sel = selector
        scores, ids = index.search(query_vector, k, params=params) if params is not None else index.search(query_vector, k)

        hits: list[_Hit] = []
        for score, vid in zip(scores[0], ids[0], strict=True):
            if vid < 0:  # FAISS pads with -1 when fewer than k vectors are eligible
                continue
            entry = by_vector_id.get(int(vid))
            if entry is None:  # pragma: no cover - verify() guarantees ids == metadata ids
                raise AssertionError(f"FAISS id {int(vid)} has no persisted metadata")
            # Inner product of L2-normalised vectors is cosine; clamp float32 rounding (1.0000001).
            clamped = max(-1.0, min(1.0, float(score)))
            if clamped >= min_score:
                hits.append(_Hit(entry, clamped))
        return hits  # FAISS returns descending score

    # ------------------------------------------------------------------ #
    def _resolve(self, db: Session, investigation_id: str, hits: list[_Hit], revision: int, model_id: str) -> list[SemanticSearchResult]:
        if not hits:
            return []
        entries = [h.entry for h in hits]

        event_ids = {e.event_id for e in entries if e.event_id}
        events = {
            e.id: e for e in db.scalars(select(ForensicEvent).where(
                ForensicEvent.investigation_id == investigation_id, ForensicEvent.id.in_(event_ids)))
        } if event_ids else {}
        evidence_ids = {e.evidence_id for e in entries}
        evidence = {
            e.id: e for e in db.scalars(select(EvidenceFile).where(
                EvidenceFile.investigation_id == investigation_id, EvidenceFile.id.in_(evidence_ids)))
        }
        rel_ids = {e.relationship_id for e in entries if e.relationship_id}
        relationships = {
            r.id: r for r in db.scalars(select(Relationship).where(
                Relationship.investigation_id == investigation_id, Relationship.id.in_(rel_ids)))
        } if rel_ids else {}
        entity_ids = {x for r in relationships.values() for x in (r.source_entity_id, r.target_entity_id)}
        entities = {
            e.id: e for e in db.scalars(select(Entity).where(
                Entity.investigation_id == investigation_id, Entity.id.in_(entity_ids)))
        } if entity_ids else {}

        missing: list[str] = []
        stale: list[str] = []
        texts: dict[str, str] = {}
        for entry in entries:
            ev = events.get(entry.event_id or "")
            evid = evidence.get(entry.evidence_id)
            text = None
            if ev is None or evid is None:
                missing.append(entry.document_id)
                continue
            if entry.source_type == SOURCE_TYPE_EVENT:
                if entry.source_id != ev.id:
                    missing.append(entry.document_id)
                    continue
                text = event_to_text(ev)
            elif entry.source_type == SOURCE_TYPE_RELATIONSHIP:
                rel = relationships.get(entry.relationship_id or "")
                src, tgt = (entities.get(rel.source_entity_id), entities.get(rel.target_entity_id)) if rel else (None, None)
                if rel is None or src is None or tgt is None or rel.id != entry.source_id:
                    missing.append(entry.document_id)
                    continue
                text = relationship_to_text(rel, src, tgt) if rel.source_event_id == entry.event_id else None
            if (
                text is None
                or hash_text(text) != entry.text_sha256
                or ev.evidence_file_id != entry.evidence_id
                or evid.sha256 != entry.evidence_sha256
            ):
                stale.append(entry.document_id)
                continue
            texts[entry.document_id] = text

        issues: list[ConsistencyIssue] = []
        if missing:
            issues.append(ConsistencyIssue(
                MISSING_SOURCE_RECORD,
                f"{len(missing)} matching document(s) refer to Phase 1 records that no longer exist in this investigation; sync the index",
                True, tuple(missing)))
        if stale:
            issues.append(ConsistencyIssue(
                STALE_METADATA,
                f"{len(stale)} matching document(s) no longer match their Phase 1 source or evidence; sync the index",
                True, tuple(stale)))
        raise_for_issues(issues)

        api_prefix = self.settings.api_prefix
        results: list[SemanticSearchResult] = []
        for rank, hit in enumerate(hits, start=1):
            e = hit.entry
            ev, evid = events[e.event_id], evidence[e.evidence_id]
            results.append(SemanticSearchResult(
                rank=rank,
                source_id=e.source_id,
                source_type=e.source_type,
                event_id=e.event_id,
                evidence_id=e.evidence_id,
                similarity_score=hit.score,
                content=texts[e.document_id],
                timestamp=ev.timestamp,
                severity=ev.severity,
                event_type=ev.event_type,
                host=ev.host,
                user=ev.user,
                investigation_id=investigation_id,
                provenance=ResultProvenance(
                    investigation_id=investigation_id,
                    vector_document_id=e.document_id,
                    vector_id=e.vector_id,
                    index_revision=revision,
                    embedding_model=model_id,
                    text_sha256=e.text_sha256,
                    source_type=e.source_type,
                    source_id=e.source_id,
                    event_id=e.event_id,
                    relationship_id=e.relationship_id,
                    source_file=ev.source_file,
                    raw_event_id=ev.raw_event_id,
                    evidence_id=evid.id,
                    evidence_sha256=evid.sha256,
                    evidence_filename=evid.original_filename,
                    evidence_download_path=f"{api_prefix}/evidence/{evid.id}/download",
                ),
            ))
        return results
