"""
Persistent vector indexing (Phase 2.2).

Pipeline:  real Phase 1 records -> VectorDocument -> embedding -> FAISS -> persisted metadata.
This module INDEXES (and loads an index for searching); ranking lives in
services/retrieval/semantic_retriever.py (Phase 2.3).

Architecture
------------
* ONE FAISS index per investigation: ``<VECTOR_INDEX_DIR>/<investigation_id>/index-r<revision>.faiss``.
  Investigation A's vectors are physically absent from B's index, so cross-investigation
  leakage is impossible by construction rather than by filtering. Every public method
  takes an ``investigation_id`` and every query is scoped by it; documents whose
  ``investigation_id`` differs are rejected.
* ``faiss.IndexIDMap2(IndexFlatIP)``: exact inner-product search (== cosine, vectors are
  L2-normalised), with stable int64 ids so single vectors can be removed/replaced without
  a rebuild. Exact flat search is appropriate at per-case scale; swap the inner index if
  a case ever reaches millions of vectors.
* Authoritative mapping lives in the DATABASE (``vector_indexes`` + ``vector_index_entries``),
  never only in memory: FAISS id -> document id / source type / source id / event id /
  evidence id / model / dimension / text hash / timestamps. The FAISS file holds only vectors.
* Nothing is cached in memory between calls; every operation reloads from disk, so a process
  restart changes nothing.
* Crash safety (copy-on-write): every mutation writes a NEW file ``index-r<N+1>.faiss``
  (tmp + fsync + rename), then commits the DB (pointing at the new file, with its SHA-256),
  and only then deletes the old file. A crash before the commit leaves the previous index and
  metadata fully intact. An optimistic ``revision`` check rejects concurrent writers.
* Incremental: the Phase 1 records are diffed against persisted entries by stable
  ``document_id`` + content fingerprint. Only new/changed documents are embedded; removed
  source records are dropped from the index; unchanged documents are untouched.

Consistency
-----------
``verify()`` reports every problem with a stable code. Operations never continue silently on
an inconsistent index: they raise a specific ``IndexInconsistentError`` subclass carrying all
issues. Two kinds of issue exist:
  * structural (missing/corrupt file, model/dimension/version mismatch, count/id mismatch) -
    NOT repairable by an incremental sync; use ``rebuild_index``.
  * drift (``stale_metadata``, ``missing_source_record``) - Phase 1 data changed after
    indexing; ``sync``/``build_index`` repairs these and reports what it did.

Limits: writers are serialised per investigation within a process (lock) and across processes
by the optimistic revision check (the loser gets ``IndexConcurrentModificationError``). The
planner rebuilds vector documents for the whole investigation to diff them (DB reads only -
embedding is incremental).
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

import numpy as np
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db_types import utcnow
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.models.investigation import Investigation
from app.models.vector_index import VectorIndex, VectorIndexEntry
from app.schemas.vector_document import VectorDocument
from app.services.embedding_service import EmbeddingService
from app.services.vector_document_service import build_documents_for_investigation

logger = logging.getLogger(__name__)

INDEX_FORMAT_VERSION = 1

_UUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")
_INDEX_FILE_RE = re.compile(r"^index-r(\d+)\.faiss$")

# Issue codes
MISSING_INDEX = "missing_index"
MISSING_INDEX_FILE = "missing_index_file"
CORRUPT_INDEX_FILE = "corrupt_index_file"
COUNT_MISMATCH = "count_mismatch"
ID_MISMATCH = "id_mismatch"
MODEL_MISMATCH = "model_mismatch"
DIMENSION_MISMATCH = "dimension_mismatch"
VERSION_INCOMPATIBLE = "version_incompatible"
STALE_METADATA = "stale_metadata"
MISSING_SOURCE_RECORD = "missing_source_record"

_DRIFT_CODES = {STALE_METADATA, MISSING_SOURCE_RECORD}


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
class VectorIndexError(RuntimeError):
    """Base class for vector index failures."""


@dataclass(frozen=True)
class ConsistencyIssue:
    code: str
    message: str
    repairable_by_sync: bool = False
    document_ids: tuple[str, ...] = ()


class IndexInconsistentError(VectorIndexError):
    def __init__(self, issues: list[ConsistencyIssue]):
        self.issues = issues
        super().__init__("; ".join(f"[{i.code}] {i.message}" for i in issues))


class IndexMissingError(IndexInconsistentError): ...
class IndexCorruptError(IndexInconsistentError): ...
class IndexModelMismatchError(IndexInconsistentError): ...
class IndexDimensionMismatchError(IndexInconsistentError): ...
class IndexVersionError(IndexInconsistentError): ...
class IndexStaleError(IndexInconsistentError): ...
class MissingSourceRecordError(IndexInconsistentError): ...


# Priority order used to choose the exception type when several issues exist.
_ERROR_FOR_CODE: list[tuple[str, type[IndexInconsistentError]]] = [
    (MISSING_INDEX, IndexMissingError),
    (MISSING_INDEX_FILE, IndexMissingError),
    (CORRUPT_INDEX_FILE, IndexCorruptError),
    (VERSION_INCOMPATIBLE, IndexVersionError),
    (MODEL_MISMATCH, IndexModelMismatchError),
    (DIMENSION_MISMATCH, IndexDimensionMismatchError),
    (COUNT_MISMATCH, IndexCorruptError),
    (ID_MISMATCH, IndexCorruptError),
    (MISSING_SOURCE_RECORD, MissingSourceRecordError),
    (STALE_METADATA, IndexStaleError),
]


def raise_for_issues(issues: list[ConsistencyIssue]) -> None:
    if not issues:
        return
    codes = {i.code for i in issues}
    for code, exc in _ERROR_FOR_CODE:
        if code in codes:
            raise exc(issues)
    raise IndexInconsistentError(issues)  # pragma: no cover - unknown code


class IndexAlreadyExistsError(VectorIndexError): ...
class IndexConcurrentModificationError(VectorIndexError): ...
class InvestigationNotFoundError(VectorIndexError): ...


class InvestigationMismatchError(VectorIndexError, ValueError):
    """A document for a different investigation was offered to this investigation's index."""


# --------------------------------------------------------------------------- #
# Result types
# --------------------------------------------------------------------------- #
@dataclass
class IndexOperationResult:
    operation: str
    investigation_id: str
    added: int = 0
    updated: int = 0
    removed: int = 0
    unchanged: int = 0
    embedded: int = 0  # number of texts actually sent to the embedding model
    skipped: list[dict] = field(default_factory=list)  # Phase 1 records that could not be documented
    revision: int | None = None
    document_count: int = 0


@dataclass
class IndexStatus:
    investigation_id: str
    exists: bool
    healthy: bool
    issues: list[ConsistencyIssue] = field(default_factory=list)
    embedding_model: str | None = None
    embedding_dimension: int | None = None
    index_version: int | None = None
    revision: int | None = None
    document_count: int = 0
    counts_by_source_type: dict[str, int] = field(default_factory=dict)
    # None == unknown (the index is structurally unusable, so a diff against Phase 1 is not meaningful).
    pending_add: int | None = None
    pending_update: int | None = None
    pending_remove: int | None = None
    index_file: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    last_built_at: datetime | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class LoadedIndex:
    """A structurally verified index ready to be searched (Phase 2.3)."""

    record: VectorIndex
    entries: list[VectorIndexEntry]
    faiss_index: object


@dataclass
class _Plan:
    documents: list[VectorDocument]
    skipped: list[dict]
    to_add: list[VectorDocument]
    to_update: list[VectorDocument]
    unchanged: list[VectorDocument]
    obsolete: list[VectorIndexEntry]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


def _lock_for(investigation_id: str) -> threading.Lock:
    with _locks_guard:
        return _locks.setdefault(investigation_id, threading.Lock())


def _fingerprint(doc: VectorDocument) -> tuple:
    return (doc.text_sha256, doc.evidence_sha256, doc.evidence_id, doc.event_id, doc.relationship_id)


def _entry_fingerprint(e: VectorIndexEntry) -> tuple:
    return (e.text_sha256, e.evidence_sha256, e.evidence_id, e.event_id, e.relationship_id)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _new_faiss_index(dimension: int):
    import faiss

    return faiss.IndexIDMap2(faiss.IndexFlatIP(dimension))


def _faiss_ids(index) -> set[int]:
    import faiss

    return {int(x) for x in faiss.vector_to_array(index.id_map)}


class VectorIndexService:
    def __init__(self, base_dir: Path | str | None = None):
        self._base_dir = Path(base_dir) if base_dir else None

    # ------------------------------------------------------------------ paths
    @property
    def base_dir(self) -> Path:
        return self._base_dir or get_settings().vector_index_path

    def investigation_dir(self, investigation_id: str) -> Path:
        if not _UUID_RE.match(investigation_id or ""):
            raise ValueError(f"Invalid investigation id {investigation_id!r}")
        return self.base_dir / investigation_id

    def _index_path(self, record: VectorIndex) -> Path:
        if not _INDEX_FILE_RE.match(record.index_file or ""):
            raise IndexCorruptError([ConsistencyIssue(CORRUPT_INDEX_FILE, f"Unsafe index file name {record.index_file!r}")])
        return self.investigation_dir(record.investigation_id) / record.index_file

    # --------------------------------------------------------------- lookups
    @staticmethod
    def _get_record(db: Session, investigation_id: str) -> VectorIndex | None:
        return db.execute(select(VectorIndex).where(VectorIndex.investigation_id == investigation_id)).scalar_one_or_none()

    @staticmethod
    def _entries(db: Session, record: VectorIndex) -> list[VectorIndexEntry]:
        return list(
            db.scalars(
                select(VectorIndexEntry)
                .where(
                    VectorIndexEntry.vector_index_id == record.id,
                    VectorIndexEntry.investigation_id == record.investigation_id,
                )
                .order_by(VectorIndexEntry.vector_id)
            )
        )

    def list_entries(self, db: Session, investigation_id: str) -> list[VectorIndexEntry]:
        """Persisted vector-id -> source mappings for ONE investigation."""
        record = self._get_record(db, investigation_id)
        return self._entries(db, record) if record else []

    @staticmethod
    def _require_investigation(db: Session, investigation_id: str) -> None:
        if db.get(Investigation, investigation_id) is None:
            raise InvestigationNotFoundError(f"Investigation '{investigation_id}' does not exist")

    # ---------------------------------------------------------- verification
    def _verify_structure(
        self,
        db: Session,
        investigation_id: str,
        record: VectorIndex | None,
        expected_model: str | None,
        expected_dimension: int | None,
    ):
        """Returns (issues, entries, faiss_index_or_None). Structural checks only."""
        import faiss

        if record is None:
            return [ConsistencyIssue(MISSING_INDEX, f"No vector index exists for investigation '{investigation_id}'")], [], None

        issues: list[ConsistencyIssue] = []
        entries = self._entries(db, record)

        if record.index_version != INDEX_FORMAT_VERSION:
            issues.append(ConsistencyIssue(
                VERSION_INCOMPATIBLE,
                f"Index format version {record.index_version} is not supported (expected {INDEX_FORMAT_VERSION}); rebuild it",
            ))
        if expected_model is not None and record.embedding_model != expected_model:
            issues.append(ConsistencyIssue(
                MODEL_MISMATCH,
                f"Index was built with embedding model '{record.embedding_model}' but '{expected_model}' is configured; rebuild the index",
            ))
        if expected_dimension is not None and record.embedding_dimension != expected_dimension:
            issues.append(ConsistencyIssue(
                DIMENSION_MISMATCH,
                f"Index dimension is {record.embedding_dimension} but the embedding model produces {expected_dimension}; rebuild the index",
            ))
        bad_models = sorted({e.embedding_model for e in entries if e.embedding_model != record.embedding_model})
        bad_dims = sorted({e.embedding_dimension for e in entries if e.embedding_dimension != record.embedding_dimension})
        if bad_models:
            issues.append(ConsistencyIssue(MODEL_MISMATCH, f"Entries embedded with other model(s) {bad_models}; rebuild the index"))
        if bad_dims:
            issues.append(ConsistencyIssue(DIMENSION_MISMATCH, f"Entries have other dimension(s) {bad_dims}; rebuild the index"))
        if any(e.investigation_id != investigation_id for e in entries):  # pragma: no cover - defensive
            issues.append(ConsistencyIssue(ID_MISMATCH, "Entries belonging to another investigation found in this index"))

        try:
            path = self._index_path(record)
        except IndexCorruptError as exc:
            return issues + exc.issues, entries, None
        if not path.is_file():
            issues.append(ConsistencyIssue(MISSING_INDEX_FILE, f"Index file '{record.index_file}' is missing from disk; rebuild the index"))
            return issues, entries, None

        actual_sha = _sha256_file(path)
        if actual_sha != record.index_sha256:
            issues.append(ConsistencyIssue(
                CORRUPT_INDEX_FILE, f"Index file '{record.index_file}' does not match its recorded SHA-256 (corrupt, truncated or replaced)"
            ))
            return issues, entries, None
        try:
            index = faiss.read_index(str(path))
        except Exception as exc:
            issues.append(ConsistencyIssue(CORRUPT_INDEX_FILE, f"Index file cannot be read by FAISS: {type(exc).__name__}: {exc}"))
            return issues, entries, None
        if not hasattr(index, "id_map") or index.d != record.embedding_dimension:
            issues.append(ConsistencyIssue(
                DIMENSION_MISMATCH if hasattr(index, "id_map") else CORRUPT_INDEX_FILE,
                f"Index file layout (dimension {getattr(index, 'd', '?')}) does not match its metadata ({record.embedding_dimension})",
            ))
            return issues, entries, None

        ids = _faiss_ids(index)
        entry_ids = {e.vector_id for e in entries}
        if not (index.ntotal == record.document_count == len(entries)):
            issues.append(ConsistencyIssue(
                COUNT_MISMATCH,
                f"Vector count disagrees: faiss={index.ntotal}, recorded={record.document_count}, metadata rows={len(entries)}",
            ))
        if ids != entry_ids:
            issues.append(ConsistencyIssue(
                ID_MISMATCH,
                f"FAISS ids and persisted metadata differ ({len(ids - entry_ids)} unmapped vectors, {len(entry_ids - ids)} entries without vectors)",
            ))
        return issues, entries, index

    def _plan(self, db: Session, investigation_id: str, entries: list[VectorIndexEntry]) -> _Plan:
        built = build_documents_for_investigation(db, investigation_id)
        by_entry = {e.document_id: e for e in entries}
        by_doc = {d.document_id: d for d in built.documents}
        to_add, to_update, unchanged = [], [], []
        for d in built.documents:
            e = by_entry.get(d.document_id)
            if e is None:
                to_add.append(d)
            elif _entry_fingerprint(e) != _fingerprint(d):
                to_update.append(d)
            else:
                unchanged.append(d)
        obsolete = [e for e in entries if e.document_id not in by_doc]
        skipped = [{"source_type": s.source_type, "source_id": s.source_id, "reason": s.reason} for s in built.skipped]
        return _Plan(built.documents, skipped, to_add, to_update, unchanged, obsolete)

    @staticmethod
    def _drift_issues(plan: _Plan) -> list[ConsistencyIssue]:
        issues = []
        if plan.to_update:
            issues.append(ConsistencyIssue(
                STALE_METADATA, f"{len(plan.to_update)} indexed document(s) no longer match their Phase 1 source; sync the index",
                True, tuple(d.document_id for d in plan.to_update),
            ))
        if plan.obsolete:
            issues.append(ConsistencyIssue(
                MISSING_SOURCE_RECORD,
                f"{len(plan.obsolete)} indexed document(s) refer to Phase 1 records that no longer exist or are no longer traceable; sync the index",
                True, tuple(e.document_id for e in plan.obsolete),
            ))
        return issues

    def verify(
        self,
        db: Session,
        investigation_id: str,
        expected_model: str | None = None,
        expected_dimension: int | None = None,
        check_sources: bool = True,
    ) -> list[ConsistencyIssue]:
        """Every consistency problem found (empty list == healthy). Never raises for index problems."""
        record = self._get_record(db, investigation_id)
        issues, entries, _ = self._verify_structure(db, investigation_id, record, expected_model, expected_dimension)
        if check_sources and record is not None and not any(not i.repairable_by_sync for i in issues):
            issues += self._drift_issues(self._plan(db, investigation_id, entries))
        return issues

    def ensure_consistent(self, db: Session, investigation_id: str, service: EmbeddingService | None = None) -> None:
        """Raise a specific IndexInconsistentError if ANYTHING is wrong. Strict (drift included); see ``load_for_search`` for the retrieval path."""
        info = service.info if service is not None else None
        raise_for_issues(self.verify(db, investigation_id, info.model_id if info else None, info.dimension if info else None))

    # ----------------------------------------------------------------- status
    def get_status(self, db: Session, investigation_id: str, expected_model: str | None = None) -> IndexStatus:
        """Describes the index without loading the embedding model and without raising for index problems."""
        record = self._get_record(db, investigation_id)
        issues, entries, _ = self._verify_structure(db, investigation_id, record, expected_model, None)
        status = IndexStatus(investigation_id=investigation_id, exists=record is not None, healthy=False, issues=issues)
        if record is None:
            return status
        status.embedding_model, status.embedding_dimension = record.embedding_model, record.embedding_dimension
        status.index_version, status.revision, status.document_count = record.index_version, record.revision, len(entries)
        status.index_file = record.index_file
        status.created_at, status.updated_at, status.last_built_at = record.created_at, record.updated_at, record.last_built_at
        for e in entries:
            status.counts_by_source_type[e.source_type] = status.counts_by_source_type.get(e.source_type, 0) + 1
        if not any(not i.repairable_by_sync for i in issues):
            plan = self._plan(db, investigation_id, entries)
            status.pending_add, status.pending_update, status.pending_remove = len(plan.to_add), len(plan.to_update), len(plan.obsolete)
            status.issues = issues + self._drift_issues(plan)
        status.healthy = not status.issues
        return status

    # -------------------------------------------------------------- mutation
    def _write_index_file(self, investigation_id: str, revision: int, index) -> tuple[str, str]:
        import faiss

        directory = self.investigation_dir(investigation_id)
        directory.mkdir(parents=True, exist_ok=True)
        name = f"index-r{revision}.faiss"
        final, tmp = directory / name, directory / f".{name}.tmp"
        faiss.write_index(index, str(tmp))
        with open(tmp, "rb+") as f:
            os.fsync(f.fileno())
        os.replace(tmp, final)
        return name, _sha256_file(final)

    def _cleanup_files(self, investigation_id: str, keep: str) -> None:
        directory = self.investigation_dir(investigation_id)
        if not directory.is_dir():
            return
        for p in directory.iterdir():
            if p.name != keep and (_INDEX_FILE_RE.match(p.name) or p.name.endswith(".tmp")):
                try:
                    p.unlink()
                except OSError:  # pragma: no cover - best effort
                    logger.warning("Could not delete stale index file %s", p)

    def _apply(
        self,
        db: Session,
        investigation_id: str,
        record: VectorIndex | None,
        index,
        existing: dict[str, VectorIndexEntry],
        upserts: list[tuple[VectorDocument, list[float]]],
        remove_entries: list[VectorIndexEntry],
        *,
        model_id: str,
        dimension: int,
        full_rebuild: bool = False,
        operation: str,
    ) -> int:
        """Mutate `index` in memory, write a new file, then commit the DB. Returns the new revision."""
        now = utcnow()
        next_id = record.next_vector_id if record else 1
        new_revision = record.revision + 1 if record else 0

        remove_ids = {e.vector_id for e in remove_entries} | {
            existing[d.document_id].vector_id for d, _ in upserts if d.document_id in existing
        }
        if remove_ids:
            import faiss  # noqa: F401

            index.remove_ids(np.array(sorted(remove_ids), dtype="int64"))
        new_ids = list(range(next_id, next_id + len(upserts)))
        if upserts:
            matrix = np.array([v for _, v in upserts], dtype="float32")
            if matrix.ndim != 2 or matrix.shape[1] != dimension:
                raise IndexDimensionMismatchError([ConsistencyIssue(
                    DIMENSION_MISMATCH, f"Vectors have dimension {matrix.shape[-1]}, index expects {dimension}")])
            index.add_with_ids(matrix, np.array(new_ids, dtype="int64"))

        # Optimistic concurrency, part 1: refuse BEFORE writing if someone else already advanced the index
        # (new file names are revision-derived, so a stale writer could otherwise collide with a live file).
        if record is not None:
            current = db.execute(select(VectorIndex.revision).where(VectorIndex.id == record.id)).scalar_one_or_none()
            if current != record.revision:
                raise IndexConcurrentModificationError(
                    f"Vector index for investigation '{investigation_id}' was modified concurrently; retry")
        name, sha = self._write_index_file(investigation_id, new_revision, index)
        try:
            if record is None:
                record = VectorIndex(
                    investigation_id=investigation_id, embedding_model=model_id, embedding_dimension=dimension,
                    index_version=INDEX_FORMAT_VERSION, revision=new_revision, next_vector_id=next_id + len(upserts),
                    document_count=index.ntotal, index_file=name, index_sha256=sha, created_at=now, updated_at=now,
                    last_built_at=now if full_rebuild else None,
                )
                db.add(record)
                db.flush()
            else:
                values = dict(
                    embedding_model=model_id, embedding_dimension=dimension, index_version=INDEX_FORMAT_VERSION,
                    revision=new_revision, next_vector_id=next_id + len(upserts), document_count=index.ntotal,
                    index_file=name, index_sha256=sha, updated_at=now,
                )
                if full_rebuild:
                    values["last_built_at"] = now
                res = db.execute(
                    update(VectorIndex).where(VectorIndex.id == record.id, VectorIndex.revision == record.revision).values(**values)
                )
                if res.rowcount != 1:
                    raise IndexConcurrentModificationError(
                        f"Vector index for investigation '{investigation_id}' was modified concurrently; retry")
                db.expire(record)
                record = self._get_record(db, investigation_id)

            if full_rebuild:
                db.execute(delete(VectorIndexEntry).where(VectorIndexEntry.vector_index_id == record.id))
                existing = {}
            elif remove_entries:
                db.execute(delete(VectorIndexEntry).where(VectorIndexEntry.id.in_([e.id for e in remove_entries])))
            db.flush()

            for (doc, _), vid in zip(upserts, new_ids, strict=True):
                row = existing.get(doc.document_id)
                fields = dict(
                    vector_id=vid, source_type=doc.source_type, source_id=doc.source_id, event_id=doc.event_id,
                    evidence_id=doc.evidence_id, relationship_id=doc.relationship_id, evidence_sha256=doc.evidence_sha256,
                    text_sha256=doc.text_sha256, embedding_model=model_id, embedding_dimension=dimension, updated_at=now,
                )
                if row is not None:
                    for k, v in fields.items():
                        setattr(row, k, v)
                else:
                    db.add(VectorIndexEntry(
                        vector_index_id=record.id, investigation_id=investigation_id, document_id=doc.document_id,
                        created_at=now, **fields,
                    ))
            db.commit()
        except BaseException:
            db.rollback()
            # Remove our new file - unless the DB now points at it (a concurrent writer won the race).
            try:
                live = self._get_record(db, investigation_id)
                if live is None or live.index_file != name:
                    (self.investigation_dir(investigation_id) / name).unlink(missing_ok=True)
            except Exception:  # pragma: no cover - best effort
                logger.warning("Could not clean up index file %s after failure", name)
            raise
        self._cleanup_files(investigation_id, keep=name)
        logger.info("Vector index %s for %s: revision %s, %s vectors", operation, investigation_id, new_revision, index.ntotal)
        return new_revision

    @staticmethod
    def _embed(service: EmbeddingService, docs: list[VectorDocument]) -> list[tuple[VectorDocument, list[float]]]:
        if not docs:
            return []
        vectors = service.embed_texts([d.text for d in docs])
        return list(zip(docs, vectors, strict=True))

    def _load_checked(self, db, investigation_id, service, *, allow_drift: bool):
        """Returns (record, entries, faiss_index). Raises on structural problems (and drift unless allowed)."""
        info = service.info
        record = self._get_record(db, investigation_id)
        issues, entries, index = self._verify_structure(db, investigation_id, record, info.model_id, info.dimension)
        if not allow_drift:
            raise_for_issues(issues)
        else:
            raise_for_issues([i for i in issues if not i.repairable_by_sync])
        return record, entries, index

    def load_for_search(self, db: Session, investigation_id: str, service: EmbeddingService) -> LoadedIndex:
        """Load THIS investigation's index for searching, or raise a specific IndexInconsistentError.

        The index's existence is checked before the embedding model is touched, so "no index"
        is never reported as an embedding problem. Structural problems (missing/corrupt file,
        model/dimension/version mismatch, count/id mismatch) always raise. Phase 1 drift is NOT
        checked here (it would mean rebuilding every document per query); the retriever
        verifies each hit against its live Phase 1 source instead.
        """
        if self._get_record(db, investigation_id) is None:
            raise IndexMissingError([ConsistencyIssue(
                MISSING_INDEX, f"No vector index exists for investigation '{investigation_id}'")])
        record, entries, index = self._load_checked(db, investigation_id, service, allow_drift=True)
        return LoadedIndex(record=record, entries=entries, faiss_index=index)

    # ------------------------------------------------------------ operations
    def create_index(self, db: Session, investigation_id: str, service: EmbeddingService) -> IndexOperationResult:
        """Create an EMPTY index. Contains no documents until build/sync/index_documents is called."""
        self._require_investigation(db, investigation_id)
        info = service.info
        with _lock_for(investigation_id):
            if self._get_record(db, investigation_id) is not None:
                raise IndexAlreadyExistsError(f"A vector index already exists for investigation '{investigation_id}'")
            index = _new_faiss_index(info.dimension)
            rev = self._apply(db, investigation_id, None, index, {}, [], [], model_id=info.model_id,
                              dimension=info.dimension, operation="create")
        return IndexOperationResult("create", investigation_id, revision=rev, document_count=0)

    def rebuild_index(self, db: Session, investigation_id: str, service: EmbeddingService) -> IndexOperationResult:
        """Discard whatever exists (even a corrupt or model-mismatched index) and re-embed everything."""
        self._require_investigation(db, investigation_id)
        info = service.info
        with _lock_for(investigation_id):
            record = self._get_record(db, investigation_id)
            plan = self._plan(db, investigation_id, [])
            upserts = self._embed(service, plan.documents)
            index = _new_faiss_index(info.dimension)
            rev = self._apply(db, investigation_id, record, index, {}, upserts, [], model_id=info.model_id,
                              dimension=info.dimension, full_rebuild=True, operation="rebuild")
        return IndexOperationResult(
            "rebuild", investigation_id, added=len(upserts), embedded=len(upserts), skipped=plan.skipped,
            revision=rev, document_count=len(upserts),
        )

    def sync(self, db: Session, investigation_id: str, service: EmbeddingService) -> IndexOperationResult:
        """Incremental: embed+add NEW Phase 1 documents, re-embed CHANGED ones, drop OBSOLETE ones."""
        self._require_investigation(db, investigation_id)
        with _lock_for(investigation_id):
            record, entries, index = self._load_checked(db, investigation_id, service, allow_drift=True)
            plan = self._plan(db, investigation_id, entries)
            changed = plan.to_add + plan.to_update
            if not changed and not plan.obsolete:
                return IndexOperationResult(
                    "sync", investigation_id, unchanged=len(plan.unchanged), skipped=plan.skipped,
                    revision=record.revision, document_count=len(entries),
                )
            upserts = self._embed(service, changed)
            info = service.info
            rev = self._apply(
                db, investigation_id, record, index, {e.document_id: e for e in entries}, upserts, plan.obsolete,
                model_id=info.model_id, dimension=info.dimension, operation="sync",
            )
        return IndexOperationResult(
            "sync", investigation_id, added=len(plan.to_add), updated=len(plan.to_update), removed=len(plan.obsolete),
            unchanged=len(plan.unchanged), embedded=len(upserts), skipped=plan.skipped, revision=rev,
            document_count=len(plan.unchanged) + len(upserts),
        )

    def build_index(self, db: Session, investigation_id: str, service: EmbeddingService) -> IndexOperationResult:
        """Full build if no index exists yet; otherwise an incremental sync."""
        self._require_investigation(db, investigation_id)
        if self._get_record(db, investigation_id) is None:
            result = self.rebuild_index(db, investigation_id, service)
            result.operation = "build"
            return result
        return self.sync(db, investigation_id, service)

    def index_documents(
        self, db: Session, investigation_id: str, documents: list[VectorDocument], service: EmbeddingService
    ) -> IndexOperationResult:
        """Upsert specific documents: new ones are added, changed ones replaced, identical ones skipped."""
        self._require_investigation(db, investigation_id)
        foreign = [d.document_id for d in documents if d.investigation_id != investigation_id]
        if foreign:
            raise InvestigationMismatchError(
                f"{len(foreign)} document(s) belong to a different investigation and cannot be indexed here")
        self._assert_sources_exist(db, investigation_id, documents)
        with _lock_for(investigation_id):
            record, entries, index = self._load_checked(db, investigation_id, service, allow_drift=True)
            existing = {e.document_id: e for e in entries}
            todo, unchanged, seen = [], 0, set()
            for d in documents:
                if d.document_id in seen:
                    continue
                seen.add(d.document_id)
                e = existing.get(d.document_id)
                if e is not None and _entry_fingerprint(e) == _fingerprint(d):
                    unchanged += 1
                else:
                    todo.append(d)
            if not todo:
                return IndexOperationResult("index_documents", investigation_id, unchanged=unchanged,
                                            revision=record.revision, document_count=len(entries))
            upserts = self._embed(service, todo)
            info = service.info
            rev = self._apply(db, investigation_id, record, index, existing, upserts, [], model_id=info.model_id,
                              dimension=info.dimension, operation="index_documents")
        added = sum(1 for d in todo if d.document_id not in existing)
        return IndexOperationResult(
            "index_documents", investigation_id, added=added, updated=len(todo) - added, unchanged=unchanged,
            embedded=len(todo), revision=rev, document_count=len(entries) + added,
        )

    def remove_documents(
        self, db: Session, investigation_id: str, document_ids: list[str], service: EmbeddingService
    ) -> IndexOperationResult:
        """Remove documents by id from this investigation's index. Unknown ids are ignored."""
        self._require_investigation(db, investigation_id)
        with _lock_for(investigation_id):
            record, entries, index = self._load_checked(db, investigation_id, service, allow_drift=True)
            wanted = set(document_ids)
            doomed = [e for e in entries if e.document_id in wanted]
            if not doomed:
                return IndexOperationResult("remove_documents", investigation_id, unchanged=len(entries),
                                            revision=record.revision, document_count=len(entries))
            info = service.info
            rev = self._apply(db, investigation_id, record, index, {e.document_id: e for e in entries}, [], doomed,
                              model_id=info.model_id, dimension=info.dimension, operation="remove_documents")
        return IndexOperationResult("remove_documents", investigation_id, removed=len(doomed),
                                    unchanged=len(entries) - len(doomed), revision=rev,
                                    document_count=len(entries) - len(doomed))

    def delete_index(self, db: Session, investigation_id: str) -> bool:
        """Delete the index metadata and files for an investigation. Returns False if none existed."""
        with _lock_for(investigation_id):
            record = self._get_record(db, investigation_id)
            if record is not None:
                db.delete(record)  # entries cascade
                db.commit()
            directory = self.investigation_dir(investigation_id)
            existed = record is not None or directory.exists()
            if directory.exists():
                shutil.rmtree(directory)
            return existed

    # --------------------------------------------------------------- helpers
    @staticmethod
    def _assert_sources_exist(db: Session, investigation_id: str, documents: list[VectorDocument]) -> None:
        """Documents offered directly must still match real, persisted Phase 1 records."""
        event_ids = {d.event_id for d in documents if d.event_id}
        evidence_ids = {d.evidence_id for d in documents}
        found_events = set(db.scalars(select(ForensicEvent.id).where(
            ForensicEvent.investigation_id == investigation_id, ForensicEvent.id.in_(event_ids)))) if event_ids else set()
        found_evidence = set(db.scalars(select(EvidenceFile.id).where(
            EvidenceFile.investigation_id == investigation_id, EvidenceFile.id.in_(evidence_ids)))) if evidence_ids else set()
        missing = [d.document_id for d in documents
                   if (d.event_id and d.event_id not in found_events) or d.evidence_id not in found_evidence]
        if missing:
            raise MissingSourceRecordError([ConsistencyIssue(
                MISSING_SOURCE_RECORD, f"{len(missing)} document(s) refer to Phase 1 records that do not exist in this investigation",
                False, tuple(missing))])
