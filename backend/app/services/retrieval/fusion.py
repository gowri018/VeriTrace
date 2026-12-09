"""
Candidate fusion, deduplication and ranking (Phase 2.4). Pure functions: no database, no I/O.

    semantic results  ┐
                      ├─ 1. normalise  2. merge + deduplicate by record  3. fuse scores  4. rank
    graph results     ┘

1. Normalise
   Every signal is mapped to [0, 1] by an ABSOLUTE rule (see ``scoring``), never relative to the batch.
2. Merge + deduplicate
   A retrieved record is identified by ``(source_type, source_id)`` - the identity a vector document
   has. The semantic leg returns at most one result per record; the graph leg can return the same
   record several times (reached from different seeds, or by different paths). All of these collapse
   into ONE candidate, which remembers every leg that found it. Nothing is concatenated.
3. Fuse
   semantic_score from the semantic result (0 if the semantic leg did not return the record);
   graph_score = best path_score + a bonus per extra distinct seed; metadata_relevance from the
   Phase 1 severity of the evidencing event; hybrid_score = the documented weighted sum.
4. Rank
   Descending hybrid_score with a fully deterministic tie-break (``_rank_key``), so identical input
   always yields identical order.

Both legs describe a record the same way (event + evidence + deterministic text), so the merged
result can always say what it is, why it was retrieved, and where it came from.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from app.schemas.hybrid_retrieval import (
    EventRef,
    EvidenceRef,
    GraphResult,
    GraphSignal,
    HybridProvenance,
    HybridResult,
    PathStep,
    RetrievalReason,
    ScoreBreakdown,
    SemanticSignal,
)
from app.schemas.semantic_search import SemanticSearchResult
from app.schemas.vector_document import SOURCE_TYPE_RELATIONSHIP
from app.services.retrieval.scoring import (
    GraphScoringConfig,
    HybridWeights,
    fuse_graph_score,
    hybrid_score,
    metadata_relevance,
    semantic_component,
    severity_factor,
)

_RESULT_NAMESPACE = uuid.UUID("5d1e7b36-2c84-4a09-8f3b-7e6a1c9d0b52")

RecordKey = tuple[str, str]  # (source_type, source_id)


@dataclass(frozen=True)
class FusionStats:
    semantic_candidates: int
    graph_candidates: int
    merged_candidates: int
    duplicates_removed: int
    found_by_both: int


def record_key(source_type: str, source_id: str) -> RecordKey:
    return (source_type, source_id)


def render_path(path: list[PathStep]) -> str:
    """'a(user) -[logged_into]-> b(host)'. A step walked against the stored edge is drawn with the
    arrow pointing the way the edge is actually stored: 'a(process) <-[spawned]- b(process)'."""
    if not path:
        return ""
    out = [f"{path[0].from_entity.name} ({path[0].from_entity.entity_type})"]
    for s in path:
        arrow = f"-[{s.relationship.relationship_type}]->" if s.direction == "forward" else f"<-[{s.relationship.relationship_type}]-"
        out.append(f"{arrow} {s.to_entity.name} ({s.to_entity.entity_type})")
    return " ".join(out)


def _event_ref_from_semantic(s: SemanticSearchResult) -> EventRef:
    p = s.provenance
    return EventRef(
        id=s.event_id or p.event_id or "", timestamp=s.timestamp, event_type=s.event_type, host=s.host, user=s.user,
        severity=s.severity, source_file=p.source_file, raw_event_id=p.raw_event_id, evidence_id=s.evidence_id,
    )


def _evidence_ref_from_semantic(s: SemanticSearchResult) -> EvidenceRef:
    p = s.provenance
    return EvidenceRef(
        id=p.evidence_id, sha256=p.evidence_sha256, original_filename=p.evidence_filename, download_path=p.evidence_download_path
    )


def _best_graph_result(group: list[GraphResult]) -> GraphResult:
    # highest path_score; then the shorter path; then a stable id tie-break
    return min(group, key=lambda g: (-round(g.score_components.path_score, 9), g.path_length, g.seed_entity.id, g.result_id))


def _reasons(sem: SemanticSearchResult | None, best: GraphResult | None, seeds: int, severity: str | None, weights: HybridWeights) -> list[RetrievalReason]:
    out: list[RetrievalReason] = []
    if sem is not None:
        out.append(RetrievalReason(
            kind="semantic_similarity",
            detail=f"cosine similarity {sem.similarity_score:.4f} between the query and indexed document {sem.provenance.vector_document_id}",
        ))
    if best is not None:
        m = best.query_match
        who = f"query-matched {m.entity.entity_type} '{m.entity.name}' (query text '{m.matched_text}', {m.match_method} match)"
        if best.result_type == "entity_event":
            out.append(RetrievalReason(kind="graph_direct_entity", detail=f"event directly references {who}"))
        else:
            n = best.path_length
            out.append(RetrievalReason(
                kind="graph_path", detail=f"reached from {who} in {n} hop{'s' if n != 1 else ''}: {render_path(best.path)}"
            ))
        if seeds > 1:
            out.append(RetrievalReason(
                kind="multiple_query_entities", detail=f"independently reached from {seeds} different query-matched entities"
            ))
    if severity_factor(severity) > 0:
        out.append(RetrievalReason(
            kind="event_severity", detail=f"evidencing event has Phase 1 triage severity '{severity}' (rule-based heuristic)"
        ))
    return out


def fuse_candidates(
    semantic_results: list[SemanticSearchResult],
    graph_results: list[GraphResult],
    *,
    investigation_id: str,
    weights: HybridWeights,
    scoring: GraphScoringConfig,
) -> tuple[list[HybridResult], FusionStats]:
    """-> (ALL fused candidates, ranked, ranks starting at 1; the caller slices top-k), stats."""
    sem_by_key: dict[RecordKey, SemanticSearchResult] = {}
    for s in semantic_results:
        k = record_key(s.source_type, s.source_id)
        cur = sem_by_key.get(k)
        if cur is None or s.similarity_score > cur.similarity_score:  # defensive: the leg already returns one per record
            sem_by_key[k] = s

    graph_by_key: dict[RecordKey, list[GraphResult]] = {}
    for g in graph_results:
        graph_by_key.setdefault(record_key(g.source_type, g.source_id), []).append(g)

    keys = sorted(set(sem_by_key) | set(graph_by_key))
    fused: list[tuple[tuple, HybridResult]] = []
    for key in keys:
        sem = sem_by_key.get(key)
        group = graph_by_key.get(key, [])
        best = _best_graph_result(group) if group else None
        seed_ids = sorted({g.seed_entity.id for g in group})

        # --- identity / provenance sources: both legs describe the same persisted record ------------
        if best is not None:
            event, evidence = best.event, best.evidence
        else:
            assert sem is not None
            event, evidence = _event_ref_from_semantic(sem), _evidence_ref_from_semantic(sem)
        content = sem.content if sem is not None else best.content  # type: ignore[union-attr]

        # --- scores -----------------------------------------------------------------------------
        sem_score = semantic_component(sem.similarity_score if sem else None)
        g_score = fuse_graph_score(best.score_components.path_score, len(seed_ids), scoring) if best else 0.0
        meta = metadata_relevance(event.severity, weights)
        total = hybrid_score(sem_score, g_score, meta, weights)

        sources = [s for s, present in (("semantic", sem is not None), ("graph", best is not None)) if present]
        source_type, source_id = key
        path = best.path if best else []
        result = HybridResult(
            rank=0,  # assigned after ranking
            result_id=str(uuid.uuid5(_RESULT_NAMESPACE, f"{investigation_id}|{source_type}|{source_id}")),
            investigation_id=investigation_id,
            source_type=source_type,
            source_id=source_id,
            retrieval_sources=sources,
            reasons=_reasons(sem, best, len(seed_ids), event.severity, weights),
            content=content,
            event=event,
            evidence=evidence,
            semantic=SemanticSignal(
                similarity_score=sem.similarity_score, vector_document_id=sem.provenance.vector_document_id,
                vector_id=sem.provenance.vector_id, index_revision=sem.provenance.index_revision,
                embedding_model=sem.provenance.embedding_model, text_sha256=sem.provenance.text_sha256,
            ) if sem else None,
            graph=GraphSignal(
                graph_score=g_score, best_path_score=best.score_components.path_score, path_length=best.path_length,
                seed_entity=best.seed_entity, entity=best.entity, relationship=best.relationship,
                connected_entity=best.connected_entity, path=best.path, score_components=best.score_components,
                distinct_seed_count=len(seed_ids), seed_entity_ids=seed_ids, alternative_path_count=len(group) - 1,
            ) if best else None,
            scores=ScoreBreakdown(
                semantic_score=sem_score, graph_score=g_score, metadata_relevance=meta, hybrid_score=total,
                semantic_weight=weights.semantic, graph_weight=weights.graph, metadata_weight=weights.metadata,
            ),
            provenance=HybridProvenance(
                investigation_id=investigation_id, source_type=source_type, source_id=source_id,
                event_id=event.id,
                relationship_id=source_id if source_type == SOURCE_TYPE_RELATIONSHIP else None,
                source_file=event.source_file, raw_event_id=event.raw_event_id,
                evidence_id=evidence.id, evidence_sha256=evidence.sha256, evidence_filename=evidence.original_filename,
                evidence_download_path=evidence.download_path,
                vector_document_id=sem.provenance.vector_document_id if sem else None,
                graph_path_entity_ids=(
                    [path[0].from_entity.id, *[s.to_entity.id for s in path]] if path
                    else ([best.seed_entity.id] if best else [])
                ),
                graph_path_relationship_ids=[s.relationship.id for s in path],
            ),
        )
        fused.append((_rank_key(result), result))

    fused.sort(key=lambda t: t[0])
    ranked: list[HybridResult] = []
    for i, (_, r) in enumerate(fused, start=1):
        ranked.append(r.model_copy(update={"rank": i}))

    found_by_both = sum(1 for r in ranked if len(r.retrieval_sources) == 2)
    merged = len(ranked)
    stats = FusionStats(
        semantic_candidates=len(semantic_results), graph_candidates=len(graph_results), merged_candidates=merged,
        duplicates_removed=len(semantic_results) + len(graph_results) - merged, found_by_both=found_by_both,
    )
    return ranked, stats


def _rank_key(r: HybridResult) -> tuple:
    ts = r.event.timestamp
    return (
        -round(r.scores.hybrid_score, 9),
        -len(r.retrieval_sources),
        -round(r.scores.semantic_score, 9),
        -round(r.scores.graph_score, 9),
        ts is None,
        ts.timestamp() if ts else 0.0,
        r.source_type,
        r.source_id,
    )
