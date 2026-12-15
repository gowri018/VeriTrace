"""
GraphRAG Context Builder (Phase 2 Module 8).

Given an investigation and a natural-language investigation query such as:
  "How did HOST-01 become compromised?"

constructs a strictly grounded, LLM-ready structured context containing:
  - query
  - evidence (retrieved hybrid evidence + evidence source files)
  - entities (relevant graph entities with risk & timestamps)
  - relationships (relevant graph edges with timestamp, confidence, provenance)
  - timeline (chronological forensic events)
  - attack_paths (causal multi-hop chains connecting relevant entities)
  - provenance & source_ids (traceable back to raw events and evidence files)

NEVER fabricates an answer or synthetic findings.
"""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.graph.queries import find_attack_path
from app.models.entity import Entity
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.models.relationship import Relationship
from app.schemas.graph import AttackPathOut
from app.schemas.hybrid_retrieval import (
    EntityRef,
    EvidenceSource,
    HybridResult,
    HybridRetrievalRequest,
    InvestigationInfo,
    RelatedEvent,
    RetrievalMetadata,
    StructuredForensicContext,
)
from app.services.embedding_service import EmbeddingService, get_embedding_service
from app.services.retrieval.hybrid_retriever import HybridRetriever


class GraphRAGEntityItem(BaseModel):
    id: str
    entity_type: str
    name: str
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    risk_score: int = 0
    max_severity: str = "informational"
    event_count: int = 0
    roles: list[str] = Field(default_factory=list)
    min_path_length: int | None = None
    source_event_ids: list[str] = Field(default_factory=list)


class GraphRAGRelationshipItem(BaseModel):
    id: str
    relationship_type: str
    source_entity: EntityRef
    target_entity: EntityRef
    source_event_id: str | None = None
    timestamp: datetime | None = None
    confidence: float = 1.0
    source: str | None = None


class GraphRAGProvenanceItem(BaseModel):
    source_type: str
    source_id: str
    event_id: str | None = None
    raw_event_id: str | None = None
    relationship_id: str | None = None
    evidence_id: str
    evidence_filename: str
    evidence_sha256: str
    evidence_download_path: str
    vector_document_id: str | None = None


class GraphRAGContext(BaseModel):
    """Grounded GraphRAG context ready for Phase 3 agents (no fabricated answer)."""

    query: str
    investigation_id: str
    investigation: InvestigationInfo
    evidence: list[HybridResult] = Field(default_factory=list)
    evidence_sources: list[EvidenceSource] = Field(default_factory=list)
    entities: list[GraphRAGEntityItem] = Field(default_factory=list)
    relationships: list[GraphRAGRelationshipItem] = Field(default_factory=list)
    timeline: list[RelatedEvent] = Field(default_factory=list)
    attack_paths: list[AttackPathOut] = Field(default_factory=list)
    provenance: list[GraphRAGProvenanceItem] = Field(default_factory=list)
    source_ids: dict[str, list[str]] = Field(default_factory=dict)
    retrieval_metadata: RetrievalMetadata
    grounded: bool = True


class GraphRAGContextRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    top_k: int = Field(default=10, ge=1, le=50)
    min_score: float | None = Field(default=None, ge=0.0, le=1.0)
    graph_max_depth: int = Field(default=3, ge=1, le=4)


class GraphRAGContextBuilder:
    """Assembles grounded GraphRAGContext from HybridRetriever + Knowledge Graph attack paths."""

    def __init__(self, hybrid_retriever: HybridRetriever | None = None):
        self.hybrid = hybrid_retriever or HybridRetriever()

    def build(
        self,
        db: Session,
        investigation_id: str,
        query: str,
        *,
        requester_id: str,
        embedder: EmbeddingService | None = None,
        top_k: int = 10,
        min_score: float | None = None,
        graph_max_depth: int = 3,
    ) -> GraphRAGContext:
        emb = embedder or get_embedding_service()
        req = HybridRetrievalRequest(
            investigation_id=investigation_id,
            query=query,
            top_k=top_k,
            min_score=min_score,
            graph_max_depth=graph_max_depth,
        )
        ctx: StructuredForensicContext = self.hybrid.retrieve(
            db, req, requester_id=requester_id, embedder=emb
        )
        return self.from_structured_context(db, ctx)

    def from_structured_context(self, db: Session, ctx: StructuredForensicContext) -> GraphRAGContext:
        inv_id = ctx.investigation.id
        seed_ids = {s.entity.id for s in ctx.retrieval_metadata.graph.seeds}
        relevant_entity_ids = {e.id for e in ctx.related_entities} | seed_ids

        # Find causal attack paths and prioritize paths touching the query-matched/retrieved entities.
        all_paths = find_attack_path(db, inv_id, max_depth=8, max_paths=10)
        if relevant_entity_ids:
            matching_paths = [
                p for p in all_paths if any(n.id in relevant_entity_ids for n in p.nodes)
            ]
            attack_paths = (matching_paths or all_paths)[:5]
        else:
            attack_paths = all_paths[:5]

        # Collect any additional entities/relationships/events referenced by selected attack paths.
        path_entity_ids = {n.id for p in attack_paths for n in p.nodes}
        path_rel_ids = {s.relationship_id for p in attack_paths for s in p.steps}
        path_event_ids = {s.source_event_id for p in attack_paths for s in p.steps if s.source_event_id}

        all_entity_ids = {e.id for e in ctx.related_entities} | path_entity_ids
        entities_db = {
            e.id: e
            for e in db.scalars(
                select(Entity).where(Entity.investigation_id == inv_id, Entity.id.in_(all_entity_ids))
            )
        } if all_entity_ids else {}

        related_entity_map = {e.id: e for e in ctx.related_entities}
        entities_out: list[GraphRAGEntityItem] = []
        for eid in sorted(
            entities_db,
            key=lambda x: (entities_db[x].entity_type, entities_db[x].name.lower(), x),
        ):
            ent = entities_db[eid]
            rel_ent = related_entity_map.get(eid)
            roles = list(rel_ent.roles) if rel_ent else (["attack_path"] if eid in path_entity_ids else [])
            if eid in path_entity_ids and "attack_path" not in roles:
                roles.append("attack_path")
            entities_out.append(
                GraphRAGEntityItem(
                    id=ent.id,
                    entity_type=ent.entity_type,
                    name=ent.name,
                    first_seen=ent.first_seen,
                    last_seen=ent.last_seen,
                    risk_score=ent.risk_score or 0,
                    max_severity=ent.max_severity or "informational",
                    event_count=ent.event_count or len(ent.source_event_ids or []),
                    roles=roles,
                    min_path_length=rel_ent.min_path_length if rel_ent else None,
                    source_event_ids=list(ent.source_event_ids or []),
                )
            )

        all_rel_ids = {r.id for r in ctx.related_relationships} | path_rel_ids
        rels_db = {
            r.id: r
            for r in db.scalars(
                select(Relationship).where(Relationship.investigation_id == inv_id, Relationship.id.in_(all_rel_ids))
            )
        } if all_rel_ids else {}
        rel_endpoint_ids = {x for r in rels_db.values() for x in (r.source_entity_id, r.target_entity_id)}
        missing_ent_ids = rel_endpoint_ids - set(entities_db)
        if missing_ent_ids:
            for e in db.scalars(
                select(Entity).where(Entity.investigation_id == inv_id, Entity.id.in_(missing_ent_ids))
            ):
                entities_db[e.id] = e

        relationships_out: list[GraphRAGRelationshipItem] = []
        for rid in sorted(rels_db):
            rel = rels_db[rid]
            src = entities_db.get(rel.source_entity_id)
            tgt = entities_db.get(rel.target_entity_id)
            if src is None or tgt is None:
                continue
            relationships_out.append(
                GraphRAGRelationshipItem(
                    id=rel.id,
                    relationship_type=rel.relationship_type,
                    source_entity=EntityRef(id=src.id, entity_type=src.entity_type, name=src.name),
                    target_entity=EntityRef(id=tgt.id, entity_type=tgt.entity_type, name=tgt.name),
                    source_event_id=rel.source_event_id,
                    timestamp=rel.timestamp,
                    confidence=rel.confidence if rel.confidence is not None else 1.0,
                    source=rel.source,
                )
            )

        # Chronological timeline combining hybrid-related events + attack-path events
        timeline_by_id: dict[str, RelatedEvent] = {ev.id: ev for ev in ctx.related_events}
        missing_ev_ids = path_event_ids - set(timeline_by_id)
        if missing_ev_ids:
            for ev in db.scalars(
                select(ForensicEvent).where(
                    ForensicEvent.investigation_id == inv_id,
                    ForensicEvent.id.in_(missing_ev_ids),
                )
            ):
                timeline_by_id[ev.id] = RelatedEvent(
                    id=ev.id,
                    timestamp=ev.timestamp,
                    event_type=ev.event_type,
                    host=ev.host,
                    user=ev.user,
                    process_name=ev.process_name,
                    parent_process=ev.parent_process,
                    command_line=ev.command_line,
                    file_path=ev.file_path,
                    source_ip=ev.source_ip,
                    destination_ip=ev.destination_ip,
                    severity=ev.severity,
                    risk_score=ev.risk_score,
                    matched_rules=[str(x) for x in (ev.matched_rules or [])],
                    source_file=ev.source_file,
                    raw_event_id=ev.raw_event_id,
                    evidence_id=ev.evidence_file_id,
                    result_ids=[],
                )
        timeline_out = sorted(
            timeline_by_id.values(),
            key=lambda e: (e.timestamp is None, e.timestamp.timestamp() if e.timestamp else 0.0, e.id),
        )

        # Provenance & source IDs
        provenance_out: list[GraphRAGProvenanceItem] = []
        seen_prov: set[tuple[str, str]] = set()
        for h in ctx.hybrid_results:
            key = (h.source_type, h.source_id)
            if key in seen_prov:
                continue
            seen_prov.add(key)
            p = h.provenance
            provenance_out.append(
                GraphRAGProvenanceItem(
                    source_type=p.source_type,
                    source_id=p.source_id,
                    event_id=p.event_id,
                    raw_event_id=p.raw_event_id,
                    relationship_id=p.relationship_id,
                    evidence_id=p.evidence_id,
                    evidence_filename=p.evidence_filename,
                    evidence_sha256=p.evidence_sha256,
                    evidence_download_path=p.evidence_download_path,
                    vector_document_id=p.vector_document_id,
                )
            )

        # Ensure evidence files referenced only by attack-path events also appear in provenance/evidence_sources
        ev_file_ids = {ev.evidence_id for ev in timeline_out if ev.evidence_id}
        known_ev_files = {es.id for es in ctx.evidence_sources}
        extra_ev_ids = ev_file_ids - known_ev_files
        evidence_sources = list(ctx.evidence_sources)
        if extra_ev_ids:
            prefix = self.hybrid.settings.api_prefix
            for ef in db.scalars(
                select(EvidenceFile).where(EvidenceFile.investigation_id == inv_id, EvidenceFile.id.in_(extra_ev_ids))
            ):
                evidence_sources.append(
                    EvidenceSource(
                        id=ef.id,
                        sha256=ef.sha256,
                        original_filename=ef.original_filename,
                        file_type=ef.file_type,
                        size_bytes=ef.size_bytes,
                        download_path=f"{prefix}/evidence/{ef.id}/download",
                        event_ids=sorted(ev.id for ev in timeline_out if ev.evidence_id == ef.id),
                        result_ids=[],
                    )
                )

        source_ids = {
            "event_ids": sorted({ev.id for ev in timeline_out}),
            "relationship_ids": sorted({r.id for r in relationships_out}),
            "entity_ids": sorted({e.id for e in entities_out}),
            "evidence_ids": sorted({es.id for es in evidence_sources}),
            "vector_document_ids": sorted(
                {p.vector_document_id for p in provenance_out if p.vector_document_id}
            ),
        }

        return GraphRAGContext(
            query=ctx.query.text,
            investigation_id=inv_id,
            investigation=ctx.investigation,
            evidence=ctx.hybrid_results,
            evidence_sources=evidence_sources,
            entities=entities_out,
            relationships=relationships_out,
            timeline=timeline_out,
            attack_paths=attack_paths,
            provenance=provenance_out,
            source_ids=source_ids,
            retrieval_metadata=ctx.retrieval_metadata,
            grounded=True,
        )


__all__ = [
    "GraphRAGContext",
    "GraphRAGContextRequest",
    "GraphRAGContextBuilder",
    "GraphRAGEntityItem",
    "GraphRAGRelationshipItem",
    "GraphRAGProvenanceItem",
]
