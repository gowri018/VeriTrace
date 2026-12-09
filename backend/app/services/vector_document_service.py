"""
Builds VectorDocuments from REAL persisted Phase 1 records (Phase 2.1).

This module only READS Phase 1 tables. It never creates events, entities,
relationships or evidence, and never invents text: document text comes solely
from ``vector_text`` over fields that exist on the stored record.

Provenance is enforced at build time. A record that cannot be traced
VectorDocument -> record -> EvidenceFile is rejected (ProvenanceError) or
reported in ``BuildResult.skipped`` - never silently emitted as an orphan.

Scope: forensic events and relationships. Entities are intentionally not
converted yet: Phase 1 stores no entity -> event/evidence link, so an entity
document could not satisfy the provenance chain.
"""
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entity import Entity
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.models.relationship import Relationship
from app.schemas.vector_document import (
    SOURCE_TYPE_EVENT,
    SOURCE_TYPE_RELATIONSHIP,
    VectorDocument,
    hash_text,
    make_document_id,
)
from app.services.embedding_service import EmbeddingService
from app.services.vector_text import event_to_text, relationship_to_text


class ProvenanceError(ValueError):
    """A Phase 1 record cannot be traced back to its evidence."""


class EmptyEmbeddingTextError(ValueError):
    """A record has no fields from which embedding text can be built."""


@dataclass(frozen=True)
class SkippedRecord:
    source_type: str
    source_id: str
    reason: str


@dataclass
class BuildResult:
    documents: list[VectorDocument] = field(default_factory=list)
    skipped: list[SkippedRecord] = field(default_factory=list)


def _require_evidence(investigation_id: str, evidence_file_id: str | None, evidence: EvidenceFile | None, what: str) -> EvidenceFile:
    if not evidence_file_id:
        raise ProvenanceError(f"{what} has no evidence_file_id; refusing to create an orphan vector document")
    if evidence is None or evidence.id != evidence_file_id:
        raise ProvenanceError(f"{what}: evidence file '{evidence_file_id}' was not found")
    if evidence.investigation_id != investigation_id:
        raise ProvenanceError(f"{what}: evidence file belongs to a different investigation")
    return evidence


def build_event_document(event: ForensicEvent, evidence: EvidenceFile | None) -> VectorDocument:
    """Convert one persisted ForensicEvent (+ its EvidenceFile) to a VectorDocument."""
    ev = _require_evidence(event.investigation_id, event.evidence_file_id, evidence, f"Event {event.id}")
    text = event_to_text(event)
    if not text.strip():
        raise EmptyEmbeddingTextError(f"Event {event.id} has no embeddable fields")
    return VectorDocument(
        document_id=make_document_id(event.investigation_id, SOURCE_TYPE_EVENT, event.id),
        investigation_id=event.investigation_id,
        source_type=SOURCE_TYPE_EVENT,
        source_id=event.id,
        event_id=event.id,
        evidence_id=ev.id,
        evidence_sha256=ev.sha256,
        source_file=event.source_file,
        raw_event_id=event.raw_event_id,
        text=text,
        text_sha256=hash_text(text),
        event_timestamp=event.timestamp,
    )


def build_relationship_document(
    relationship: Relationship,
    source: Entity,
    target: Entity,
    event: ForensicEvent | None,
    evidence: EvidenceFile | None,
) -> VectorDocument:
    """Convert one persisted Relationship to a VectorDocument, traced via its evidencing event."""
    what = f"Relationship {relationship.id}"
    if not relationship.source_event_id:
        raise ProvenanceError(f"{what} has no source_event_id; refusing to create an orphan vector document")
    if event is None or event.id != relationship.source_event_id:
        raise ProvenanceError(f"{what}: evidencing event '{relationship.source_event_id}' was not found")
    inv = relationship.investigation_id
    if event.investigation_id != inv or source.investigation_id != inv or target.investigation_id != inv:
        raise ProvenanceError(f"{what}: linked records belong to a different investigation")
    if source.id != relationship.source_entity_id or target.id != relationship.target_entity_id:
        raise ProvenanceError(f"{what}: supplied entities do not match the relationship's endpoints")
    ev = _require_evidence(inv, event.evidence_file_id, evidence, what)

    text = relationship_to_text(relationship, source, target)
    return VectorDocument(
        document_id=make_document_id(inv, SOURCE_TYPE_RELATIONSHIP, relationship.id),
        investigation_id=inv,
        source_type=SOURCE_TYPE_RELATIONSHIP,
        source_id=relationship.id,
        event_id=event.id,
        evidence_id=ev.id,
        relationship_id=relationship.id,
        related_entity_ids=[source.id, target.id],
        evidence_sha256=ev.sha256,
        source_file=event.source_file,
        raw_event_id=event.raw_event_id,
        text=text,
        text_sha256=hash_text(text),
        event_timestamp=event.timestamp,
    )


def build_documents_for_investigation(db: Session, investigation_id: str) -> BuildResult:
    """Build documents for every event and relationship persisted for an investigation.

    Output order is deterministic (events by timestamp then id, relationships by id).
    Records that cannot be converted are listed in ``skipped`` with a reason.
    An investigation with no stored records yields an empty result - nothing is fabricated.
    """
    result = BuildResult()

    evidence_by_id = {
        e.id: e for e in db.scalars(select(EvidenceFile).where(EvidenceFile.investigation_id == investigation_id))
    }
    events = list(
        db.scalars(
            select(ForensicEvent)
            .where(ForensicEvent.investigation_id == investigation_id)
            .order_by(ForensicEvent.timestamp.is_(None), ForensicEvent.timestamp, ForensicEvent.id)
        )
    )
    events_by_id = {e.id: e for e in events}

    for event in events:
        try:
            result.documents.append(build_event_document(event, evidence_by_id.get(event.evidence_file_id or "")))
        except (ProvenanceError, EmptyEmbeddingTextError) as exc:
            result.skipped.append(SkippedRecord(SOURCE_TYPE_EVENT, event.id, str(exc)))

    entities_by_id = {
        e.id: e for e in db.scalars(select(Entity).where(Entity.investigation_id == investigation_id))
    }
    relationships = db.scalars(
        select(Relationship).where(Relationship.investigation_id == investigation_id).order_by(Relationship.id)
    )
    for rel in relationships:
        event = events_by_id.get(rel.source_event_id or "")
        evidence = evidence_by_id.get((event.evidence_file_id if event else None) or "")
        source, target = entities_by_id.get(rel.source_entity_id), entities_by_id.get(rel.target_entity_id)
        if source is None or target is None:
            result.skipped.append(SkippedRecord(SOURCE_TYPE_RELATIONSHIP, rel.id, "endpoint entity not found"))
            continue
        try:
            result.documents.append(build_relationship_document(rel, source, target, event, evidence))
        except ProvenanceError as exc:
            result.skipped.append(SkippedRecord(SOURCE_TYPE_RELATIONSHIP, rel.id, str(exc)))

    return result


def embed_documents(documents: list[VectorDocument], service: EmbeddingService) -> list[VectorDocument]:
    """Embed documents with ``service`` and return embedded copies (input order preserved).
    Each copy records the model id and dimension that produced its vector. Nothing is persisted."""
    if not documents:
        return []
    info = service.load()
    vectors = service.embed_texts([d.text for d in documents])
    return [d.with_embedding(v, info.model_id) for d, v in zip(documents, vectors, strict=True)]
