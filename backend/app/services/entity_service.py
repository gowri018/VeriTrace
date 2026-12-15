"""
Entity & Relationship extraction facade (Phase 1 & Phase 2 integration).

Delegates to `app.graph.entity_service` and `app.graph.relationship_service` while
preserving the Phase 1 symbols imported by `evidence_service`, `query_entities`,
and `graph_retriever`. Optionally syncs the investigation to Neo4j if configured.
"""
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.graph.entity_service import (
    CASE_INSENSITIVE_ENTITY_TYPES as _CASE_INSENSITIVE_ENTITY_TYPES,
    DOMAIN_RE as _DOMAIN_RE,
    extract_domain as _extract_domain,
    extract_entities_from_event,
    extract_session_id as _extract_session_id,
)
from app.graph.relationship_service import extract_relationships_for_event
from app.models.forensic_event import ForensicEvent
from app.models.relationship import Relationship


def extract_entities_and_relationships(
    db: Session,
    investigation_id: str,
    evidence_file_id: str | None = None,
) -> None:
    """Runs deterministic entity and relationship extraction over normalized events
    for an investigation (optionally scoped to a single just-ingested evidence file)."""
    query = select(ForensicEvent).where(ForensicEvent.investigation_id == investigation_id)
    if evidence_file_id:
        query = query.where(ForensicEvent.evidence_file_id == evidence_file_id)
    events = list(db.execute(query.order_by(ForensicEvent.timestamp.asc(), ForensicEvent.id.asc())).scalars().all())

    cache: dict = {}
    edge_keys: set[tuple[str, str, str]] = {
        (src, dst, rtype)
        for src, dst, rtype in db.execute(
            select(
                Relationship.source_entity_id,
                Relationship.target_entity_id,
                Relationship.relationship_type,
            ).where(Relationship.investigation_id == investigation_id)
        ).all()
    }

    for event in events:
        extracted = extract_entities_from_event(db, event, cache=cache)
        extract_relationships_for_event(db, event, extracted, edge_keys=edge_keys)

    db.flush()
