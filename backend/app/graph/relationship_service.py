"""
Deterministic Relationship Extraction & CRUD Service (Phase 2 Module 2 & Module 3).

Supports all required forensic relationships:
  USER -> logged_into -> HOST
  HOST -> executed -> PROCESS
  PROCESS -> spawned -> PROCESS
  PROCESS -> created -> FILE
  HOST -> connected_to -> IP
  PROCESS -> connected_to -> IP (and DOMAIN)
  PROCESS -> downloaded -> FILE
  FILE -> modified -> FILE
  (plus Encoded Command event links, session links, and hash links)

Every relationship retains full provenance:
  source_event_id, timestamp, confidence, source
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.graph.entity_service import ExtractedEventEntities, is_download_event
from app.models.entity import Entity
from app.models.forensic_event import ForensicEvent
from app.models.relationship import Relationship


def create_relationship(
    db: Session,
    investigation_id: str,
    source: Entity | None,
    target: Entity | None,
    relationship_type: str,
    *,
    source_event_id: str | None = None,
    timestamp: datetime | None = None,
    confidence: float = 1.0,
    source_name: str | None = None,
    edge_keys: set[tuple[str, str, str]] | None = None,
) -> Relationship | None:
    """Idempotently creates a directed edge between two Entities with full provenance."""
    if source is None or target is None or source.id == target.id:
        return None
    key = (source.id, target.id, relationship_type)
    if edge_keys is not None and key in edge_keys:
        return None

    existing = db.execute(
        select(Relationship).where(
            Relationship.investigation_id == investigation_id,
            Relationship.source_entity_id == source.id,
            Relationship.target_entity_id == target.id,
            Relationship.relationship_type == relationship_type,
        )
    ).scalar_one_or_none()
    if existing is not None:
        if edge_keys is not None:
            edge_keys.add(key)
        # Backfill provenance if missing on an older record
        if existing.timestamp is None and timestamp is not None:
            existing.timestamp = timestamp
        if existing.source is None and source_name is not None:
            existing.source = source_name
        return existing

    if edge_keys is not None:
        edge_keys.add(key)
    rel = Relationship(
        investigation_id=investigation_id,
        source_entity_id=source.id,
        target_entity_id=target.id,
        relationship_type=relationship_type,
        source_event_id=source_event_id,
        timestamp=timestamp,
        confidence=max(0.0, min(1.0, float(confidence))),
        source=source_name,
    )
    db.add(rel)
    return rel


def extract_relationships_for_event(
    db: Session,
    event: ForensicEvent,
    entities: ExtractedEventEntities,
    *,
    edge_keys: set[tuple[str, str, str]] | None = None,
) -> list[Relationship]:
    """Deterministically extract all relationships evidenced by a single ForensicEvent."""
    inv_id = event.investigation_id
    prov_source = event.source_file or event.log_source or event.provider or "deterministic_extractor"
    created: list[Relationship] = []

    def link(
        src: Entity | None,
        tgt: Entity | None,
        rel_type: str,
        confidence: float = 1.0,
    ) -> None:
        rel = create_relationship(
            db,
            inv_id,
            src,
            tgt,
            rel_type,
            source_event_id=event.id,
            timestamp=event.timestamp,
            confidence=confidence,
            source_name=prov_source,
            edge_keys=edge_keys,
        )
        if rel is not None:
            created.append(rel)

    # 1. USER -> logged_into -> HOST
    link(entities.user, entities.host, "logged_into", confidence=1.0)

    # 2. PROCESS (parent) -> spawned -> PROCESS
    link(entities.parent_process, entities.process, "spawned", confidence=1.0)

    # 3. HOST -> executed -> PROCESS
    link(entities.host, entities.process, "executed", confidence=1.0)

    # 4. FILE relationships: downloaded vs created vs modified
    et_lower = (event.event_type or "").lower()
    downloaded = is_download_event(event)
    if entities.file is not None:
        if downloaded:
            link(entities.process, entities.file, "downloaded", confidence=0.9)
        elif entities.source_file_entity is not None:
            link(entities.source_file_entity, entities.file, "modified", confidence=0.95)
        elif "modif" in et_lower or "rename" in et_lower:
            # If no distinct source file exists, still track creation/modification cleanly.
            link(entities.process, entities.file, "created", confidence=0.9)
        else:
            link(entities.process, entities.file, "created", confidence=1.0)

    if entities.source_file_entity is not None and entities.file is not None:
        link(entities.source_file_entity, entities.file, "modified", confidence=0.95)

    # 5. Network connections: PROCESS -> connected_to -> IP/DOMAIN, HOST -> connected_to -> IP
    link(entities.process, entities.destination_ip, "connected_to", confidence=1.0 if event.destination_ip else 0.85)
    link(entities.host, entities.destination_ip, "connected_to", confidence=1.0 if event.destination_ip else 0.85)
    link(entities.source_ip, entities.host, "connected_to", confidence=1.0)
    link(entities.process, entities.domain, "connected_to", confidence=0.9)

    # 6. Encoded command chain: PROCESS -> executed -> Encoded Command -> connected_to / downloaded / created
    if entities.encoded_command is not None:
        link(entities.process, entities.encoded_command, "executed", confidence=0.95)
        link(entities.encoded_command, entities.destination_ip, "connected_to", confidence=0.9)
        link(entities.encoded_command, entities.domain, "connected_to", confidence=0.85)
        if entities.file is not None:
            link(entities.encoded_command, entities.file, "downloaded" if downloaded else "created", confidence=0.9)

    # 7. Session & hash provenance
    link(entities.user, entities.session, "has_session", confidence=1.0)
    link(entities.session, entities.host, "session_on_host", confidence=1.0)
    for hash_e in entities.hashes:
        anchor = entities.file or entities.process
        link(anchor, hash_e, "has_hash", confidence=1.0)

    return created


def find_relationships(
    db: Session,
    investigation_id: str,
    *,
    entity_id: str | None = None,
    relationship_type: str | None = None,
) -> list[Relationship]:
    stmt = select(Relationship).where(Relationship.investigation_id == investigation_id)
    if entity_id:
        stmt = stmt.where(
            (Relationship.source_entity_id == entity_id) | (Relationship.target_entity_id == entity_id)
        )
    if relationship_type:
        stmt = stmt.where(Relationship.relationship_type == relationship_type)
    return list(db.execute(stmt.order_by(Relationship.timestamp.asc(), Relationship.id.asc())).scalars().all())


class RelationshipExtractionService:
    """Reusable deterministic relationship extraction service (Module 2)."""

    def extract_for_event(
        self,
        db: Session,
        event: ForensicEvent,
        entities: ExtractedEventEntities,
        edge_keys: set[tuple[str, str, str]] | None = None,
    ) -> list[Relationship]:
        return extract_relationships_for_event(db, event, entities, edge_keys=edge_keys)

    def create_relationship(self, db: Session, investigation_id: str, *args, **kwargs) -> Relationship | None:
        return create_relationship(db, investigation_id, *args, **kwargs)
