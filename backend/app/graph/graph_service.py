"""
Builds the investigation attack graph (nodes + edges) from the relational
Entity/Relationship tables. This is generated from real backend event data -
never hardcoded on the frontend. Phase 2 will replace the storage layer with
Neo4j while keeping this same GraphNode/GraphEdge output contract, so the
frontend and API do not need to change.
"""
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.models.entity import Entity
from app.models.forensic_event import ForensicEvent
from app.models.relationship import Relationship
from app.schemas.graph import GraphEdge, GraphNode, InvestigationGraph

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}

# Kept in sync with entity_service._CASE_INSENSITIVE_ENTITY_TYPES: entity
# identity for these types is case-insensitive, so event lookups here must
# match the same way or a real event referencing the entity under a
# different case would be silently missed from its stats.
_CASE_INSENSITIVE_ENTITY_TYPES = {"user", "host", "process", "domain", "hash"}

# One or more ForensicEvent columns that can carry each entity type. A
# process entity, for example, may only ever appear as a *parent* process
# in the events on file (never as the direct `process_name`) - checking a
# single column would silently undercount/misreport it as having zero
# events despite being a real, edge-connected node.
_ENTITY_EVENT_COLUMNS = {
    "user": (ForensicEvent.user,),
    "host": (ForensicEvent.host,),
    "process": (ForensicEvent.process_name, ForensicEvent.parent_process),
    "file": (ForensicEvent.file_path,),
    "ip": (ForensicEvent.source_ip, ForensicEvent.destination_ip),
}


def build_investigation_graph(db: Session, investigation_id: str) -> InvestigationGraph:
    # Explicit ordering (rather than relying on incidental SQL/storage
    # order) is what makes graph generation deterministic: the same
    # underlying Entity/Relationship rows always produce nodes/edges in the
    # same order across repeated calls.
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
        event_count, max_severity = _entity_event_stats(db, investigation_id, entity)
        nodes.append(
            GraphNode(
                id=entity.id,
                type=entity.entity_type,
                label=entity.name,
                first_seen=entity.first_seen,
                last_seen=entity.last_seen,
                event_count=event_count,
                max_severity=max_severity,
            )
        )

    edges = [
        GraphEdge(
            id=rel.id,
            source=rel.source_entity_id,
            target=rel.target_entity_id,
            relationship_type=rel.relationship_type,
            event_id=rel.source_event_id,
        )
        for rel in relationships
    ]

    return InvestigationGraph(investigation_id=investigation_id, nodes=nodes, edges=edges)


def _entity_event_stats(db: Session, investigation_id: str, entity: Entity) -> tuple[int, str]:
    """Count of events touching this entity (via any column that type can
    appear in) + the highest severity seen among them, used to color/size
    nodes on the frontend."""
    columns = _ENTITY_EVENT_COLUMNS.get(entity.entity_type)
    if not columns:
        return 0, "informational"

    if entity.entity_type in _CASE_INSENSITIVE_ENTITY_TYPES:
        name_match = or_(*(func.lower(col) == entity.name.lower() for col in columns))
    else:
        name_match = or_(*(col == entity.name for col in columns))

    events = (
        db.query(ForensicEvent)
        .filter(ForensicEvent.investigation_id == investigation_id, name_match)
        .all()
    )
    if not events:
        return 0, "informational"

    max_severity = max(events, key=lambda e: _SEVERITY_RANK.get(e.severity, 0)).severity
    return len(events), max_severity
