from datetime import datetime

from pydantic import BaseModel, Field


class GraphNode(BaseModel):
    id: str
    type: str  # user/host/process/file/ip/domain/hash/session/event
    label: str
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    event_count: int = 0
    max_severity: str = "informational"
    risk_score: int = 0
    source_event_ids: list[str] = Field(default_factory=list)
    provenance: list[str] = Field(default_factory=list)


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    relationship_type: str
    event_id: str | None = None
    timestamp: datetime | None = None
    confidence: float = 1.0
    provenance_source: str | None = None


class InvestigationGraph(BaseModel):
    investigation_id: str
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    backend: str = "sqlalchemy"


class EntityOut(BaseModel):
    id: str
    investigation_id: str
    entity_type: str
    name: str
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    risk_score: int = 0
    max_severity: str = "informational"
    event_count: int = 0
    source_event_ids: list[str] = Field(default_factory=list)


class EntityEventSummary(BaseModel):
    id: str
    timestamp: datetime | None = None
    event_type: str | None = None
    host: str | None = None
    user: str | None = None
    process_name: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    file_path: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    severity: str = "informational"
    risk_score: int = 0
    source_file: str | None = None
    raw_event_id: str | None = None
    evidence_file_id: str | None = None


class RelationshipViewOut(BaseModel):
    id: str
    investigation_id: str
    relationship_type: str
    source_entity_id: str
    source_entity_type: str
    source_entity_name: str
    target_entity_id: str
    target_entity_type: str
    target_entity_name: str
    source_event_id: str | None = None
    timestamp: datetime | None = None
    confidence: float = 1.0
    source: str | None = None


class EntityDetailOut(BaseModel):
    entity: EntityOut
    related_events: list[EntityEventSummary]
    relationships: list[RelationshipViewOut]
    neighbors: list[EntityOut]
    provenance_files: list[str] = Field(default_factory=list)


class AttackPathStepOut(BaseModel):
    from_entity_id: str
    from_entity_type: str
    from_entity_name: str
    relationship_id: str
    relationship_type: str
    to_entity_id: str
    to_entity_type: str
    to_entity_name: str
    direction: str = "forward"
    source_event_id: str | None = None
    timestamp: datetime | None = None
    confidence: float = 1.0


class AttackPathOut(BaseModel):
    path_id: str
    nodes: list[EntityOut]
    steps: list[AttackPathStepOut]
    score: float = 0.0
    max_severity: str = "informational"
    summary: str
