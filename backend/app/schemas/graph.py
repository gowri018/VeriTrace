from datetime import datetime

from pydantic import BaseModel


class GraphNode(BaseModel):
    id: str
    type: str  # user/host/process/file/ip/domain
    label: str
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    event_count: int = 0
    max_severity: str = "informational"


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    relationship_type: str
    event_id: str | None = None


class InvestigationGraph(BaseModel):
    investigation_id: str
    nodes: list[GraphNode]
    edges: list[GraphEdge]
