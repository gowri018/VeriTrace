from pydantic import BaseModel


class SeverityDistribution(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0


class ActivityPoint(BaseModel):
    date: str
    event_count: int


class DashboardSummary(BaseModel):
    active_investigations: int
    evidence_items: int
    failed_evidence_files: int = 0
    suspicious_events: int
    critical_findings: int
    unresolved_findings: int = 0
    severity_distribution: SeverityDistribution
    activity: list[ActivityPoint]
