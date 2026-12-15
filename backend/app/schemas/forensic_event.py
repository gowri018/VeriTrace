from datetime import datetime

from pydantic import BaseModel, Field


class ForensicEventOut(BaseModel):
    id: str
    investigation_id: str
    evidence_file_id: str | None
    timestamp: datetime | None
    event_type: str | None
    host: str | None
    user: str | None
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    process_name: str | None
    parent_process: str | None
    command_line: str | None
    file_path: str | None
    hashes: dict[str, str] = {}
    event_id: str | None = None
    provider: str | None = None
    log_source: str | None = None
    severity: str
    risk_score: int
    triage_reasons: list[str] = []
    matched_rules: list[str] = []
    rule_version: str | None = None
    triage_verified: str = "UNREVIEWED"
    triage_verified_note: str | None = None
    triage_verified_at: datetime | None = None
    raw_event_id: str | None
    source_file: str | None

    model_config = {"from_attributes": True}


class ForensicEventDetail(ForensicEventOut):
    """Adds the raw, unmodified original record for the Raw Evidence view,
    completing provenance: normalized event -> evidence file -> source record."""
    raw_event: dict | None = None


class EventTriageVerifyRequest(BaseModel):
    triage_verified: str = Field(pattern="^(UNREVIEWED|CONFIRMED|FALSE_POSITIVE|NEEDS_REVIEW)$")
    triage_verified_note: str | None = Field(default=None, max_length=2000)
