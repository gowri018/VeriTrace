from datetime import datetime

from pydantic import BaseModel, Field


class InvestigationBase(BaseModel):
    case_name: str = Field(min_length=1, max_length=255)
    host: str | None = Field(default=None, max_length=255)
    analyst: str | None = Field(default=None, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    incident_start: datetime | None = None
    incident_end: datetime | None = None
    timezone: str | None = Field(default=None, max_length=64)
    investigation_question: str | None = Field(default=None, max_length=1000)
    tags: list[str] = Field(default_factory=list)


class InvestigationCreate(InvestigationBase):
    case_id: str | None = Field(
        default=None,
        max_length=50,
        pattern=r"^[A-Za-z0-9._-]+$",
        description="Auto-generated if omitted, e.g. CASE-2026-A1B2C3",
    )


class InvestigationUpdate(BaseModel):
    """PATCH payload: every field optional, only provided fields are changed.
    `status` may be any of INVESTIGATION_STATUSES except 'Archived' - use the
    dedicated archive endpoint for that so archival is always explicit and
    auditable, not a side effect of a general-purpose edit."""

    case_name: str | None = Field(default=None, min_length=1, max_length=255)
    host: str | None = Field(default=None, max_length=255)
    analyst: str | None = Field(default=None, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    status: str | None = Field(
        default=None,
        description="One of: New, Investigating, Contained, Resolved",
    )
    incident_start: datetime | None = None
    incident_end: datetime | None = None
    timezone: str | None = Field(default=None, max_length=64)
    investigation_question: str | None = Field(default=None, max_length=1000)
    tags: list[str] | None = None


class InvestigationOut(InvestigationBase):
    id: str
    case_id: str
    status: str
    risk_level: str
    evidence_count: int = 0
    event_count: int = 0
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}
