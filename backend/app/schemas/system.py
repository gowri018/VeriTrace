from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class AuditLogOut(BaseModel):
    id: str
    actor_user_id: str | None = None
    actor_email: str | None = None
    investigation_id: str | None = None
    action: str
    target_type: str
    target_id: str | None = None
    outcome: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    model_config = {"from_attributes": True}


class ParserCapabilityOut(BaseModel):
    extension: str
    format: str
    support_level: str
    notes: str


class SystemCapabilitiesOut(BaseModel):
    environment: str
    parser_version: str
    parsers: list[ParserCapabilityOut]
    max_upload_size_mb: int
    graph_backend: str
    embedding_model: str
    llm_provider: str
    llm_mode: str
    verifier_engine: str
    rate_limit_per_minute: int
    integrity_notice: str


class HealthStatusOut(BaseModel):
    status: str
    database: str
    upload_dir_writable: bool
    vector_index_dir_writable: bool
    environment: str
