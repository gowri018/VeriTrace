from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class AgentRunRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)


class FindingOut(BaseModel):
    id: str
    investigation_id: str
    run_id: str | None = None
    title: str
    description: str
    severity: str
    confidence: float
    claim_type: str  # OBSERVATION | HYPOTHESIS | FINDING
    status: str  # HYPOTHESIS | SUPPORTED | REQUIRES_REVIEW
    evidence_ids: list[str] = Field(default_factory=list)
    entity_ids: list[str] = Field(default_factory=list)
    relationship_ids: list[str] = Field(default_factory=list)
    mitre_techniques: list[dict[str, Any]] = Field(default_factory=list)
    source_agents: list[str] = Field(default_factory=list)
    verification_status: str | None = None
    triage_risk_score: int = 0
    triage_breakdown: dict[str, Any] = Field(default_factory=dict)
    explanation: dict[str, Any] = Field(default_factory=dict)
    analyst_disposition: str = "UNREVIEWED"
    analyst_notes: str | None = None
    corrected_severity: str | None = None
    reviewed_by_id: str | None = None
    reviewed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class FindingReviewRequest(BaseModel):
    analyst_disposition: str = Field(pattern="^(UNREVIEWED|APPROVED|REJECTED|NEEDS_MORE_EVIDENCE)$")
    analyst_notes: str | None = Field(default=None, max_length=4000)
    corrected_severity: str | None = Field(default=None, pattern="^(critical|high|medium|low|informational)$")


class MitreReviewRequest(BaseModel):
    technique_id: str = Field(min_length=2, max_length=40)
    analyst_status: str = Field(pattern="^(candidate|confirmed|rejected)$")


class AgentTraceOut(BaseModel):
    id: str
    run_id: str
    investigation_id: str
    agent_name: str
    status: str
    start_time: datetime
    end_time: datetime | None = None
    duration_ms: int
    input_payload: dict[str, Any] = Field(default_factory=dict)
    tools_used: list[dict[str, Any]] = Field(default_factory=list)
    retrieved_evidence_ids: list[str] = Field(default_factory=list)
    output_payload: dict[str, Any] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class AgentRunSummaryOut(BaseModel):
    id: str
    investigation_id: str
    query: str
    status: str
    llm_provider: str
    llm_model: str
    llm_mode: str
    research_metrics: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    started_at: datetime
    completed_at: datetime | None = None

    model_config = {"from_attributes": True}


class AgentRunDetailOut(AgentRunSummaryOut):
    state_snapshot: dict[str, Any] = Field(default_factory=dict)
    traces: list[AgentTraceOut] = Field(default_factory=list)
    findings: list[FindingOut] = Field(default_factory=list)


class MitreTechniqueMappingOut(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    reason: str
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    confidence: float = 0.0
    investigation_id: str
    run_id: str | None = None
    analyst_status: str = "candidate"
    attck_version: str = "ATT&CK v15 (rule-grounded table)"


class LLMStatusOut(BaseModel):
    provider: str
    model: str
    mode: str
    is_deterministic: bool
    allowed_tools: list[str]
    agents: list[str]
