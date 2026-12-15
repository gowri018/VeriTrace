from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.agents import FindingOut


class VerificationClaimOut(BaseModel):
    id: str
    investigation_id: str
    run_id: str | None = None
    finding_id: str | None = None
    claim_id: str
    subject: str
    predicate: str
    object: str
    claim_text: str
    timestamp_range: list[str | None] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    source_agent: str
    confidence: float
    rule_id: str
    verification_status: str
    z3_result: dict[str, Any] = Field(default_factory=dict)
    evidence_chain: list[dict[str, Any]] = Field(default_factory=list)
    provenance: list[dict[str, Any]] = Field(default_factory=list)
    contradictions: list[str] = Field(default_factory=list)
    explanation: dict[str, Any] = Field(default_factory=dict)
    triage_risk_score: int = 0
    triage_breakdown: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    model_config = {"from_attributes": True}


class VerifyRequest(BaseModel):
    run_id: str | None = None


class VerifyResponse(BaseModel):
    investigation_id: str
    claims_count: int
    findings_count: int
    status_counts: dict[str, int] = Field(default_factory=dict)
    max_triage_risk_score: int = 0
    claims: list[VerificationClaimOut] = Field(default_factory=list)
    findings: list[FindingOut] = Field(default_factory=list)


class VerificationSummaryOut(BaseModel):
    total_claims: int = 0
    total_findings: int = 0
    verified_findings: int = 0
    warning_findings: int = 0
    unverified_findings: int = 0
    contradicted_findings: int = 0
    claim_status_counts: dict[str, int] = Field(default_factory=dict)
    evidence_coverage_pct: float = 0.0
    max_triage_risk_score: int = 0
    avg_triage_risk_score: float = 0.0
    integrity_note: str


class EvaluateRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    methods: list[str] | None = None
    ground_truth_event_ids: list[str] | None = None
    dataset_name: str | None = None
    top_k: int = Field(default=10, ge=1, le=100)


class ExperimentRunOut(BaseModel):
    id: str
    experiment_id: str
    owner_id: str
    investigation_id: str
    dataset: str
    method: str
    query: str
    retrieved_evidence: list[str] = Field(default_factory=list)
    generated_claims: int
    verified_claims: int
    unsupported_claims: int
    execution_time_ms: int
    metrics: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    model_config = {"from_attributes": True}
