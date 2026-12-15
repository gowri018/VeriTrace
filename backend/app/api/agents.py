"""
Multi-Agent Investigation & Findings API Routes (Phase 3).

Provides controlled orchestration runs, agent trace inspection, findings,
MITRE ATT&CK mappings, and LLM provider status. Every route enforces ownership.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from app.agents.orchestrator import AgentOrchestrator
from app.agents.tools import AgentToolRegistry
from app.api.deps import get_current_user, get_owned_investigation
from app.api.vector_index import get_embedder
from app.database import get_db
from app.llm.provider import get_llm_provider
from app.models.agent_trace import AgentRun, AgentTrace
from app.models.finding import Finding
from app.models.investigation import Investigation
from app.models.user import User
from app.schemas.agents import (
    AgentRunDetailOut,
    AgentRunRequest,
    AgentRunSummaryOut,
    AgentTraceOut,
    FindingOut,
    FindingReviewRequest,
    LLMStatusOut,
    MitreReviewRequest,
    MitreTechniqueMappingOut,
)
from app.services.audit_service import record_audit_event
from app.services.embedding_service import EmbeddingService

router = APIRouter(tags=["agents-and-findings"])


def get_orchestrator() -> AgentOrchestrator:
    return AgentOrchestrator()


@router.get("/agents/status", response_model=LLMStatusOut)
def get_agents_status(user: User = Depends(get_current_user)):
    llm = get_llm_provider()
    cfg = llm.config
    return LLMStatusOut(
        provider=cfg.provider,
        model=cfg.model,
        mode=cfg.mode,
        is_deterministic=llm.is_deterministic,
        allowed_tools=list(AgentToolRegistry.ALLOWED_TOOLS),
        agents=list(AgentOrchestrator.WORKFLOW_ORDER),
    )


@router.post("/investigations/{investigation_id}/agents/run", response_model=AgentRunDetailOut)
def run_investigation_agents(
    body: AgentRunRequest,
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
    user: User = Depends(get_current_user),
    embedder: EmbeddingService = Depends(get_embedder),
    orchestrator: AgentOrchestrator = Depends(get_orchestrator),
):
    run_row, traces, findings = orchestrator.run_investigation(
        db,
        inv.id,
        body.query,
        requester_id=user.id,
        embedder=embedder,
    )
    return AgentRunDetailOut(
        id=run_row.id,
        investigation_id=run_row.investigation_id,
        query=run_row.query,
        status=run_row.status,
        llm_provider=run_row.llm_provider,
        llm_model=run_row.llm_model,
        llm_mode=run_row.llm_mode,
        research_metrics=run_row.research_metrics,
        error=run_row.error,
        started_at=run_row.started_at,
        completed_at=run_row.completed_at,
        state_snapshot=run_row.state_snapshot,
        traces=[AgentTraceOut.model_validate(t) for t in traces],
        findings=[FindingOut.model_validate(f) for f in findings],
    )


@router.get("/investigations/{investigation_id}/agents/runs", response_model=list[AgentRunSummaryOut])
def list_investigation_runs(
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
):
    return list(
        db.scalars(
            select(AgentRun)
            .where(AgentRun.investigation_id == inv.id)
            .order_by(AgentRun.started_at.desc())
        )
    )


@router.get("/investigations/{investigation_id}/agents/runs/{run_id}", response_model=AgentRunDetailOut)
def get_investigation_run_detail(
    run_id: str,
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
):
    run_row = db.execute(
        select(AgentRun).where(AgentRun.id == run_id, AgentRun.investigation_id == inv.id)
    ).scalar_one_or_none()
    if run_row is None:
        raise HTTPException(status_code=404, detail="Agent run not found")
    traces = list(
        db.scalars(
            select(AgentTrace).where(AgentTrace.run_id == run_row.id).order_by(AgentTrace.start_time.asc())
        )
    )
    findings = list(
        db.scalars(
            select(Finding).where(Finding.run_id == run_row.id).order_by(Finding.created_at.asc())
        )
    )
    return AgentRunDetailOut(
        id=run_row.id,
        investigation_id=run_row.investigation_id,
        query=run_row.query,
        status=run_row.status,
        llm_provider=run_row.llm_provider,
        llm_model=run_row.llm_model,
        llm_mode=run_row.llm_mode,
        research_metrics=run_row.research_metrics,
        error=run_row.error,
        started_at=run_row.started_at,
        completed_at=run_row.completed_at,
        state_snapshot=run_row.state_snapshot,
        traces=[AgentTraceOut.model_validate(t) for t in traces],
        findings=[FindingOut.model_validate(f) for f in findings],
    )


@router.get("/investigations/{investigation_id}/findings", response_model=list[FindingOut])
def list_investigation_findings(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    claim_type: str | None = Query(default=None),
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
):
    stmt = select(Finding).where(Finding.investigation_id == inv.id)
    if status:
        stmt = stmt.where(Finding.status == status)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if claim_type:
        stmt = stmt.where(Finding.claim_type == claim_type)
    return list(db.scalars(stmt.order_by(Finding.created_at.desc())))


@router.get("/findings", response_model=list[FindingOut])
def list_all_owned_findings(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    claim_type: str | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    stmt = (
        select(Finding)
        .join(Investigation, Investigation.id == Finding.investigation_id)
        .where(Investigation.owner_id == user.id)
    )
    if status:
        stmt = stmt.where(Finding.status == status)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if claim_type:
        stmt = stmt.where(Finding.claim_type == claim_type)
    return list(db.scalars(stmt.order_by(Finding.created_at.desc()).limit(200)))


@router.get("/agents/runs", response_model=list[AgentRunSummaryOut])
def list_all_owned_runs(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return list(
        db.scalars(
            select(AgentRun)
            .join(Investigation, Investigation.id == AgentRun.investigation_id)
            .where(Investigation.owner_id == user.id)
            .order_by(AgentRun.started_at.desc())
            .limit(50)
        )
    )


@router.get("/mitre", response_model=list[MitreTechniqueMappingOut])
def list_owned_mitre_mappings(
    investigation_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    stmt = (
        select(AgentRun)
        .join(Investigation, Investigation.id == AgentRun.investigation_id)
        .where(Investigation.owner_id == user.id)
    )
    if investigation_id:
        stmt = stmt.where(AgentRun.investigation_id == investigation_id)
    runs = list(db.scalars(stmt.order_by(AgentRun.started_at.desc())))

    seen: dict[tuple[str, str], MitreTechniqueMappingOut] = {}
    for run in runs:
        mappings = (run.state_snapshot or {}).get("mitre_mappings") or []
        for m in mappings:
            tid = m.get("technique_id")
            if not tid:
                continue
            key = (run.investigation_id, tid)
            if key in seen:
                continue
            seen[key] = MitreTechniqueMappingOut(
                technique_id=tid,
                technique_name=m.get("technique_name", tid),
                tactic=m.get("tactic", "Unknown"),
                reason=m.get("reason", ""),
                supporting_evidence_ids=list(m.get("supporting_evidence_ids") or []),
                confidence=float(m.get("confidence") or 0.0),
                investigation_id=run.investigation_id,
                run_id=run.id,
                analyst_status=str(m.get("analyst_status") or "candidate"),
                attck_version=str(m.get("attck_version") or "ATT&CK v15 (rule-grounded table)"),
            )
    return list(seen.values())


@router.post("/findings/{finding_id}/review", response_model=FindingOut)
def review_finding(
    finding_id: str,
    body: FindingReviewRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    finding = db.execute(
        select(Finding)
        .join(Investigation, Investigation.id == Finding.investigation_id)
        .where(Finding.id == finding_id, Investigation.owner_id == user.id)
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    finding.analyst_disposition = body.analyst_disposition
    finding.analyst_notes = body.analyst_notes
    if body.corrected_severity is not None:
        finding.corrected_severity = body.corrected_severity
    finding.reviewed_by_id = user.id
    finding.reviewed_at = datetime.now(timezone.utc)

    record_audit_event(
        db,
        action="finding.review",
        target_type="finding",
        target_id=finding.id,
        actor_user=user,
        investigation_id=finding.investigation_id,
        details={
            "analyst_disposition": body.analyst_disposition,
            "corrected_severity": body.corrected_severity,
        },
    )
    db.commit()
    db.refresh(finding)
    return finding


@router.post("/investigations/{investigation_id}/mitre/review", response_model=MitreTechniqueMappingOut)
def review_mitre_mapping(
    body: MitreReviewRequest,
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
    user: User = Depends(get_current_user),
):
    runs = list(
        db.scalars(
            select(AgentRun)
            .where(AgentRun.investigation_id == inv.id)
            .order_by(AgentRun.started_at.desc())
        )
    )
    matched_mapping: dict | None = None
    matched_run: AgentRun | None = None
    for run in runs:
        snap = dict(run.state_snapshot or {})
        mappings = list(snap.get("mitre_mappings") or [])
        updated = False
        for m in mappings:
            if m.get("technique_id") == body.technique_id:
                m["analyst_status"] = body.analyst_status
                matched_mapping = dict(m)
                matched_run = run
                updated = True
        if updated:
            snap["mitre_mappings"] = mappings
            run.state_snapshot = snap
            flag_modified(run, "state_snapshot")

    if matched_mapping is None or matched_run is None:
        raise HTTPException(status_code=404, detail=f"MITRE mapping '{body.technique_id}' not found in investigation")

    record_audit_event(
        db,
        action="mitre.review",
        target_type="mitre_mapping",
        target_id=body.technique_id,
        actor_user=user,
        investigation_id=inv.id,
        details={"analyst_status": body.analyst_status, "run_id": matched_run.id},
    )
    db.commit()
    return MitreTechniqueMappingOut(
        technique_id=matched_mapping["technique_id"],
        technique_name=matched_mapping.get("technique_name", body.technique_id),
        tactic=matched_mapping.get("tactic", "Unknown"),
        reason=matched_mapping.get("reason", ""),
        supporting_evidence_ids=list(matched_mapping.get("supporting_evidence_ids") or []),
        confidence=float(matched_mapping.get("confidence") or 0.0),
        investigation_id=inv.id,
        run_id=matched_run.id,
        analyst_status=body.analyst_status,
        attck_version=str(matched_mapping.get("attck_version") or "ATT&CK v15 (rule-grounded table)"),
    )
