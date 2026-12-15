"""
Formal Verification, Explainability & Forensic Report API Routes (Phase 4).

Exposes claim extraction, Z3 symbolic rule verification, verification summary metrics
for the Analyst Dashboard, and structured 11-section forensic reports.
"""
from __future__ import annotations

from fastapi import APIRouter, Body, Depends, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_owned_investigation
from app.database import get_db
from app.models.finding import Finding
from app.models.forensic_event import ForensicEvent
from app.models.investigation import Investigation
from app.models.user import User
from app.models.verification import VerificationClaim
from app.schemas.agents import FindingOut
from app.schemas.verification import (
    VerificationClaimOut,
    VerificationSummaryOut,
    VerifyRequest,
    VerifyResponse,
)
from app.services.audit_service import record_audit_event
from app.services.report_service import generate_forensic_report, render_report_markdown, render_report_pdf
from app.verification.verifier import Verifier

router = APIRouter(tags=["verification-and-reports"])

INTEGRITY_NOTE = (
    "Verification reduces unsupported claims through evidence-grounded Z3 rule checks. "
    "Passing verification indicates a structured claim satisfies the implemented evidence and logical rules; "
    "it does not formally prove an entire cyberattack occurred."
)


def _ui_bucket(status: str | None) -> str:
    if status == "SUPPORTED":
        return "VERIFIED"
    if status == "PARTIALLY_SUPPORTED":
        return "WARNING"
    if status == "CONTRADICTED":
        return "CONTRADICTED"
    return "UNVERIFIED"


@router.post("/investigations/{investigation_id}/verify", response_model=VerifyResponse)
def verify_investigation(
    body: VerifyRequest | None = Body(default=None),
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
    user: User = Depends(get_current_user),
):
    verifier = Verifier()
    claims, verified_findings = verifier.verify_investigation(
        db,
        inv.id,
        run_id=body.run_id if body else None,
    )
    record_audit_event(
        db,
        action="verification.run",
        target_type="investigation",
        target_id=inv.id,
        actor_user=user,
        investigation_id=inv.id,
        details={"claims_count": len(claims), "findings_count": len(verified_findings)},
        commit=True,
    )
    status_counts: dict[str, int] = {
        "SUPPORTED": 0,
        "PARTIALLY_SUPPORTED": 0,
        "UNSUPPORTED": 0,
        "CONTRADICTED": 0,
        "INSUFFICIENT_EVIDENCE": 0,
    }
    for c in claims:
        status_counts[c.verification_status] = status_counts.get(c.verification_status, 0) + 1

    finding_models = [vf.finding for vf in verified_findings]
    max_risk = max([f.triage_risk_score or 0 for f in finding_models], default=0)

    return VerifyResponse(
        investigation_id=inv.id,
        claims_count=len(claims),
        findings_count=len(finding_models),
        status_counts=status_counts,
        max_triage_risk_score=max_risk,
        claims=[VerificationClaimOut.model_validate(c) for c in claims],
        findings=[FindingOut.model_validate(f) for f in finding_models],
    )


@router.get("/investigations/{investigation_id}/verification", response_model=list[VerificationClaimOut])
def list_investigation_verification(
    status: str | None = Query(default=None),
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
):
    stmt = (
        select(VerificationClaim)
        .where(VerificationClaim.investigation_id == inv.id)
        .order_by(VerificationClaim.triage_risk_score.desc(), VerificationClaim.created_at.asc())
    )
    if status:
        stmt = stmt.where(VerificationClaim.verification_status == status)
    return [VerificationClaimOut.model_validate(c) for c in db.scalars(stmt)]


@router.get("/verification", response_model=list[VerificationClaimOut])
def list_all_owned_verification_claims(
    investigation_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    stmt = (
        select(VerificationClaim)
        .join(Investigation, VerificationClaim.investigation_id == Investigation.id)
        .where(Investigation.owner_id == user.id)
        .order_by(VerificationClaim.created_at.desc())
    )
    if investigation_id:
        stmt = stmt.where(VerificationClaim.investigation_id == investigation_id)
    if status:
        stmt = stmt.where(VerificationClaim.verification_status == status)
    return [VerificationClaimOut.model_validate(c) for c in db.scalars(stmt)]


@router.get("/verification/summary", response_model=VerificationSummaryOut)
def get_verification_summary(
    investigation_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv_stmt = select(Investigation.id).where(Investigation.owner_id == user.id)
    if investigation_id:
        inv_stmt = inv_stmt.where(Investigation.id == investigation_id)
    inv_ids = list(db.scalars(inv_stmt))
    if not inv_ids:
        return VerificationSummaryOut(integrity_note=INTEGRITY_NOTE)

    claims = list(db.scalars(select(VerificationClaim).where(VerificationClaim.investigation_id.in_(inv_ids))))
    findings = list(db.scalars(select(Finding).where(Finding.investigation_id.in_(inv_ids))))
    total_events = len(list(db.scalars(select(ForensicEvent.id).where(ForensicEvent.investigation_id.in_(inv_ids)))))

    claim_counts = {
        "SUPPORTED": 0,
        "PARTIALLY_SUPPORTED": 0,
        "UNSUPPORTED": 0,
        "CONTRADICTED": 0,
        "INSUFFICIENT_EVIDENCE": 0,
    }
    referenced_event_ids: set[str] = set()
    for c in claims:
        claim_counts[c.verification_status] = claim_counts.get(c.verification_status, 0) + 1
        for eid in c.evidence_ids or []:
            referenced_event_ids.add(eid)

    verified = warning = unverified = contradicted = 0
    scores: list[int] = []
    for f in findings:
        bucket = _ui_bucket(f.verification_status)
        if bucket == "VERIFIED":
            verified += 1
        elif bucket == "WARNING":
            warning += 1
        elif bucket == "CONTRADICTED":
            contradicted += 1
        else:
            unverified += 1
        scores.append(int(f.triage_risk_score or 0))
        for eid in f.evidence_ids or []:
            referenced_event_ids.add(eid)

    coverage_pct = round((min(len(referenced_event_ids), total_events) / total_events) * 100.0, 2) if total_events else 0.0
    max_score = max(scores, default=0)
    avg_score = round(sum(scores) / len(scores), 2) if scores else 0.0

    return VerificationSummaryOut(
        total_claims=len(claims),
        total_findings=len(findings),
        verified_findings=verified,
        warning_findings=warning,
        unverified_findings=unverified,
        contradicted_findings=contradicted,
        claim_status_counts=claim_counts,
        evidence_coverage_pct=coverage_pct,
        max_triage_risk_score=max_score,
        avg_triage_risk_score=avg_score,
        integrity_note=INTEGRITY_NOTE,
    )


@router.get("/investigations/{investigation_id}/report")
def get_investigation_report(
    format: str = Query(default="json", pattern="^(json|markdown|pdf)$"),
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
    user: User = Depends(get_current_user),
):
    report = generate_forensic_report(db, inv.id)
    record_audit_event(
        db,
        action="report.export",
        target_type="investigation",
        target_id=inv.id,
        actor_user=user,
        investigation_id=inv.id,
        details={"format": format},
        commit=True,
    )
    if format == "markdown":
        md = render_report_markdown(report)
        return Response(
            content=md,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{inv.case_id}-forensic-report.md"'},
        )
    if format == "pdf":
        pdf_bytes = render_report_pdf(report)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{inv.case_id}-forensic-report.pdf"'},
        )
    return report
