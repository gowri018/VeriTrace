"""
Module 6 & Module 7: Formal Verifier, Structured Explainability & Forensic Triage Risk Score (Phase 4).

Pipeline:
  Finding -> ClaimExtractor -> EvidenceChecker -> Z3SymbolicVerifier
          -> Structured Explanation (6 grounded questions)
          -> Forensic Triage Risk Score (transparent, uncalibrated heuristic)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entity import Entity
from app.models.finding import Finding
from app.models.forensic_event import ForensicEvent
from app.models.relationship import Relationship
from app.models.verification import VerificationClaim
from app.verification.claims import ClaimExtractor, ExtractedClaim
from app.verification.evidence_checker import EvidenceChecker, EvidenceCheckResult
from app.verification.z3_verifier import Z3SymbolicVerifier, Z3VerificationOutput

TRIAGE_FORMULA = (
    "Forensic Triage Risk Score (0..100) = "
    "severity_base + evidence_support + relationship_strength + mitre_factor "
    "+ verification_bonus + confidence_factor + temporal_correlation - contradiction_uncertainty_penalty"
)
TRIAGE_NOTE = (
    "Forensic Triage Risk Score is a transparent prioritization heuristic for analyst triage. "
    "It is NOT clinically or statistically calibrated."
)

_SEVERITY_BASE = {
    "critical": 35,
    "high": 25,
    "medium": 15,
    "low": 8,
    "informational": 0,
}

_VERIFICATION_BONUS = {
    "SUPPORTED": 12,
    "PARTIALLY_SUPPORTED": 4,
    "UNSUPPORTED": 0,
    "INSUFFICIENT_EVIDENCE": 0,
    "CONTRADICTED": -20,
}

_STATUS_PRIORITY = {
    "CONTRADICTED": 5,
    "INSUFFICIENT_EVIDENCE": 4,
    "UNSUPPORTED": 3,
    "PARTIALLY_SUPPORTED": 2,
    "SUPPORTED": 1,
}


@dataclass
class VerifiedClaimBundle:
    claim: ExtractedClaim
    check: EvidenceCheckResult
    z3_output: Z3VerificationOutput
    explanation: dict[str, Any]
    triage_risk_score: int
    triage_breakdown: dict[str, Any]


@dataclass
class VerifiedFindingResult:
    finding: Finding
    overall_status: str
    ui_badge: str
    triage_risk_score: int
    triage_breakdown: dict[str, Any]
    explanation: dict[str, Any]
    claim_bundles: list[VerifiedClaimBundle] = field(default_factory=list)


def compute_forensic_triage_score(
    *,
    severity: str,
    supporting_evidence_count: int,
    verified_relationship_count: int,
    mitre_technique_count: int,
    verification_status: str,
    confidence: float,
    temporal_correlation: bool,
    missing_conditions_count: int,
    contradiction_count: int,
) -> tuple[int, dict[str, Any]]:
    """Transparent, non-statistically-calibrated Forensic Triage Risk Score (0..100)."""
    sev_pts = _SEVERITY_BASE.get(severity or "informational", 0)
    ev_pts = min(20, 5 * max(0, supporting_evidence_count))
    rel_pts = min(15, 5 * max(0, verified_relationship_count))
    mitre_pts = min(10, 5 * max(0, mitre_technique_count))
    ver_pts = _VERIFICATION_BONUS.get(verification_status, 0)
    conf_pts = round(8 * max(0.0, min(1.0, confidence)))
    temp_pts = 5 if temporal_correlation else 0
    penalty = 5 * max(0, missing_conditions_count) + 15 * max(0, contradiction_count)

    raw = sev_pts + ev_pts + rel_pts + mitre_pts + ver_pts + conf_pts + temp_pts - penalty
    score = max(0, min(100, int(raw)))

    breakdown = {
        "label": "Forensic Triage Risk Score",
        "formula": TRIAGE_FORMULA,
        "note": TRIAGE_NOTE,
        "score": score,
        "raw_score": raw,
        "components": {
            "severity_base": sev_pts,
            "evidence_support": ev_pts,
            "relationship_strength": rel_pts,
            "mitre_factor": mitre_pts,
            "verification_bonus": ver_pts,
            "confidence_factor": conf_pts,
            "temporal_correlation": temp_pts,
            "contradiction_uncertainty_penalty": -penalty,
        },
    }
    return score, breakdown


def build_structured_explanation(
    *,
    finding: Finding | None,
    claim_bundles: list[VerifiedClaimBundle],
    entities_by_id: dict[str, Entity],
) -> dict[str, Any]:
    """Module 6: Structured explanation grounded strictly in verified records (no unsupported prose)."""
    all_events: dict[str, ForensicEvent] = {}
    all_rels: list[Relationship] = []
    seen_rel_ids: set[str] = set()
    rules_checked: list[dict[str, Any]] = []
    uncertainties: list[str] = []

    for b in claim_bundles:
        for ev in b.check.events:
            all_events[ev.id] = ev
        for r in b.check.relationships:
            if r.id not in seen_rel_ids:
                seen_rel_ids.add(r.id)
                all_rels.append(r)
        rules_checked.append(
            {
                "claim_id": b.claim.claim_id,
                "rule_id": b.z3_output.rule_id,
                "rule_name": b.check.rule.name,
                "status": b.z3_output.status,
                "solver_status": b.z3_output.solver_status,
                "formula": b.z3_output.formula,
                "satisfied_conditions": b.z3_output.satisfied_conditions,
                "missing_conditions": b.z3_output.missing_conditions,
            }
        )
        for mc in b.z3_output.missing_conditions:
            uncertainties.append(f"Claim {b.claim.claim_id} ({b.z3_output.rule_id}) missing precondition: {mc}")
        for c in b.check.contradictions:
            uncertainties.append(f"Contradiction detected on {b.claim.claim_id}: {c}")

    if finding and finding.claim_type == "HYPOTHESIS":
        uncertainties.append("Originates as an AI Threat Agent hypothesis and requires analyst review.")

    supporting_evidence = [
        {
            "event_id": ev.id,
            "raw_event_id": ev.raw_event_id,
            "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
            "event_type": ev.event_type,
            "host": ev.host,
            "user": ev.user,
            "process_name": ev.process_name,
            "source_file": ev.source_file,
        }
        for ev in sorted(all_events.values(), key=lambda e: (e.timestamp is None, e.timestamp.timestamp() if e.timestamp else 0.0, e.id))
    ]

    connecting_relationships = []
    for rel in all_rels:
        src = entities_by_id.get(rel.source_entity_id)
        tgt = entities_by_id.get(rel.target_entity_id)
        connecting_relationships.append(
            {
                "relationship_id": rel.id,
                "relationship_type": rel.relationship_type,
                "source": f"{src.entity_type}:{src.name}" if src else rel.source_entity_id,
                "target": f"{tgt.entity_type}:{tgt.name}" if tgt else rel.target_entity_id,
                "source_event_id": rel.source_event_id,
                "timestamp": rel.timestamp.isoformat() if rel.timestamp else None,
                "confidence": rel.confidence,
            }
        )

    what_happened = (
        finding.description
        if finding
        else "; ".join(b.claim.claim_text for b in claim_bundles)
    )
    statuses = [b.z3_output.status for b in claim_bundles]
    why_believed = (
        f"Checked {len(claim_bundles)} structured claim(s) against {len(supporting_evidence)} persisted forensic event(s) "
        f"and {len(connecting_relationships)} graph relationship(s) via Z3 formal rules "
        f"(statuses: {', '.join(sorted(set(statuses)))})."
    )

    return {
        "what_happened": what_happened,
        "why_believed": why_believed,
        "supporting_evidence": supporting_evidence,
        "connecting_relationships": connecting_relationships,
        "verifying_rules": rules_checked,
        "uncertainties": list(dict.fromkeys(uncertainties)) if uncertainties else ["All required rule conditions satisfied with valid provenance."],
    }


class Verifier:
    """End-to-end Phase 4 formal verification + explainability + forensic triage service."""

    def __init__(
        self,
        claim_extractor: ClaimExtractor | None = None,
        evidence_checker: EvidenceChecker | None = None,
        z3_verifier: Z3SymbolicVerifier | None = None,
    ):
        self.claim_extractor = claim_extractor or ClaimExtractor()
        self.evidence_checker = evidence_checker or EvidenceChecker()
        self.z3_verifier = z3_verifier or Z3SymbolicVerifier()

    def verify_claim(
        self,
        db: Session,
        investigation_id: str,
        claim: ExtractedClaim,
        *,
        severity: str = "medium",
        mitre_count: int = 0,
    ) -> VerifiedClaimBundle:
        check = self.evidence_checker.check(db, investigation_id, claim)
        z3_out = self.z3_verifier.verify(check)

        timestamps = [e.timestamp for e in check.events if e.timestamp is not None]
        temporal_corr = len(timestamps) >= 2 and timestamps == sorted(timestamps)
        score, breakdown = compute_forensic_triage_score(
            severity=severity,
            supporting_evidence_count=len(check.events),
            verified_relationship_count=len(check.relationships),
            mitre_technique_count=mitre_count,
            verification_status=z3_out.status,
            confidence=claim.confidence,
            temporal_correlation=temporal_corr,
            missing_conditions_count=len(z3_out.missing_conditions),
            contradiction_count=len(check.contradictions),
        )
        entities_by_id = {e.id: e for e in check.entities}
        placeholder_bundle = VerifiedClaimBundle(
            claim=claim,
            check=check,
            z3_output=z3_out,
            explanation={},
            triage_risk_score=score,
            triage_breakdown=breakdown,
        )
        explanation = build_structured_explanation(
            finding=None,
            claim_bundles=[placeholder_bundle],
            entities_by_id=entities_by_id,
        )
        placeholder_bundle.explanation = explanation
        return placeholder_bundle

    def verify_investigation(
        self,
        db: Session,
        investigation_id: str,
        *,
        run_id: str | None = None,
    ) -> tuple[list[VerificationClaim], list[VerifiedFindingResult]]:
        stmt = select(Finding).where(Finding.investigation_id == investigation_id)
        if run_id:
            stmt = stmt.where(Finding.run_id == run_id)
        findings = list(db.scalars(stmt.order_by(Finding.created_at.asc())))

        all_ev_ids = {eid for f in findings for eid in (f.evidence_ids or [])}
        event_timestamps = {
            e.id: (e.timestamp.isoformat() if e.timestamp else None)
            for e in db.scalars(
                select(ForensicEvent).where(
                    ForensicEvent.investigation_id == investigation_id,
                    ForensicEvent.id.in_(all_ev_ids),
                )
            )
        } if all_ev_ids else {}

        entities_by_id = {
            e.id: e
            for e in db.scalars(select(Entity).where(Entity.investigation_id == investigation_id))
        }

        # Replace previous VerificationClaim records for these findings so re-verifying is idempotent
        finding_ids = [f.id for f in findings]
        if finding_ids:
            existing_claims = list(
                db.scalars(
                    select(VerificationClaim).where(
                        VerificationClaim.investigation_id == investigation_id,
                        VerificationClaim.finding_id.in_(finding_ids),
                    )
                )
            )
            for ec in existing_claims:
                db.delete(ec)
            db.flush()

        persisted_claims: list[VerificationClaim] = []
        verified_findings: list[VerifiedFindingResult] = []

        for finding in findings:
            extracted = self.claim_extractor.extract_from_finding(finding, event_timestamps=event_timestamps)
            bundles: list[VerifiedClaimBundle] = []
            for claim in extracted:
                b = self.verify_claim(
                    db,
                    investigation_id,
                    claim,
                    severity=finding.severity,
                    mitre_count=len(finding.mitre_techniques or []),
                )
                bundles.append(b)

                vc = VerificationClaim(
                    investigation_id=investigation_id,
                    run_id=finding.run_id,
                    finding_id=finding.id,
                    claim_id=claim.claim_id,
                    subject=claim.subject,
                    predicate=claim.predicate,
                    object=claim.object,
                    claim_text=claim.claim_text,
                    timestamp_range=list(claim.timestamp_range),
                    evidence_ids=list(claim.evidence_ids),
                    source_agent=claim.source_agent,
                    confidence=claim.confidence,
                    rule_id=b.z3_output.rule_id,
                    verification_status=b.z3_output.status,
                    z3_result=b.z3_output.to_dict(),
                    evidence_chain=b.check.evidence_chain,
                    provenance=b.check.provenance_records,
                    contradictions=b.check.contradictions,
                    explanation=b.explanation,
                    triage_risk_score=b.triage_risk_score,
                    triage_breakdown=b.triage_breakdown,
                )
                db.add(vc)
                persisted_claims.append(vc)

            # Aggregate worst/strictest status across claims of this finding
            statuses = [b.z3_output.status for b in bundles] or ["INSUFFICIENT_EVIDENCE"]
            overall = max(statuses, key=lambda s: _STATUS_PRIORITY.get(s, 3))
            ui_badge = (
                "CONTRADICTED" if overall == "CONTRADICTED"
                else "VERIFIED" if overall == "SUPPORTED"
                else "WARNING" if overall == "PARTIALLY_SUPPORTED"
                else "UNVERIFIED"
            )
            total_events = len({ev.id for b in bundles for ev in b.check.events})
            total_rels = len({r.id for b in bundles for r in b.check.relationships})
            total_missing = sum(len(b.z3_output.missing_conditions) for b in bundles)
            total_contra = sum(len(b.check.contradictions) for b in bundles)
            temporal_corr = any(
                len(b.check.events) >= 2
                and [e.timestamp for e in b.check.events if e.timestamp] == sorted(e.timestamp for e in b.check.events if e.timestamp)
                for b in bundles
            )
            f_score, f_breakdown = compute_forensic_triage_score(
                severity=finding.severity,
                supporting_evidence_count=total_events,
                verified_relationship_count=total_rels,
                mitre_technique_count=len(finding.mitre_techniques or []),
                verification_status=overall,
                confidence=float(finding.confidence or 0.0),
                temporal_correlation=temporal_corr,
                missing_conditions_count=total_missing,
                contradiction_count=total_contra,
            )
            f_explanation = build_structured_explanation(
                finding=finding,
                claim_bundles=bundles,
                entities_by_id=entities_by_id,
            )

            finding.verification_status = overall
            finding.triage_risk_score = f_score
            finding.triage_breakdown = f_breakdown
            finding.explanation = f_explanation

            verified_findings.append(
                VerifiedFindingResult(
                    finding=finding,
                    overall_status=overall,
                    ui_badge=ui_badge,
                    triage_risk_score=f_score,
                    triage_breakdown=f_breakdown,
                    explanation=f_explanation,
                    claim_bundles=bundles,
                )
            )

        db.commit()
        for vc in persisted_claims:
            db.refresh(vc)
        for vf in verified_findings:
            db.refresh(vf.finding)
        return persisted_claims, verified_findings
