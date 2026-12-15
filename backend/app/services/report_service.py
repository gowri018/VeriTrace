"""
Structured Forensic Report Generator (Phase 4 Final Report).

Produces a grounded, traceable report containing:
  1. Investigation Summary
  2. Risk Assessment (Forensic Triage Risk Score)
  3. Attack Timeline
  4. Attack Path
  5. Key Entities
  6. Threat Findings
  7. MITRE Mapping
  8. Evidence Table
  9. Verification Results
  10. Uncertainty
  11. Analyst Notes
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fpdf import FPDF
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.graph.graph_service import get_graph_backend
from app.graph.queries import find_attack_path
from app.models.agent_trace import AgentRun
from app.models.audit_log import AuditLog
from app.models.entity import Entity
from app.models.evidence_file import EvidenceFile
from app.models.finding import Finding
from app.models.forensic_event import ForensicEvent
from app.models.investigation import Investigation
from app.models.verification import VerificationClaim
from app.parsers.parser_factory import PARSER_VERSION
from app.verification.verifier import TRIAGE_FORMULA, TRIAGE_NOTE


def generate_forensic_report(db: Session, investigation_id: str) -> dict[str, Any]:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise ValueError(f"Investigation '{investigation_id}' not found")

    evidence_files = list(
        db.scalars(
            select(EvidenceFile)
            .where(EvidenceFile.investigation_id == investigation_id)
            .order_by(EvidenceFile.uploaded_at.asc())
        )
    )
    events = list(
        db.scalars(
            select(ForensicEvent)
            .where(ForensicEvent.investigation_id == investigation_id)
            .order_by(ForensicEvent.timestamp.is_(None), ForensicEvent.timestamp.asc(), ForensicEvent.id.asc())
        )
    )
    entities = list(
        db.scalars(
            select(Entity)
            .where(Entity.investigation_id == investigation_id)
            .order_by(Entity.risk_score.desc(), Entity.entity_type.asc(), Entity.name.asc())
        )
    )
    findings = list(
        db.scalars(
            select(Finding)
            .where(Finding.investigation_id == investigation_id)
            .order_by(Finding.triage_risk_score.desc(), Finding.created_at.desc())
        )
    )
    claims = list(
        db.scalars(
            select(VerificationClaim)
            .where(VerificationClaim.investigation_id == investigation_id)
            .order_by(VerificationClaim.created_at.asc())
        )
    )
    latest_run = db.execute(
        select(AgentRun)
        .where(AgentRun.investigation_id == investigation_id)
        .order_by(AgentRun.started_at.desc())
    ).scalars().first()
    audit_entries = list(
        db.scalars(
            select(AuditLog)
            .where(AuditLog.investigation_id == investigation_id)
            .order_by(AuditLog.created_at.desc())
            .limit(50)
        )
    )

    attack_paths = [p.model_dump(mode="json") for p in find_attack_path(db, investigation_id, max_depth=8, max_paths=5)]

    mitre_map: dict[str, dict[str, Any]] = {}
    if latest_run and latest_run.state_snapshot:
        for m in latest_run.state_snapshot.get("mitre_mappings") or []:
            tid = m.get("technique_id")
            if tid and tid not in mitre_map:
                mitre_map[tid] = m

    status_counts = {
        "SUPPORTED": sum(1 for c in claims if c.verification_status == "SUPPORTED"),
        "PARTIALLY_SUPPORTED": sum(1 for c in claims if c.verification_status == "PARTIALLY_SUPPORTED"),
        "UNSUPPORTED": sum(1 for c in claims if c.verification_status == "UNSUPPORTED"),
        "CONTRADICTED": sum(1 for c in claims if c.verification_status == "CONTRADICTED"),
        "INSUFFICIENT_EVIDENCE": sum(1 for c in claims if c.verification_status == "INSUFFICIENT_EVIDENCE"),
    }

    overall_triage = max(
        [f.triage_risk_score or 0 for f in findings] + [e.risk_score or 0 for e in events],
        default=0,
    )

    uncertainties: list[str] = []
    for c in claims:
        missing = (c.z3_result or {}).get("missing_conditions") or []
        for mc in missing:
            uncertainties.append(f"Claim {c.claim_id} ({c.rule_id}) missing precondition: {mc}")
        for ctr in c.contradictions or []:
            uncertainties.append(f"Claim {c.claim_id} contradiction: {ctr}")
    if latest_run and latest_run.state_snapshot:
        for gap in latest_run.state_snapshot.get("timeline_gaps") or []:
            if gap.get("description"):
                uncertainties.append(f"Timeline gap: {gap['description']}")
    if not claims:
        uncertainties.append("Formal Z3 verification has not yet been executed on findings.")

    settings = get_settings()
    failed_files = [ef for ef in evidence_files if ef.parse_status == "failed"]
    rejected_records_total = sum(int(ef.records_rejected or 0) for ef in evidence_files)
    generated_at = datetime.now(timezone.utc).isoformat()

    return {
        "investigation_summary": {
            "id": inv.id,
            "case_id": inv.case_id,
            "case_name": inv.case_name,
            "host": inv.host,
            "analyst": inv.analyst,
            "status": inv.status,
            "risk_level": inv.risk_level,
            "description": inv.description,
            "incident_start": inv.incident_start.isoformat() if inv.incident_start else None,
            "incident_end": inv.incident_end.isoformat() if inv.incident_end else None,
            "timezone": inv.timezone,
            "investigation_question": inv.investigation_question,
            "tags": list(inv.tags or []),
            "evidence_file_count": len(evidence_files),
            "event_count": len(events),
            "entity_count": len(entities),
            "finding_count": len(findings),
            "verified_claim_count": len(claims),
            "report_generated_at": generated_at,
            "research_integrity_note": (
                "TRACE reduces unsupported claims through evidence-grounded verification. "
                "SHA-256 hashes prove byte identity since acquisition, not upstream authenticity. "
                "Formal verification checks whether structured claims satisfy implemented evidence and logical rules."
            ),
        },
        "acquisition_and_parsing": {
            "total_files": len(evidence_files),
            "parsed_files": sum(1 for ef in evidence_files if ef.parse_status == "parsed"),
            "failed_files": len(failed_files),
            "total_records_processed": sum(int(ef.records_processed or 0) for ef in evidence_files),
            "total_records_rejected": rejected_records_total,
            "parsing_errors": [
                {
                    "evidence_id": ef.id,
                    "filename": ef.original_filename,
                    "parse_error": ef.parse_error,
                    "records_rejected": ef.records_rejected,
                    "parse_warnings": ef.parse_warnings,
                }
                for ef in evidence_files
                if ef.parse_status == "failed" or ef.records_rejected or ef.parse_warnings
            ],
        },
        "methodology_and_config": {
            "parser_version": PARSER_VERSION,
            "graph_backend": str(getattr(get_graph_backend(), "backend_name", type(get_graph_backend()).__name__)),
            "embedding_model": settings.embedding_model_name,
            "llm_provider": latest_run.llm_provider if latest_run else settings.llm_provider,
            "llm_mode": latest_run.llm_mode if latest_run else "deterministic",
            "verifier_engine": "Z3 SMT Solver (z3-solver)",
        },
        "audit_metadata": {
            "report_generated_at": generated_at,
            "recent_audit_events": [
                {
                    "action": a.action,
                    "actor_email": a.actor_email,
                    "target_type": a.target_type,
                    "target_id": a.target_id,
                    "outcome": a.outcome,
                    "created_at": a.created_at.isoformat(),
                }
                for a in audit_entries
            ],
        },
        "risk_assessment": {
            "forensic_triage_risk_score": overall_triage,
            "formula": TRIAGE_FORMULA,
            "note": TRIAGE_NOTE,
            "verification_counts": status_counts,
        },
        "attack_timeline": [
            {
                "event_id": ev.id,
                "raw_event_id": ev.raw_event_id,
                "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                "event_type": ev.event_type,
                "host": ev.host,
                "user": ev.user,
                "process_name": ev.process_name,
                "parent_process": ev.parent_process,
                "command_line": ev.command_line,
                "destination_ip": ev.destination_ip,
                "file_path": ev.file_path,
                "severity": ev.severity,
                "risk_score": ev.risk_score,
                "source_file": ev.source_file,
            }
            for ev in events
        ],
        "attack_path": attack_paths,
        "key_entities": [
            {
                "id": e.id,
                "entity_type": e.entity_type,
                "name": e.name,
                "risk_score": e.risk_score,
                "max_severity": e.max_severity,
                "event_count": e.event_count,
                "first_seen": e.first_seen.isoformat() if e.first_seen else None,
                "last_seen": e.last_seen.isoformat() if e.last_seen else None,
            }
            for e in entities[:30]
        ],
        "threat_findings": [
            {
                "id": f.id,
                "title": f.title,
                "description": f.description,
                "claim_type": f.claim_type,
                "status": f.status,
                "verification_status": f.verification_status,
                "severity": f.severity,
                "confidence": f.confidence,
                "triage_risk_score": f.triage_risk_score,
                "analyst_disposition": f.analyst_disposition,
                "analyst_notes": f.analyst_notes,
                "corrected_severity": f.corrected_severity,
                "evidence_ids": f.evidence_ids,
                "mitre_techniques": f.mitre_techniques,
                "explanation": f.explanation,
            }
            for f in findings
        ],
        "mitre_mapping": list(mitre_map.values()),
        "evidence_table": [
            {
                "evidence_id": ef.id,
                "original_filename": ef.original_filename,
                "file_type": ef.file_type,
                "size_bytes": ef.size_bytes,
                "sha256": ef.sha256,
                "parse_status": ef.parse_status,
                "events_parsed_count": ef.events_parsed_count,
                "uploaded_at": ef.uploaded_at.isoformat() if ef.uploaded_at else None,
            }
            for ef in evidence_files
        ],
        "verification_results": [
            {
                "id": c.id,
                "claim_id": c.claim_id,
                "finding_id": c.finding_id,
                "subject": c.subject,
                "predicate": c.predicate,
                "object": c.object,
                "claim_text": c.claim_text,
                "rule_id": c.rule_id,
                "verification_status": c.verification_status,
                "confidence": c.confidence,
                "triage_risk_score": c.triage_risk_score,
                "evidence_ids": c.evidence_ids,
                "contradictions": c.contradictions,
                "z3_result": c.z3_result,
                "provenance": c.provenance,
            }
            for c in claims
        ],
        "uncertainty": list(dict.fromkeys(uncertainties)),
        "analyst_notes": {
            "case_notes": inv.description or "No analyst notes recorded.",
            "human_supervision_notice": (
                "AI hypotheses and formal verification results assist analyst triage and require human review before final containment conclusions."
            ),
        },
    }


def render_report_markdown(report: dict[str, Any]) -> str:
    s = report["investigation_summary"]
    ra = report["risk_assessment"]
    lines = [
        f"# TRACE Forensic Report — {s['case_id']} ({s['case_name']})",
        "",
        "## 1. Investigation Summary",
        f"- **Host**: {s['host'] or '—'} | **Analyst**: {s['analyst'] or 'Unassigned'} | **Status**: {s['status']} | **Risk Level**: {s['risk_level']}",
        f"- **Evidence Files**: {s['evidence_file_count']} | **Events**: {s['event_count']} | **Entities**: {s['entity_count']} | **Findings**: {s['finding_count']} | **Verified Claims**: {s['verified_claim_count']}",
        f"- **Integrity Note**: {s['research_integrity_note']}",
        "",
        "## 2. Risk Assessment",
        f"- **Forensic Triage Risk Score**: {ra['forensic_triage_risk_score']} / 100",
        f"- **Formula**: `{ra['formula']}`",
        f"- **Verification Counts**: {ra['verification_counts']}",
        "",
        "## 3. Attack Timeline",
    ]
    for ev in report["attack_timeline"]:
        lines.append(
            f"- `{ev['timestamp'] or 'no-ts'}` [{ev['severity']}] `{ev['event_type']}` host={ev['host']} user={ev['user']} proc={ev['process_name']} (event `{ev['event_id']}`)"
        )
    lines.extend(["", "## 4. Attack Path"])
    for p in report["attack_path"]:
        lines.append(f"- ({p['max_severity']}, score={p['score']}) {p['summary']}")
    lines.extend(["", "## 5. Key Entities"])
    for ent in report["key_entities"]:
        lines.append(f"- `{ent['entity_type']}` **{ent['name']}** (risk={ent['risk_score']}, events={ent['event_count']})")
    lines.extend(["", "## 6. Threat Findings"])
    for f in report["threat_findings"]:
        lines.append(
            f"- **{f['title']}** [{f['claim_type']} / {f['verification_status'] or f['status']}] (triage={f['triage_risk_score']}) — evidence: {', '.join(f['evidence_ids'])}"
        )
    lines.extend(["", "## 7. MITRE Mapping"])
    for m in report["mitre_mapping"]:
        lines.append(f"- `{m['technique_id']}` {m['technique_name']} ({m['tactic']}) — {m['reason']}")
    lines.extend(["", "## 8. Evidence Table"])
    for ef in report["evidence_table"]:
        lines.append(f"- `{ef['original_filename']}` ({ef['file_type']}, {ef['size_bytes']}B, sha256=`{ef['sha256']}`)")
    lines.extend(["", "## 9. Verification Results"])
    for vr in report["verification_results"]:
        lines.append(
            f"- `{vr['claim_id']}` **{vr['verification_status']}** (`{vr['rule_id']}`): {vr['claim_text']} [evidence={', '.join(vr['evidence_ids'])}]"
        )
    lines.extend(["", "## 10. Uncertainty"])
    for u in report["uncertainty"]:
        lines.append(f"- {u}")
    lines.extend(["", "## 11. Analyst Notes", f"- {report['analyst_notes']['case_notes']}", f"- {report['analyst_notes']['human_supervision_notice']}"])
    return "\n".join(lines)


def _pdf_safe(text: Any) -> str:
    s = str(text if text is not None else "")
    return s.encode("latin-1", "replace").decode("latin-1")


def render_report_pdf(report: dict[str, Any]) -> bytes:
    """Render structured 13-section forensic report into a readable PDF byte stream."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=14)
    pdf.add_page()

    s = report["investigation_summary"]
    ra = report["risk_assessment"]
    acq = report.get("acquisition_and_parsing") or {}
    meth = report.get("methodology_and_config") or {}
    audit = report.get("audit_metadata") or {}

    def heading(title: str) -> None:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(0, 7, _pdf_safe(title), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)

    def line(text: str) -> None:
        pdf.multi_cell(0, 5, _pdf_safe(text), new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 9, _pdf_safe(f"TRACE Forensic Report - {s.get('case_id')}"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    line(f"Case Name: {s.get('case_name')} | Generated At: {s.get('report_generated_at')}")

    heading("1. Investigation Details & Scope")
    line(
        f"Host: {s.get('host') or '-'} | Analyst: {s.get('analyst') or 'Unassigned'} | "
        f"Status: {s.get('status')} | Risk Level: {s.get('risk_level')}"
    )
    if s.get("investigation_question"):
        line(f"Question: {s.get('investigation_question')}")
    line(s.get("research_integrity_note", ""))

    heading("2. Evidence Inventory & SHA-256 Hashes")
    for ef in report.get("evidence_table") or []:
        line(
            f"- {ef.get('original_filename')} ({ef.get('file_type')}, {ef.get('size_bytes')} B) | "
            f"status={ef.get('parse_status')} | sha256={ef.get('sha256')}"
        )

    heading("3. Acquisition & Processing Summary")
    line(
        f"Files: {acq.get('total_files', 0)} (parsed={acq.get('parsed_files', 0)}, "
        f"failed={acq.get('failed_files', 0)}) | Records Processed={acq.get('total_records_processed', 0)} | "
        f"Rejected={acq.get('total_records_rejected', 0)}"
    )

    heading("4. Parsing Limitations & Errors")
    if acq.get("parsing_errors"):
        for err in acq["parsing_errors"]:
            line(f"- {err.get('filename')}: error={err.get('parse_error')} rejected={err.get('records_rejected')}")
    else:
        line("- No parsing failures or rejected records recorded.")

    heading("5. Methodology & System Configuration")
    line(
        f"Parser={meth.get('parser_version')} | Graph={meth.get('graph_backend')} | "
        f"Embedding={meth.get('embedding_model')} | LLM={meth.get('llm_provider')} ({meth.get('llm_mode')}) | "
        f"Verifier={meth.get('verifier_engine')}"
    )
    line(f"Forensic Triage Risk Score: {ra.get('forensic_triage_risk_score', 0)}/100 ({ra.get('note', '')})")

    heading("6. Timeline of Relevant Events")
    for ev in (report.get("attack_timeline") or [])[:40]:
        line(
            f"- {ev.get('timestamp') or 'no-ts'} [{ev.get('severity')}] {ev.get('event_type')} | "
            f"host={ev.get('host')} user={ev.get('user')} proc={ev.get('process_name')} (id={ev.get('event_id')})"
        )

    heading("7. Threat Findings & Supporting Evidence")
    for f in report.get("threat_findings") or []:
        line(
            f"- {f.get('title')} [{f.get('claim_type')} / {f.get('verification_status') or f.get('status')}] "
            f"| triage={f.get('triage_risk_score')} | analyst_disposition={f.get('analyst_disposition')} | "
            f"evidence={', '.join(f.get('evidence_ids') or [])}"
        )

    heading("8. Graph Relationships & Attack Paths")
    if report.get("attack_path"):
        for p in report["attack_path"]:
            line(f"- ({p.get('max_severity')}, score={p.get('score')}) {p.get('summary')}")
    else:
        line("- No multi-hop attack paths extracted.")

    heading("9. Verification Results & Contradictions")
    for vr in report.get("verification_results") or []:
        line(
            f"- {vr.get('claim_id')} [{vr.get('verification_status')}] rule={vr.get('rule_id')}: "
            f"{vr.get('claim_text')} (evidence={', '.join(vr.get('evidence_ids') or [])})"
        )

    heading("10. MITRE ATT&CK Mappings")
    for m in report.get("mitre_mapping") or []:
        line(
            f"- {m.get('technique_id')} {m.get('technique_name')} ({m.get('tactic')}) "
            f"[{m.get('analyst_status', 'candidate')}] - {m.get('reason')}"
        )

    heading("11. Analyst Notes & Final Disposition")
    line(report["analyst_notes"].get("case_notes", ""))
    line(report["analyst_notes"].get("human_supervision_notice", ""))

    heading("12. Limitations & Unresolved Questions")
    for u in report.get("uncertainty") or []:
        line(f"- {u}")

    heading("13. Audit Trail Summary")
    for a in (audit.get("recent_audit_events") or [])[:15]:
        line(f"- {a.get('created_at')} | {a.get('action')} ({a.get('outcome')}) by {a.get('actor_email') or 'system'}")

    return bytes(pdf.output())
