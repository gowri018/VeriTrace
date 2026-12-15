"""Phase 4 Formal Verification, Explainability, Forensic Triage, Reporting & Research Evaluation tests.

Covers:
  - Module 1: ClaimExtractor structured triple extraction
  - Module 2 & 5: EvidenceChecker + provenance chain + contradiction checks
  - Module 3 & 4: Z3SymbolicVerifier across all 5 states
    (SUPPORTED, PARTIALLY_SUPPORTED, UNSUPPORTED, CONTRADICTED, INSUFFICIENT_EVIDENCE)
    and multi-condition rule enforcement (single isolated indicator cannot satisfy rule)
  - Module 6 & 7: 6-part Structured Explanation + transparent Forensic Triage Risk Score
  - Module 10: EvaluationRunner (5 baselines), ExperimentRun persistence, CSV/JSON export
  - Final Report: 11-section JSON + Markdown forensic report
  - Full Phase 1-4 End-to-End Pipeline on synthetic Windows attack chain:
    User -> Malicious Document -> Word -> PowerShell -> Encoded Command -> External IP -> Suspicious File
  - API Ownership Isolation across all Phase 4 routes
"""
from __future__ import annotations

import csv
import io
import json

from app.api.vector_index import get_embedder
from app.database import SessionLocal
from app.evaluation.metrics import (
    compute_detection_metrics,
    compute_explainability_metrics,
    compute_retrieval_metrics,
    compute_verification_metrics,
)
from app.evaluation.runner import BASELINE_METHODS
from app.main import app
from app.models.finding import Finding
from app.models.forensic_event import ForensicEvent
from app.verification.claims import ClaimExtractor, ExtractedClaim
from app.verification.evidence_checker import EvidenceCheckResult
from app.verification.rules import get_rule
from app.verification.verifier import TRIAGE_NOTE, compute_forensic_triage_score
from app.verification.z3_verifier import Z3SymbolicVerifier
from tests.test_phase3_agents import WINDOWS_CASE_EVENTS
from tests.test_retrieval_api import HashingEmbedder


def _create_windows_case_and_ingest(client, headers, case_id: str = "CASE-2026-P4"):
    inv = client.post(
        "/api/investigations",
        headers=headers,
        json={
            "case_id": case_id,
            "case_name": "Windows Macro PowerShell Compromise",
            "host": "HOST-01",
            "risk_level": "critical",
            "description": "User opened malicious Word document triggering PowerShell C2 staging.",
        },
    )
    assert inv.status_code == 201
    inv_id = inv.json()["id"]

    payload = json.dumps(WINDOWS_CASE_EVENTS).encode("utf-8")
    up = client.post(
        f"/api/investigations/{inv_id}/evidence/upload",
        headers=headers,
        files={"file": ("windows_case.json", io.BytesIO(payload), "application/json")},
    )
    assert up.status_code == 200
    return inv_id


# ---------------------------------------------------------------------------
# Unit tests: ClaimExtractor + Z3SymbolicVerifier (all 5 states) + Triage Score
# ---------------------------------------------------------------------------

def test_claim_extractor_builds_structured_triples():
    finding = Finding(
        id="find-1",
        investigation_id="inv-1",
        title="Office macro spawned PowerShell with encoded command and external C2",
        description="winword.exe spawned powershell.exe with -EncodedCommand connecting to 198.51.100.77",
        severity="high",
        confidence=0.88,
        claim_type="HYPOTHESIS",
        status="HYPOTHESIS",
        evidence_ids=["win-02", "win-03"],
        source_agents=["threat_agent"],
    )
    claims = ClaimExtractor().extract_from_finding(
        finding,
        event_timestamps={"win-02": "2026-03-10T08:02:00Z", "win-03": "2026-03-10T08:03:00Z"},
    )
    assert len(claims) >= 2
    rule_ids = {c.rule_id for c in claims}
    assert "R-MACRO-PS-001" in rule_ids
    assert "R-PS-ENC-001" in rule_ids
    for c in claims:
        assert c.claim_id.startswith("CLM-")
        assert c.subject and c.predicate and c.object
        assert c.evidence_ids == ["win-02", "win-03"]
        assert c.timestamp_range == ("2026-03-10T08:02:00Z", "2026-03-10T08:03:00Z")
        assert c.source_agent == "threat_agent"


def test_z3_verifier_all_five_states_and_no_single_event_false_positive():
    z3v = Z3SymbolicVerifier()
    rule = get_rule("R-PS-ENC-001")
    claim = ExtractedClaim(
        claim_id="CLM-TEST-1",
        subject="powershell.exe",
        predicate="executed_encoded_command",
        object="powershell.exe",
        claim_text="PowerShell executed encoded command",
        evidence_ids=["ev-1"],
        source_agent="threat_agent",
        confidence=0.9,
        rule_id="R-PS-ENC-001",
    )

    dummy_ev = ForensicEvent(id="ev-1", investigation_id="inv-1", event_type="process_creation")

    # 1) SUPPORTED: all required conditions hold, no contradictions
    check_sup = EvidenceCheckResult(
        claim=claim,
        rule=rule,
        events=[dummy_ev],
        conditions={
            "has_supporting_events": True,
            "has_valid_provenance": True,
            "has_powershell_process": True,
            "has_encoded_command": True,
        },
        contradictions=[],
    )
    out_sup = z3v.verify(check_sup)
    assert out_sup.status == "SUPPORTED"
    assert out_sup.ui_badge == "VERIFIED"
    assert out_sup.rule_satisfied is True
    assert out_sup.missing_conditions == []

    # 2) PARTIALLY_SUPPORTED: powershell event exists WITHOUT encoded command (single event != full pattern!)
    check_part = EvidenceCheckResult(
        claim=claim,
        rule=rule,
        events=[dummy_ev],
        conditions={
            "has_supporting_events": True,
            "has_valid_provenance": True,
            "has_powershell_process": True,
            "has_encoded_command": False,
        },
        contradictions=[],
    )
    out_part = z3v.verify(check_part)
    assert out_part.status == "PARTIALLY_SUPPORTED"
    assert out_part.ui_badge == "WARNING"
    assert out_part.rule_satisfied is False
    assert "has_encoded_command" in out_part.missing_conditions

    # 3) CONTRADICTED: contradiction present -> Z3 rule consistency false
    check_contra = EvidenceCheckResult(
        claim=claim,
        rule=rule,
        events=[dummy_ev],
        conditions={
            "has_supporting_events": True,
            "has_valid_provenance": True,
            "has_powershell_process": True,
            "has_encoded_command": True,
        },
        contradictions=["Referenced event shows notepad.exe, contradicting powershell.exe"],
    )
    out_contra = z3v.verify(check_contra)
    assert out_contra.status == "CONTRADICTED"
    assert out_contra.ui_badge == "CONTRADICTED"
    assert out_contra.has_contradiction is True

    # 4) INSUFFICIENT_EVIDENCE: no evidence IDs cited
    claim_empty = ExtractedClaim(
        claim_id="CLM-EMPTY",
        subject="HOST-01",
        predicate="observed",
        object="something",
        claim_text="Unreferenced claim",
        evidence_ids=[],
        source_agent="threat_agent",
        confidence=0.2,
        rule_id="R-PS-ENC-001",
    )
    check_insuff = EvidenceCheckResult(
        claim=claim_empty,
        rule=rule,
        events=[],
        conditions={
            "has_supporting_events": False,
            "has_valid_provenance": False,
            "has_powershell_process": False,
            "has_encoded_command": False,
        },
        contradictions=[],
    )
    out_insuff = z3v.verify(check_insuff)
    assert out_insuff.status == "INSUFFICIENT_EVIDENCE"
    assert out_insuff.ui_badge == "UNVERIFIED"

    # 5) UNSUPPORTED: references non-existent event IDs and satisfies no rule preconditions
    check_unsup = EvidenceCheckResult(
        claim=claim,
        rule=rule,
        events=[],
        conditions={
            "has_supporting_events": False,
            "has_valid_provenance": False,
            "has_powershell_process": False,
            "has_encoded_command": False,
        },
        contradictions=[],
    )
    out_unsup = z3v.verify(check_unsup)
    assert out_unsup.status == "UNSUPPORTED"


def test_tightened_security_rule_preconditions():
    z3v = Z3SymbolicVerifier()
    ev = ForensicEvent(id="ev-s1", investigation_id="inv-1", event_type="login_failure")

    # Single failed login without burst threshold cannot satisfy R-AUTH-FAIL-001 (T1110)
    r_auth = get_rule("R-AUTH-FAIL-001")
    assert "has_failed_login_burst" in r_auth.required_conditions
    c_auth = ExtractedClaim(
        claim_id="CLM-AUTH-SINGLE",
        subject="user",
        predicate="experienced",
        object="failed_logins",
        claim_text="Single login failure",
        evidence_ids=["ev-s1"],
        rule_id="R-AUTH-FAIL-001",
    )
    out_auth_fail = z3v.verify(
        EvidenceCheckResult(
            claim=c_auth,
            rule=r_auth,
            events=[ev],
            conditions={"has_supporting_events": True, "has_valid_provenance": True, "has_failed_login_burst": False},
            contradictions=[],
        )
    )
    assert out_auth_fail.status == "UNSUPPORTED"

    # Generic public IP without HTTP/S web protocol indicator cannot satisfy R-C2-NET-001 (T1071.001)
    r_c2 = get_rule("R-C2-NET-001")
    assert "has_web_protocol_indicator" in r_c2.required_conditions
    c_c2 = ExtractedClaim(
        claim_id="CLM-C2-NONWEB",
        subject="proc",
        predicate="connected_to",
        object="203.0.113.10",
        claim_text="External non-web connection",
        evidence_ids=["ev-s1"],
        rule_id="R-C2-NET-001",
    )
    out_c2_partial = z3v.verify(
        EvidenceCheckResult(
            claim=c_c2,
            rule=r_c2,
            events=[ev],
            conditions={
                "has_supporting_events": True,
                "has_valid_provenance": True,
                "has_external_network_destination": True,
                "has_web_protocol_indicator": False,
                "has_connected_to_relationship": True,
            },
            contradictions=[],
        )
    )
    assert out_c2_partial.status == "PARTIALLY_SUPPORTED"

    # Startup path without write/registry action cannot satisfy R-PERSIST-001 (T1547.001)
    r_pers = get_rule("R-PERSIST-001")
    assert "has_persistence_write_action" in r_pers.required_conditions
    c_pers = ExtractedClaim(
        claim_id="CLM-PERS-READ",
        subject="proc",
        predicate="created_persistence",
        object="startup_location",
        claim_text="Startup path read only",
        evidence_ids=["ev-s1"],
        rule_id="R-PERSIST-001",
    )
    out_pers_partial = z3v.verify(
        EvidenceCheckResult(
            claim=c_pers,
            rule=r_pers,
            events=[ev],
            conditions={
                "has_supporting_events": True,
                "has_valid_provenance": True,
                "has_persistence_path": True,
                "has_persistence_write_action": False,
            },
            contradictions=[],
        )
    )
    assert out_pers_partial.status == "PARTIALLY_SUPPORTED"


def test_forensic_triage_score_and_metrics_math():
    score_sup, breakdown_sup = compute_forensic_triage_score(
        severity="high",
        supporting_evidence_count=3,
        verified_relationship_count=2,
        mitre_technique_count=2,
        verification_status="SUPPORTED",
        confidence=0.9,
        temporal_correlation=True,
        missing_conditions_count=0,
        contradiction_count=0,
    )
    score_contra, _ = compute_forensic_triage_score(
        severity="high",
        supporting_evidence_count=1,
        verified_relationship_count=0,
        mitre_technique_count=0,
        verification_status="CONTRADICTED",
        confidence=0.9,
        temporal_correlation=False,
        missing_conditions_count=2,
        contradiction_count=1,
    )
    assert 0 <= score_sup <= 100
    assert score_sup > score_contra
    assert "NOT clinically" in breakdown_sup["note"]
    assert "NOT clinically" in TRIAGE_NOTE

    det = compute_detection_metrics(["a", "b"], ["b", "c"])
    assert det["precision"] == 0.5 and det["recall"] == 0.5 and det["f1"] == 0.5

    ret = compute_retrieval_metrics(["x", "b", "c"], ["b", "c"], k=2)
    assert ret["recall_at_k"] == 0.5
    assert ret["mrr"] == 0.5

    ver = compute_verification_metrics(
        total_claims=4,
        verified_claims=2,
        unsupported_or_contradicted=1,
        covered_event_ids=["a", "b"],
        total_investigation_events=4,
    )
    assert ver["verification_rate"] == 0.5
    assert ver["unsupported_claim_rate"] == 0.25
    assert ver["evidence_coverage"] == 0.5

    exp = compute_explainability_metrics(
        claims_with_provenance=3,
        total_claims=4,
        explanations=[
            {
                "what_happened": "a",
                "why_believed": "b",
                "supporting_evidence": ["e1"],
                "connecting_relationships": ["r1"],
                "verifying_rules": [{"r": 1}],
                "uncertainties": ["u"],
            }
        ],
    )
    assert exp["evidence_traceability"] == 0.75
    assert exp["explanation_completeness"] == 1.0


# ---------------------------------------------------------------------------
# Full Phase 1-4 End-to-End Pipeline + API Ownership Tests
# ---------------------------------------------------------------------------

def test_full_phase1_to_phase4_pipeline_and_evaluation(client, make_user, login):
    app.dependency_overrides[get_embedder] = lambda: HashingEmbedder("test")
    try:
        alice_user = make_user()
        bob_user = make_user()
        alice = login(alice_user.email)
        bob = login(bob_user.email)

        # Phase 1: Ingest + Normalize + Triage + Graph extraction
        inv_id = _create_windows_case_and_ingest(client, alice)

        # Phase 2: Build Vector Index
        idx_res = client.post(f"/api/investigations/{inv_id}/vector-index/build", headers=alice)
        assert idx_res.status_code == 200

        # Phase 3: Run Multi-Agent Orchestrator
        run_res = client.post(
            f"/api/investigations/{inv_id}/agents/run",
            headers=alice,
            json={"query": "How did HOST-01 become compromised and what did powershell.exe do?"},
        )
        assert run_res.status_code == 200
        run_data = run_res.json()
        assert run_data["status"] == "completed"
        assert len(run_data["findings"]) >= 1

        # Also inject a deliberately UNSUPPORTED hypothesis to confirm the verifier flags it honestly
        db = SessionLocal()
        try:
            fabricated = Finding(
                investigation_id=inv_id,
                run_id=run_data["id"],
                title="Fabricated registry exfiltration hypothesis",
                description="Claim citing missing event IDs",
                severity="high",
                confidence=0.8,
                claim_type="HYPOTHESIS",
                status="HYPOTHESIS",
                evidence_ids=["non-existent-event-999"],
                source_agents=["threat_agent"],
            )
            from app.models.forensic_event import ForensicEvent as FEModel

            login_ev = db.query(FEModel).filter(
                FEModel.investigation_id == inv_id, FEModel.event_type == "login_success"
            ).first()
            assert login_ev is not None
            contra = Finding(
                investigation_id=inv_id,
                run_id=run_data["id"],
                title="Credential dumping via mimikatz.exe",
                description="Claim asserting mimikatz credential dumping but citing a normal login event",
                severity="high",
                confidence=0.7,
                claim_type="HYPOTHESIS",
                status="HYPOTHESIS",
                evidence_ids=[login_ev.id],
                source_agents=["threat_agent"],
            )
            db.add_all([fabricated, contra])
            db.commit()
        finally:
            db.close()

        # Phase 4: Run Formal Z3 Verification
        ver_res = client.post(f"/api/investigations/{inv_id}/verify", headers=alice, json={})
        assert ver_res.status_code == 200, ver_res.text
        ver_body = ver_res.json()
        assert ver_body["claims_count"] >= 3
        assert ver_body["max_triage_risk_score"] > 0

        statuses = {c["verification_status"] for c in ver_body["claims"]}
        assert "SUPPORTED" in statuses
        assert "UNSUPPORTED" in statuses
        assert "CONTRADICTED" in statuses

        # Every verified claim retains Z3 trace, provenance chain, and 6-part structured explanation
        sup_claims = [c for c in ver_body["claims"] if c["verification_status"] == "SUPPORTED"]
        assert len(sup_claims) >= 1
        sample = sup_claims[0]
        assert sample["z3_result"]["rule_satisfied"] is True
        assert len(sample["evidence_chain"]) >= 1
        assert all(step.get("event_id") and step.get("evidence_sha256") for step in sample["evidence_chain"])
        exp = sample["explanation"]
        for key in (
            "what_happened",
            "why_believed",
            "supporting_evidence",
            "connecting_relationships",
            "verifying_rules",
            "uncertainties",
        ):
            assert key in exp

        # Verification listing & summary routes
        list_res = client.get("/api/verification", headers=alice)
        assert list_res.status_code == 200
        assert len(list_res.json()) == ver_body["claims_count"]

        sum_res = client.get("/api/verification/summary", headers=alice)
        assert sum_res.status_code == 200
        summary = sum_res.json()
        assert summary["verified_findings"] >= 1
        assert summary["evidence_coverage_pct"] > 0.0
        assert "reduces unsupported claims" in summary["integrity_note"]

        # Structured Forensic Report (JSON + Markdown)
        rep_json = client.get(f"/api/investigations/{inv_id}/report", headers=alice)
        assert rep_json.status_code == 200
        rep = rep_json.json()
        for section in (
            "investigation_summary",
            "risk_assessment",
            "attack_timeline",
            "attack_path",
            "key_entities",
            "threat_findings",
            "mitre_mapping",
            "evidence_table",
            "verification_results",
            "uncertainty",
            "analyst_notes",
        ):
            assert section in rep
        assert "NOT clinically" in rep["risk_assessment"]["note"]
        assert rep["risk_assessment"]["forensic_triage_risk_score"] > 0
        assert len(rep["attack_timeline"]) == len(WINDOWS_CASE_EVENTS)
        # Ensure Finding -> Claim -> Event -> Raw Event traceability chain works via API
        event_id = sup_claims[0]["evidence_ids"][0]
        raw_ev = client.get(f"/api/investigations/{inv_id}/events/{event_id}", headers=alice)
        assert raw_ev.status_code == 200
        assert raw_ev.json()["raw_event"] is not None

        rep_md = client.get(f"/api/investigations/{inv_id}/report?format=markdown", headers=alice)
        assert rep_md.status_code == 200
        assert "# TRACE Forensic Report" in rep_md.text
        assert "HOST-01" in rep_md.text

        # Module 10: Baseline Comparison & Experiment Logging + CSV/JSON Export
        eval_res = client.post(
            f"/api/investigations/{inv_id}/evaluate",
            headers=alice,
            json={"query": "How did HOST-01 become compromised?"},
        )
        assert eval_res.status_code == 200, eval_res.text
        runs = eval_res.json()
        assert [r["method"] for r in runs] == list(BASELINE_METHODS)
        proposed = [r for r in runs if r["method"] == "multi_agent_graphrag_verified"][0]
        assert proposed["generated_claims"] >= 1
        assert proposed["verified_claims"] >= 1

        exp_list = client.get("/api/experiments", headers=alice)
        assert exp_list.status_code == 200
        assert len(exp_list.json()) == 5

        exp_csv = client.get("/api/experiments/export?format=csv", headers=alice)
        assert exp_csv.status_code == 200
        parsed_rows = list(csv.reader(io.StringIO(exp_csv.text)))
        assert len(parsed_rows) == 6  # header + 5 baselines

        # Ownership isolation: Bob cannot verify, read report, or evaluate Alice's investigation (returns 404)
        assert client.post(f"/api/investigations/{inv_id}/verify", headers=bob, json={}).status_code == 404
        assert client.get(f"/api/investigations/{inv_id}/verification", headers=bob).status_code == 404
        assert client.get(f"/api/investigations/{inv_id}/report", headers=bob).status_code == 404
        assert client.post(
            f"/api/investigations/{inv_id}/evaluate",
            headers=bob,
            json={"query": "How did HOST-01 become compromised?"},
        ).status_code == 404
        assert client.get("/api/experiments", headers=bob).json() == []
    finally:
        app.dependency_overrides.clear()
