"""Operational Completeness & Production-Readiness Tests.

Covers:
  - Sysmon/Windows Event XML parser & XXE DOCTYPE/ENTITY rejection
  - EVTX binary header validation & JSONL streaming ingestion
  - Duplicate SHA-256 preservation without overwrite + parser failure dashboard counts
  - Human-in-the-loop Finding disposition & MITRE confirmation persistence
  - 13-section Report JSON + genuine binary PDF (%PDF-) export
  - /healthz, /readyz, /api/system/capabilities, /api/audit & ownership isolation
  - RateLimitMiddleware sliding-window throttling
"""
from __future__ import annotations

import io
import json

from app.api.vector_index import get_embedder
from app.main import app
from app.parsers.base_parser import EncodingError
from app.parsers.evtx_parser import EVTXParser
from app.parsers.xml_parser import XMLEventParser
from tests.test_phase3_agents import WINDOWS_CASE_EVENTS
from tests.test_retrieval_api import HashingEmbedder

SYSMON_XML = b"""<?xml version="1.0" encoding="utf-8"?>
<Events>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <Provider Name="Microsoft-Windows-Sysmon" />
      <EventID>1</EventID>
      <TimeCreated SystemTime="2026-03-10T08:03:00Z" />
      <EventRecordID>102</EventRecordID>
      <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
      <Computer>HOST-01</Computer>
    </System>
    <EventData>
      <Data Name="User">alice</Data>
      <Data Name="Image">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
      <Data Name="ParentImage">C:\\Program Files\\Microsoft Office\\root\\Office16\\winword.exe</Data>
      <Data Name="CommandLine">powershell.exe -EncodedCommand SQBFAFgA</Data>
      <Data Name="Hashes">SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</Data>
    </EventData>
  </Event>
</Events>
"""

XXE_XML = b"""<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<Events><Event><System><EventID>1</EventID></System><EventData><Data Name="User">&xxe;</Data></EventData></Event></Events>
"""


def test_xml_sysmon_parser_and_xxe_rejection():
    parsed = XMLEventParser().parse(SYSMON_XML)
    assert parsed.records_rejected == 0
    assert parsed.records_accepted == 1
    ev = parsed.events[0]
    assert ev.event_type == "process_creation"
    assert ev.host == "HOST-01"
    assert ev.user == "alice"
    assert ev.process_name == "powershell.exe"
    assert ev.parent_process == "winword.exe"
    assert "-EncodedCommand" in (ev.command_line or "")
    assert ev.hashes.get("sha256") == "a" * 64

    # XXE / DOCTYPE declaration MUST raise EncodingError safely
    try:
        XMLEventParser().parse(XXE_XML)
        raise AssertionError("Expected EncodingError on DOCTYPE/ENTITY XML")
    except EncodingError:
        pass


def test_evtx_rejects_non_evtx_bytes():
    try:
        EVTXParser().parse(b"NOT_AN_EVTX_FILE_PAYLOAD")
        raise AssertionError("Expected EncodingError for invalid EVTX binary header")
    except EncodingError as exc:
        assert "ElfFile" in str(exc)


def test_operational_pipeline_duplicate_review_pdf_audit_health(client, make_user, login):
    app.dependency_overrides[get_embedder] = lambda: HashingEmbedder("test")
    try:
        alice_user = make_user()
        bob_user = make_user()
        alice = login(alice_user.email)
        bob = login(bob_user.email)

        # Health & Readiness probes
        assert client.get("/healthz").status_code == 200
        rz = client.get("/readyz")
        assert rz.status_code == 200
        assert rz.json()["status"] == "ready"
        assert rz.json()["database"] == "ok"

        # Capabilities endpoint & Assignable users list
        caps = client.get("/api/system/capabilities", headers=alice)
        assert caps.status_code == 200
        exts = {p["extension"] for p in caps.json()["parsers"]}
        assert {".json", ".jsonl", ".xml", ".evtx", ".csv"}.issubset(exts)

        users_res = client.get("/api/auth/users", headers=alice)
        assert users_res.status_code == 200
        emails = {u["email"] for u in users_res.json()}
        assert {alice_user.email, bob_user.email} <= emails
        assert all("password" not in u and "hashed_password" not in u for u in users_res.json())

        # Create investigation with scoping context, description, and assigned analyst
        inv_res = client.post(
            "/api/investigations",
            headers=alice,
            json={
                "case_id": "CASE-OPS-2026",
                "case_name": "Operational Completeness Case",
                "description": "Suspected spear-phishing macro triggering encoded PowerShell.",
                "host": "HOST-01",
                "analyst": alice_user.full_name,
                "timezone": "UTC",
                "investigation_question": "Did winword spawn powershell?",
                "tags": ["windows", "macro"],
            },
        )
        assert inv_res.status_code == 201
        inv_data = inv_res.json()
        assert inv_data["description"] == "Suspected spear-phishing macro triggering encoded PowerShell."
        assert inv_data["analyst"] == alice_user.full_name
        assert inv_data["timezone"] == "UTC"
        assert inv_data["tags"] == ["windows", "macro"]
        inv_id = inv_data["id"]

        # Reassign investigation analyst
        patch_inv = client.patch(
            f"/api/investigations/{inv_id}",
            headers=alice,
            json={"analyst": bob_user.full_name},
        )
        assert patch_inv.status_code == 200
        assert patch_inv.json()["analyst"] == bob_user.full_name

        # Upload Sysmon XML + JSONL + Duplicate JSONL + malformed EVTX
        up_xml = client.post(
            f"/api/investigations/{inv_id}/evidence/upload",
            headers=alice,
            files={"file": ("sysmon.xml", io.BytesIO(SYSMON_XML), "application/xml")},
        )
        assert up_xml.status_code == 200
        assert up_xml.json()["events_created"] == 1

        jsonl_bytes = "\n".join(json.dumps(e) for e in WINDOWS_CASE_EVENTS).encode("utf-8")
        up_1 = client.post(
            f"/api/investigations/{inv_id}/evidence/upload",
            headers=alice,
            files={"file": ("events.jsonl", io.BytesIO(jsonl_bytes), "application/json")},
        )
        assert up_1.status_code == 200
        first_id = up_1.json()["evidence_file"]["id"]

        # Duplicate SHA-256 upload must preserve both without overwriting
        up_dup = client.post(
            f"/api/investigations/{inv_id}/evidence/upload",
            headers=alice,
            files={"file": ("events_copy.jsonl", io.BytesIO(jsonl_bytes), "application/json")},
        )
        assert up_dup.status_code == 200
        dup_body = up_dup.json()
        assert dup_body["evidence_file"]["id"] != first_id
        assert dup_body["evidence_file"]["duplicate_of_evidence_id"] == first_id
        assert any("Duplicate SHA-256" in w for w in dup_body["warnings"])

        # Malformed .evtx records parse_status=failed cleanly (never silent)
        up_bad_evtx = client.post(
            f"/api/investigations/{inv_id}/evidence/upload",
            headers=alice,
            files={"file": ("corrupt.evtx", io.BytesIO(b"GARBAGE_BYTES"), "application/octet-stream")},
        )
        assert up_bad_evtx.status_code == 200
        assert up_bad_evtx.json()["evidence_file"]["parse_status"] == "failed"

        # Vector build + Agents + Verification
        assert client.post(f"/api/investigations/{inv_id}/vector-index/build", headers=alice).status_code == 200
        run_res = client.post(
            f"/api/investigations/{inv_id}/agents/run",
            headers=alice,
            json={"query": "What happened on HOST-01?"},
        )
        assert run_res.status_code == 200
        findings = run_res.json()["findings"]
        assert len(findings) >= 1

        assert client.post(f"/api/investigations/{inv_id}/verify", headers=alice, json={}).status_code == 200

        # Dashboard reflects failed_evidence_files & unresolved_findings
        dash = client.get("/api/dashboard/summary", headers=alice).json()
        assert dash["failed_evidence_files"] >= 1
        assert dash["unresolved_findings"] >= len(findings)

        # Human-in-the-loop Finding Disposition & MITRE Confirmation
        fid = findings[0]["id"]
        rev = client.post(
            f"/api/findings/{fid}/review",
            headers=alice,
            json={
                "analyst_disposition": "APPROVED",
                "analyst_notes": "Confirmed against Sysmon EventID 1 XML record.",
                "corrected_severity": "critical",
            },
        )
        assert rev.status_code == 200
        assert rev.json()["analyst_disposition"] == "APPROVED"
        assert rev.json()["corrected_severity"] == "critical"

        mitres = client.get(f"/api/mitre?investigation_id={inv_id}", headers=alice).json()
        assert len(mitres) >= 1
        tid = mitres[0]["technique_id"]
        mrev = client.post(
            f"/api/investigations/{inv_id}/mitre/review",
            headers=alice,
            json={"technique_id": tid, "analyst_status": "confirmed"},
        )
        assert mrev.status_code == 200
        assert mrev.json()["analyst_status"] == "confirmed"

        # Verify 13-section JSON report + binary %PDF- export
        rep_json = client.get(f"/api/investigations/{inv_id}/report?format=json", headers=alice)
        assert rep_json.status_code == 200
        rep = rep_json.json()
        assert "acquisition_and_parsing" in rep
        assert rep["acquisition_and_parsing"]["failed_files"] >= 1
        assert "methodology_and_config" in rep
        assert "audit_metadata" in rep

        rep_pdf = client.get(f"/api/investigations/{inv_id}/report?format=pdf", headers=alice)
        assert rep_pdf.status_code == 200
        assert rep_pdf.headers["content-type"].startswith("application/pdf")
        assert rep_pdf.content.startswith(b"%PDF-")

        # Human-in-the-loop Event Triage Verification + Cross-user isolation
        ev_list = client.get(f"/api/investigations/{inv_id}/events", headers=alice)
        assert ev_list.status_code == 200
        target_ev_id = ev_list.json()[0]["id"]
        tv_res = client.post(
            f"/api/investigations/{inv_id}/events/{target_ev_id}/triage-verify",
            headers=alice,
            json={"triage_verified": "CONFIRMED", "triage_verified_note": "Verified malicious PowerShell spawn."},
        )
        assert tv_res.status_code == 200
        assert tv_res.json()["triage_verified"] == "CONFIRMED"
        assert tv_res.json()["triage_verified_note"] == "Verified malicious PowerShell spawn."
        assert tv_res.json()["triage_verified_at"] is not None

        assert client.post(
            f"/api/investigations/{inv_id}/events/{target_ev_id}/triage-verify",
            headers=bob,
            json={"triage_verified": "FALSE_POSITIVE"},
        ).status_code == 404

        # Persistent audit log records actions & enforces ownership
        alice_audit = client.get(f"/api/audit?investigation_id={inv_id}", headers=alice)
        assert alice_audit.status_code == 200
        actions = {a["action"] for a in alice_audit.json()}
        assert {"evidence.upload", "finding.review", "mitre.review", "verification.run", "report.export", "triage.verify"} <= actions
        assert client.get(f"/api/audit?investigation_id={inv_id}", headers=bob).status_code == 404
        assert client.post(
            f"/api/findings/{fid}/review",
            headers=bob,
            json={"analyst_disposition": "REJECTED"},
        ).status_code == 404
    finally:
        app.dependency_overrides.clear()


def test_rate_limit_enforced_when_header_enabled(client, monkeypatch):
    from app.core import config as cfg_mod

    orig_limit = cfg_mod.get_settings().rate_limit_per_minute
    monkeypatch.setattr(cfg_mod.get_settings(), "rate_limit_per_minute", 3)
    try:
        hdrs = {"X-Enforce-Rate-Limit": "1"}
        codes = [client.get("/api/system/capabilities", headers=hdrs).status_code for _ in range(5)]
        assert 429 in codes
    finally:
        monkeypatch.setattr(cfg_mod.get_settings(), "rate_limit_per_minute", orig_limit)
