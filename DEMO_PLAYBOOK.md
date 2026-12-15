# TRACE End-to-End Live Demonstration Playbook (4 Complex Cases)

> **TRACE — An Agentic Graph-Based Framework for Unified Security Investigation**

This playbook documents **every exact case input, file upload, search query across every tab, Z3 verification step, human-in-the-loop review, research baseline run, and report export** for all four complex forensic case datasets inside `data/sample_logs/`.

---

## Pre-Flight: Launch & Sign In

1. Start Backend (`cd backend && alembic upgrade head && uvicorn app.main:app --reload --port 8000`) & Frontend (`cd frontend && npm run dev`) — or `docker compose up --build -d`.
2. Create admin/analyst user (`python -m app.cli create-admin --email analyst@trace.local --full-name "Lead Analyst"`) and sign in at `/login`.
3. Open **Audit & System** (`/audit`) to inspect live parser capabilities (`.xml`, `.evtx`, `.json`, `.jsonl`, `.csv`, `.log`), graph store, vector store, LLM mode, and initial login audit entry.

---

## CASE 1 — Finance Spearphishing Macro, Encoded PowerShell, C2 & Persistence (`101` events)

- **Folder**: `data/sample_logs/case1_phishing_macro_c2/`
- **Create Investigation Form**:
  - **Case ID**: `CASE-2026-FIN01`
  - **Case Name**: `Finance Spearphishing Macro & PowerShell C2`
  - **Host**: `HOST-FIN-01`
  - **Analyst**: `Tier-2 Responder`
  - **Timezone**: `UTC`
  - **Incident Start / End**: `2026-04-02T08:30:00Z` to `2026-04-02T09:30:00Z`
  - **Investigation Question**: `How did HOST-FIN-01 become compromised and what persistence was deployed?`
  - **Tags**: `phishing, macro, powershell, persistence`
- **Upload Files** (Evidence tab — vector embeddings auto-build right after upload):
  1. `sysmon_endpoint.xml` (`36` events — 28 benign noise + 8 Sysmon attack events)
  2. `proxy_egress.csv` (`38` events — 32 benign CDN/Microsoft proxy rows + 6 C2 beacons)
  3. `windows_security.jsonl` (`27` events — 24 normal logons + EDR SHA-256 download + `4698` schtasks persistence)
- **What to Search & Observe Across Every Module**:
  1. **Timeline Tab**: Filter by `severity = critical`, host `HOST-FIN-01`, or search `"EncodedCommand"`. Click `powershell.exe` -> inspect `raw_event`, parent `winword.exe`, and `Invoice_Q4_Urgent.docx`.
  2. **Attack Graph & Entity Explorer Tabs**: Click `winword.exe`, `powershell.exe`, `198.51.100.77`, `203.0.113.44`, and `updater.ps1` to trace `mchen -> HOST-FIN-01 -> winword.exe -> powershell.exe -> updater.ps1 / 198.51.100.77`.
  3. **Top Ask Bar (GraphRAG Context)** & **Retrieval Tab**:
     - Run Hybrid query: `"powershell encoded command 198.51.100.77 stage2.exe"` -> observe semantic cosine rank + graph path provenance.
  4. **Investigation AI Tab (Run Multiple Distinct Queries to Test Query Specificity!)**:
     - Query A: `"Were any scheduled tasks or startup persistence artifacts created?"` -> scopes strictly to persistence (`updater.ps1`, `FinanceHealthCheck`, `TelemetrySync`) + `T1547.001`.
     - Query B: `"Show external outbound C2 connections to 203.0.113.44"` -> scopes strictly to C2 beacons/downloads (`R-C2-NET-001` / `T1071.001`) without returning persistence findings!
     - Query C: `"Check benign chrome.exe browser traffic"` -> returns scoped `OBSERVATION` with **zero malicious hypotheses**.
     - Query D: `"How did HOST-FIN-01 become compromised?"` -> reconstructs full attack chain across all 5 agents (`Evidence -> Timeline -> Threat -> Graph -> MITRE`).
  5. **Verification & Report Tab**:
     - Click **Run Formal Verification** -> inspect Z3 constraints (`R-MACRO-PS-001`, `R-PS-ENC-001`, `R-C2-NET-001`, `R-DL-STAGE-001`, `R-PERSIST-001`), click **Inspect Raw Event**, then click **Export PDF** and **Export Markdown**.

---

## CASE 2 — Password Spray, Mimikatz Credential Dump & Lateral Movement (`85` events)

- **Folder**: `data/sample_logs/case2_credential_dump_lateral/`
- **Create Investigation Form**:
  - **Case ID**: `CASE-2026-DC02`
  - **Case Name**: `Password Spray, LSASS Dump & DB Server Lateral Movement`
  - **Host**: `HOST-APP-04`
  - **Analyst**: `IR Lead`
  - **Timezone**: `UTC`
  - **Incident Start / End**: `2026-04-05T01:45:00Z` to `2026-04-05T03:00:00Z`
  - **Investigation Question**: `Did brute-force spray lead to Mimikatz on HOST-APP-04 and lateral movement to HOST-DB-02?`
- **Upload Files**:
  1. `security_auth_spray.log` (`36` events)
  2. `sysmon_host_app04.xml` (`26` events)
  3. `lateral_movement.json` (`23` events)
- **What to Search & Observe**:
  1. **Timeline Tab**: Filter by `svc_backup` or `"mimikatz"` -> notice the ~32-minute gap between `02:15:48Z` (`lsass_dump.dmp`) and `02:48:15Z` (SMB `445` logon to `HOST-DB-02`).
  2. **Attack Graph**: Click `user:svc_backup` -> see multi-host pivot across `HOST-DC-01`, `HOST-APP-04`, and `HOST-DB-02`.
  3. **Investigation AI Queries**:
     - Query A: `"Were there failed logins or password spray attempts before RDP logon?"` -> `TimelineAgent` catches `auth_spray_before_success`, `ThreatAgent` flags auth spray (`T1110`).
     - Query B: `"Trace mimikatz and lsass_dump.dmp on HOST-APP-04"` -> surfaces `T1003` + `R-CRED-001`.
     - Query C: `"Trace lateral movement of svc_backup to HOST-DB-02 and exfiltration to 192.0.2.88"` -> `GraphAgent` highlights multi-host `svc_backup` lateral movement (`T1021` + `T1048`).

---

## CASE 3 — Insider Exfiltration, Benign Noise Separation, Duplicate & Malformed Parsing (`85` accepted / `1` rejected)

- **Folder**: `data/sample_logs/case3_insider_exfiltration_edge/`
- **Create Investigation Form**:
  - **Case ID**: `CASE-2026-INS03`
  - **Case Name**: `Insider Payroll Staging & Corrupt Record Audit`
  - **Host**: `HOST-EXEC-09`
  - **Investigation Question**: `Did user dkumar stage payroll archives, upload them externally, and delete artifacts?`
- **Upload Files**:
  1. `workstation_edr.jsonl` (`processed=40, accepted=39, rejected=1`) -> inspect explicit parse rejection warning in the Evidence table!
  2. Re-upload `workstation_edr.jsonl` once more to test **duplicate SHA-256 preservation** (does not overwrite, links `duplicate_of_evidence_id`).
  3. `cloud_proxy.csv` (`29` events)
  4. `host_usb_file_audit.log` (`17` events)
- **What to Search & Observe**:
  1. **Investigation AI Queries**:
     - Query A: `"Did admin_rpatel run normal maintenance?"` -> benign scope returns clean observation with `0` threat hypotheses.
     - Query B: `"Trace dkumar archiving payroll_2026.csv, uploading to 198.51.100.140, and deleting zip files"` -> triggers `archive_exfil_and_cleanup` sequence + `T1560`, `T1048`, `T1070.004`.
  2. **Verification & PDF Report**: Check Section 4 (`Parsing Limitations & Errors`) in the 13-section PDF report — it explicitly lists the `1` rejected malformed JSONL record!

---

## CASE 4 — Linux Web Server SSH Brute Force → PHP Webshell → Reverse Shell (`92` events)

- **Folder**: `data/sample_logs/case4_linux_ssh_webshell/`
- **Create Investigation Form**:
  - **Case ID**: `CASE-2026-LNX04`
  - **Case Name**: `Linux Production Web Server SSH & Webshell Breach`
  - **Host**: `WEB-PROD-02`
  - **Investigation Question**: `How was shell.php uploaded and what reverse-shell/curl commands ran as www-data?`
- **Upload Files**:
  1. `auth_ssh.log` (`34` events)
  2. `apache_waf_egress.csv` (`34` events)
  3. `linux_auditd_events.json` (`24` events)
- **What to Search & Observe**:
  1. **Investigation AI Queries**:
     - Query A: `"Check ssh brute force failures from 192.0.2.210 for deploy"` -> returns SSH spray + successful login (`T1110`, `T1021`).
     - Query B: `"How did php-fpm execute sh, curl linpeas.sh, and connect to 203.0.113.175 port 4444?"` -> returns `webshell_to_reverse_shell` sequence (`T1505.003`, `T1059.004`, `T1105`, `T1071.001`).
  2. **Human-in-the-Loop & Research Evaluation**:
     - Go to **Findings** (`/findings`) -> Approve the webshell finding with analyst notes; go to **MITRE ATT&CK** (`/mitre`) -> Confirm `T1505.003`.
     - Go to **Evaluation** (`/evaluation`) -> Select any case and run **Run 5-Baseline Comparison** -> export CSV (`trace-experiments.csv`).
