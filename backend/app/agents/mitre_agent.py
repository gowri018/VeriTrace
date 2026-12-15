"""
Agent 5: MITRE ATT&CK Agent (Phase 3 / Query-Aware Upgrade).

Maps observed query-scoped forensic behaviors to structured MITRE ATT&CK techniques
ONLY when concrete supporting evidence exists inside the active scope.
"""
from __future__ import annotations

from app.agents.base_agent import AgentResult, BaseAgent, InvestigationState
from app.agents.tools import AgentToolRegistry
from app.llm.base import BaseLLMProvider

_PRIVATE_PREFIXES = ("10.", "192.168.", "127.", "169.254.")


def _is_external_ip(ip: str | None) -> bool:
    if not ip:
        return False
    if ip.startswith(_PRIVATE_PREFIXES):
        return False
    if ip.startswith("172."):
        try:
            second = int(ip.split(".")[1])
            return not (16 <= second <= 31)
        except (IndexError, ValueError):
            return True
    return True


class MitreAgent(BaseAgent):
    name = "mitre_agent"

    def run(
        self,
        state: InvestigationState,
        tools: AgentToolRegistry,
        llm: BaseLLMProvider,
    ) -> AgentResult:
        if state.is_benign_query:
            state.mitre_mappings = []
            payload = {
                "agent": self.name,
                "claim_type": "OBSERVATION",
                "mitre_mappings": [],
                "evidence_ids": [],
                "confidence": 0.0,
            }
            return AgentResult(agent=self.name, claims=[], evidence_ids=[], confidence=0.0, payload=payload)

        events = list(state.timeline) or tools.get_timeline(limit=250)
        relationships = list(state.relationships or [])
        mappings: list[dict] = []

        def add_mapping(tech_id: str, reason: str, ev_ids: list[str], confidence: float) -> None:
            if not ev_ids:
                return
            catalog_hits = tools.get_mitre_technique(technique_id=tech_id)
            if not catalog_hits:
                return
            tech = catalog_hits[0]
            mappings.append(
                {
                    "technique_id": tech["technique_id"],
                    "technique_name": tech["technique_name"],
                    "tactic": tech["tactic"],
                    "reason": reason,
                    "supporting_evidence_ids": sorted(set(ev_ids)),
                    "confidence": round(confidence, 2),
                    "analyst_status": "candidate",
                }
            )

        # 1. T1059.001 PowerShell
        ps_events = [e for e in events if (e.get("process_name") or "").lower() in ("powershell.exe", "pwsh.exe")]
        if ps_events:
            add_mapping("T1059.001", f"Observed PowerShell execution across {len(ps_events)} event(s).", [e["id"] for e in ps_events], 0.92)

        # 2. T1027 Obfuscated Files or Information
        enc_events = [
            e for e in events
            if any(m in (e.get("command_line") or "").lower() for m in ("-enc", "-encodedcommand", "frombase64string", " -e "))
            or "encoded_command" in (e.get("matched_rules") or [])
        ]
        if enc_events:
            add_mapping("T1027", "Command-line contains encoded/obfuscated arguments (-enc / -EncodedCommand / Base64).", [e["id"] for e in enc_events], 0.95)

        # 3. T1204.002 User Execution: Malicious File
        office_spawn = [
            e for e in events
            if (e.get("parent_process") or "").lower() in {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
            and (e.get("process_name") or "").lower() in {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
        ]
        if office_spawn:
            add_mapping("T1204.002", f"Office application '{office_spawn[0].get('parent_process')}' spawned child '{office_spawn[0].get('process_name')}'.", [e["id"] for e in office_spawn], 0.88)

        # 4. T1059.003 Windows Command Shell
        cmd_events = [e for e in events if (e.get("process_name") or "").lower() == "cmd.exe"]
        if cmd_events:
            add_mapping("T1059.003", f"Observed cmd.exe shell execution in {len(cmd_events)} event(s).", [e["id"] for e in cmd_events], 0.85)

        # 5. T1059.004 Unix Shell & T1505.003 Web Shell
        unix_shell = [e for e in events if (e.get("process_name") or "").lower() in ("sh", "bash", "/bin/sh", "/bin/bash")]
        if unix_shell:
            add_mapping("T1059.004", f"Observed Unix shell execution ({unix_shell[0].get('process_name')}).", [e["id"] for e in unix_shell], 0.88)
        ws_events = [
            e for e in events
            if "shell.php" in (e.get("file_path") or "").lower()
            or (e.get("parent_process") or "").lower() in ("php-fpm", "nginx", "httpd", "apache2")
        ]
        if ws_events:
            add_mapping("T1505.003", "Web server worker / PHP artifact executed commands or outbound reverse connection.", [e["id"] for e in ws_events], 0.90)

        # 6. T1218 Signed Binary Proxy Execution
        lolbins = [e for e in events if (e.get("process_name") or "").lower() in {"regsvr32.exe", "certutil.exe", "mshta.exe", "rundll32.exe"}]
        if lolbins:
            add_mapping("T1218", f"Observed signed binary proxy execution ({', '.join(sorted({e.get('process_name') for e in lolbins}))}).", [e["id"] for e in lolbins], 0.87)

        # 7. T1105 Ingress Tool Transfer
        dl_events = [
            e for e in events
            if "download" in (e.get("event_type") or "").lower()
            or any(m in (e.get("command_line") or "").lower() for m in ("invoke-webrequest", "curl", "wget", "downloadfile", "downloadstring", "bitsadmin"))
        ]
        dl_rel_ids = [r["source_event_id"] for r in relationships if r.get("relationship_type") == "downloaded" and r.get("source_event_id")]
        if dl_events or dl_rel_ids:
            add_mapping("T1105", "Observed remote payload transfer / download command or graph relationship.", [*(e["id"] for e in dl_events), *dl_rel_ids], 0.89)

        # 8. T1071.001 Web Protocols / External C2
        ext_events = [
            e for e in events
            if _is_external_ip(e.get("destination_ip"))
            or "http://" in (e.get("command_line") or "").lower()
            or "https://" in (e.get("command_line") or "").lower()
        ]
        if ext_events:
            add_mapping("T1071.001", "Observed outbound web or external C2 communication.", [e["id"] for e in ext_events], 0.82)

        # 9. T1547.001 Startup Persistence
        startup_events = [
            e for e in events
            if "scheduled_task" in (e.get("event_type") or "").lower()
            or any(k in (e.get("file_path") or "").lower() or k in (e.get("command_line") or "").lower()
                   for k in ("start menu", "\\startup\\", "currentversion\\run", "schtasks"))
        ]
        if startup_events:
            add_mapping("T1547.001", "Observed autostart / startup folder or scheduled task persistence.", [e["id"] for e in startup_events], 0.86)

        # 10. T1003 OS Credential Dumping
        cred_events = [
            e for e in events
            if any(k in (e.get("command_line") or "").lower() or k in (e.get("process_name") or "").lower() or k in (e.get("file_path") or "").lower()
                   for k in ("mimikatz", "sekurlsa", "lsass"))
        ]
        if cred_events:
            add_mapping("T1003", "Observed credential dumping indicators (Mimikatz/LSASS/sekurlsa).", [e["id"] for e in cred_events], 0.93)

        # 11. T1110 Brute Force (>= 2 failed login events or explicit burst)
        failed_logins = [
            e for e in events
            if (e.get("event_type") or "").lower() in ("login_failure", "failed_login", "login_failed", "login_failure_burst", "multiple_failed_logins")
        ]
        if len(failed_logins) >= 2 or any("burst" in (e.get("event_type") or "").lower() for e in failed_logins):
            add_mapping("T1110", f"Observed brute-force / password-spray authentication pattern ({len(failed_logins)} failed events).", [e["id"] for e in failed_logins], 0.85)

        # 12. T1021 Remote Services (RDP / SMB / WMI lateral movement)
        remote_svc = [e for e in events if e.get("destination_port") in (22, 445, 3389) and (e.get("event_type") or "").lower() == "login_success"]
        if remote_svc:
            add_mapping("T1021", "Observed remote service authentication (SSH/SMB/RDP).", [e["id"] for e in remote_svc], 0.80)

        # 13. T1560 Archive Collected Data & T1048 Exfiltration & T1070.004 File Deletion
        arch_events = [e for e in events if "compress-archive" in (e.get("command_line") or "").lower() or ".zip" in (e.get("file_path") or "").lower()]
        if arch_events:
            add_mapping("T1560", "Observed data archiving/compression prior to transfer.", [e["id"] for e in arch_events], 0.84)
        exfil_events = [e for e in events if "invoke-restmethod" in (e.get("command_line") or "").lower() or "method put" in (e.get("command_line") or "").lower() or "put /" in (e.get("command_line") or "").lower()]
        if exfil_events:
            add_mapping("T1048", "Observed external upload / PUT transfer of staged files.", [e["id"] for e in exfil_events], 0.86)
        del_events = [e for e in events if "file_deleted" in (e.get("event_type") or "").lower()]
        if del_events:
            add_mapping("T1070.004", "Observed deletion of staged archive/artifact on disk.", [e["id"] for e in del_events], 0.83)

        if not llm.is_deterministic and mappings:
            llm.generate(
                "You are a MITRE ATT&CK agent. Verify each technique mapping strictly matches its supporting_evidence_ids.",
                f"Query: {state.query}",
                context_data={"mitre_mappings": mappings},
            )

        state.mitre_mappings = mappings
        all_ev_ids = sorted({eid for m in mappings for eid in m["supporting_evidence_ids"]})
        claims = [f"{m['technique_id']} ({m['technique_name']}): {m['reason']}" for m in mappings]
        confidence = round(max((m["confidence"] for m in mappings), default=0.0), 2)
        payload = {
            "agent": self.name,
            "claim_type": "OBSERVATION",
            "mitre_mappings": mappings,
            "evidence_ids": all_ev_ids,
            "confidence": confidence,
        }
        return AgentResult(
            agent=self.name,
            claims=claims,
            evidence_ids=all_ev_ids,
            confidence=confidence,
            payload=payload,
        )
