"""
Agent 3: Threat Analysis Agent (Phase 3 / Behavioral Sequence Upgrade).

Correlates query-scoped events, TimelineAgent causal sequences, and Knowledge Graph
relationships to produce behavioral threat HYPOTHESES tailored to the asked question.
Respects benign-only queries without inventing false threats.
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


class ThreatAgent(BaseAgent):
    name = "threat_agent"

    def run(
        self,
        state: InvestigationState,
        tools: AgentToolRegistry,
        llm: BaseLLMProvider,
    ) -> AgentResult:
        events = list(state.timeline) or tools.get_timeline(limit=250)
        sequences = list(state.timeline_sequences or [])
        rels = list(state.relationships or [])
        hypotheses: list[dict] = []

        if state.is_benign_query:
            benign_ids = [e["id"] for e in events if e.get("id")]
            payload = {
                "agent": self.name,
                "claim_type": "HYPOTHESIS",
                "hypotheses": [],
                "evidence_ids": benign_ids,
                "confidence": 0.9 if benign_ids else 0.0,
                "notes": "Query scoped to benign/routine system activity; no malicious hypotheses generated.",
            }
            state.threat_hypotheses = []
            return AgentResult(
                agent=self.name,
                claims=["No malicious behavior detected within benign-scoped query events."],
                evidence_ids=benign_ids,
                confidence=payload["confidence"],
                payload=payload,
            )

        seq_by_type = {s.get("sequence_type"): s for s in sequences if s.get("sequence_type")}

        # 1. Office Macro / Document-Triggered Execution Chain
        office_droppers = [
            e for e in events
            if (e.get("parent_process") or "").lower() in {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
            and (e.get("process_name") or "").lower() in {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
        ]
        if office_droppers:
            hypotheses.append(
                {
                    "title": "Suspected Office Macro / Document-Triggered Execution",
                    "description": (
                        f"Hypothesis: Office application '{office_droppers[0].get('parent_process')}' spawned "
                        f"'{office_droppers[0].get('process_name')}' on {office_droppers[0].get('host') or 'unknown'} "
                        "(consistent with malicious document execution; awaits formal Z3 verification)."
                    ),
                    "severity": "critical",
                    "confidence": 0.87,
                    "claim_type": "HYPOTHESIS",
                    "status": "HYPOTHESIS",
                    "evidence_ids": [e["id"] for e in office_droppers],
                    "contributing_agents": ["evidence_agent", "timeline_agent", "threat_agent"],
                }
            )

        # 2. Encoded / Obfuscated Command Execution
        encoded_events = [
            e for e in events
            if any(m in (e.get("command_line") or "").lower() for m in ("-enc", "-encodedcommand", "frombase64string", " -e "))
            or "encoded_command" in (e.get("matched_rules") or [])
        ]
        if encoded_events:
            hypotheses.append(
                {
                    "title": "Obfuscated / Encoded Command Execution",
                    "description": (
                        f"Hypothesis: '{encoded_events[0].get('process_name') or 'interpreter'}' executed encoded/obfuscated "
                        f"command arguments on {encoded_events[0].get('host') or 'unknown'}."
                    ),
                    "severity": "critical",
                    "confidence": 0.9,
                    "claim_type": "HYPOTHESIS",
                    "status": "HYPOTHESIS",
                    "evidence_ids": [e["id"] for e in encoded_events],
                    "contributing_agents": ["evidence_agent", "threat_agent"],
                }
            )

        # 3. Webshell / Server Worker Spawning Shell (Linux / Nginx / PHP-FPM)
        webshell_events = [
            e for e in events
            if (
                ((e.get("parent_process") or "").lower() in {"php-fpm", "nginx", "httpd", "apache2"}
                 and (e.get("process_name") or "").lower() in {"sh", "bash", "python3", "curl"})
                or "shell.php" in (e.get("file_path") or "").lower()
            )
        ]
        if webshell_events:
            ws_seq = seq_by_type.get("webshell_to_reverse_shell")
            ws_ids = list(dict.fromkeys([*(e["id"] for e in webshell_events), *(ws_seq.get("evidence_ids") or [] if ws_seq else [])]))
            hypotheses.append(
                {
                    "title": "Suspected Web Shell Compromise & Shell Execution",
                    "description": (
                        "Hypothesis: Web server process / uploaded PHP artifact spawned interactive shell commands "
                        "and outbound socket or download utilities."
                    ),
                    "severity": "critical",
                    "confidence": 0.89,
                    "claim_type": "HYPOTHESIS",
                    "status": "HYPOTHESIS",
                    "evidence_ids": ws_ids,
                    "contributing_agents": ["evidence_agent", "timeline_agent", "threat_agent"],
                }
            )

        # 4. Data Staging / Archiving + External Exfiltration + Cleanup Sequence
        staging_events = [
            e for e in events
            if any(k in (e.get("command_line") or "").lower() for k in ("compress-archive", "invoke-restmethod", "method put"))
            or "file_deleted" in (e.get("event_type") or "").lower()
            or ".zip" in (e.get("file_path") or "").lower()
        ]
        exfil_seq = seq_by_type.get("archive_exfil_and_cleanup")
        if staging_events or exfil_seq:
            ex_ids = list(dict.fromkeys([*(e["id"] for e in staging_events), *(exfil_seq.get("evidence_ids") or [] if exfil_seq else [])]))
            hypotheses.append(
                {
                    "title": "Suspected Insider / Staged Data Archiving & Exfiltration",
                    "description": (
                        "Hypothesis: Sensitive files were archived (.zip), transferred externally over HTTPS, "
                        "and/or deleted to impede forensic recovery."
                    ),
                    "severity": "high",
                    "confidence": 0.86,
                    "claim_type": "HYPOTHESIS",
                    "status": "HYPOTHESIS",
                    "evidence_ids": ex_ids,
                    "contributing_agents": ["evidence_agent", "timeline_agent", "threat_agent"],
                }
            )

        # 5. External C2 / Payload Staging / Reverse Shell Channels
        external_net = [e for e in events if _is_external_ip(e.get("destination_ip"))]
        download_events = [
            e for e in events
            if "download" in (e.get("event_type") or "").lower()
            or any(m in (e.get("command_line") or "").lower() for m in ("invoke-webrequest", "curl", "wget", "downloadfile", "downloadstring", "certutil"))
        ]
        if external_net or download_events:
            combined_ids = list(dict.fromkeys([*(e["id"] for e in external_net), *(e["id"] for e in download_events)]))
            ips = sorted({e.get("destination_ip") for e in external_net if e.get("destination_ip")})
            ports = sorted({str(e.get("destination_port")) for e in external_net if e.get("destination_port")})
            hypotheses.append(
                {
                    "title": "Suspected External C2 / Payload Retrieval Activity",
                    "description": (
                        f"Hypothesis: Process activity contacted external IP(s) ({', '.join(ips) or 'external host'}) "
                        f"over port(s) ({', '.join(ports) or 'unknown'}) with {len(download_events)} payload transfer indicator(s)."
                    ),
                    "severity": "critical" if download_events or ("4444" in ports) else "high",
                    "confidence": 0.84,
                    "claim_type": "HYPOTHESIS",
                    "status": "HYPOTHESIS",
                    "evidence_ids": combined_ids,
                    "contributing_agents": ["evidence_agent", "timeline_agent", "threat_agent"],
                }
            )

        # 6. Persistence Mechanisms (Startup folder / Scheduled Task)
        persist_events = [
            e for e in events
            if "scheduled_task" in (e.get("event_type") or "").lower()
            or any(k in (e.get("file_path") or "").lower() or k in (e.get("command_line") or "").lower()
                   for k in ("start menu", "\\startup\\", "currentversion\\run", "schtasks", "/sc onlogon"))
        ]
        if persist_events:
            hypotheses.append(
                {
                    "title": "Suspected Boot/Logon Persistence Mechanism",
                    "description": (
                        f"Hypothesis: Observed {len(persist_events)} persistence indicator(s) via Startup folder drops or scheduled task creation."
                    ),
                    "severity": "high",
                    "confidence": 0.85,
                    "claim_type": "HYPOTHESIS",
                    "status": "HYPOTHESIS",
                    "evidence_ids": [e["id"] for e in persist_events],
                    "contributing_agents": ["evidence_agent", "threat_agent"],
                }
            )

        # 7. Authentication Brute-Force / Password Spray Sequence
        failed_auth = [
            e for e in events
            if (e.get("event_type") or "").lower() in ("login_failure", "failed_login", "login_failed", "login_failure_burst", "multiple_failed_logins")
        ]
        auth_seq = seq_by_type.get("auth_spray_before_success")
        if failed_auth or auth_seq:
            auth_ids = list(dict.fromkeys([*(e["id"] for e in failed_auth), *(auth_seq.get("evidence_ids") or [] if auth_seq else [])]))
            hypotheses.append(
                {
                    "title": "Anomalous / Failed Authentication Spray Sequence",
                    "description": (
                        auth_seq["description"] if auth_seq
                        else f"Hypothesis: Observed {len(failed_auth)} failed authentication event(s) suggesting credential guessing."
                    ),
                    "severity": "high" if (len(failed_auth) >= 2 or auth_seq) else "medium",
                    "confidence": 0.85 if auth_seq else 0.72,
                    "claim_type": "HYPOTHESIS",
                    "status": "HYPOTHESIS",
                    "evidence_ids": auth_ids,
                    "contributing_agents": ["evidence_agent", "timeline_agent", "threat_agent"],
                }
            )

        # 8. Credential Dumping (Mimikatz / LSASS)
        cred_events = [
            e for e in events
            if any(k in (e.get("command_line") or "").lower() or k in (e.get("process_name") or "").lower() or k in (e.get("file_path") or "").lower()
                   for k in ("mimikatz", "sekurlsa", "lsass"))
        ]
        if cred_events:
            hypotheses.append(
                {
                    "title": "Suspected OS Credential Dumping Activity",
                    "description": "Hypothesis: Telemetry references Mimikatz / sekurlsa / LSASS credential access artifacts.",
                    "severity": "critical",
                    "confidence": 0.92,
                    "claim_type": "HYPOTHESIS",
                    "status": "HYPOTHESIS",
                    "evidence_ids": [e["id"] for e in cred_events],
                    "contributing_agents": ["evidence_agent", "threat_agent"],
                }
            )

        # 9. Lateral Movement via Remote Services (SMB 445 / RDP 3389 / WMI)
        lateral_events = [
            e for e in events
            if e.get("destination_port") in (445, 3389)
            or (e.get("parent_process") or "").lower() in ("wmiprvse.exe", "services.exe")
            or (e.get("protocol") or "").lower() == "smb"
        ]
        if lateral_events and len({e.get("host") for e in events if e.get("host")}) >= 1:
            hypotheses.append(
                {
                    "title": "Suspected Remote Service / Lateral Movement Execution",
                    "description": (
                        f"Hypothesis: Observed remote administration / SMB/RDP/WMI activity across {len(lateral_events)} event(s)."
                    ),
                    "severity": "high",
                    "confidence": 0.80,
                    "claim_type": "HYPOTHESIS",
                    "status": "HYPOTHESIS",
                    "evidence_ids": [e["id"] for e in lateral_events],
                    "contributing_agents": ["evidence_agent", "timeline_agent", "threat_agent"],
                }
            )

        # Fallback behavioral correlation if flagged events remain outside specific patterns above
        if not hypotheses:
            flagged = [e for e in events if e.get("severity") in ("critical", "high", "medium")]
            if flagged:
                hypotheses.append(
                    {
                        "title": "Suspicious Behavioral Indicators in Scoped Events",
                        "description": f"Hypothesis: {len(flagged)} query-matched event(s) exhibited elevated severity/triage indicators requiring analyst review.",
                        "severity": flagged[0].get("severity", "medium"),
                        "confidence": 0.65,
                        "claim_type": "HYPOTHESIS",
                        "status": "HYPOTHESIS",
                        "evidence_ids": [e["id"] for e in flagged],
                        "contributing_agents": ["evidence_agent", "threat_agent"],
                    }
                )

        if not llm.is_deterministic and hypotheses:
            llm.generate(
                "You are a threat analysis agent. Refine the generated behavioral hypotheses strictly within the provided evidence_ids and query scope.",
                f"Query: {state.query}",
                context_data={"hypotheses": hypotheses, "sequences": sequences, "relationship_count": len(rels)},
            )

        state.threat_hypotheses = hypotheses
        all_ev_ids = sorted({eid for h in hypotheses for eid in h["evidence_ids"]})
        claims = [f"[{h['status']}] {h['title']}: {h['description']}" for h in hypotheses]
        confidence = round(max((h["confidence"] for h in hypotheses), default=0.0), 2)
        payload = {
            "agent": self.name,
            "claim_type": "HYPOTHESIS",
            "hypotheses": hypotheses,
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
