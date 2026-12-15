"""
Agent 2: Timeline Agent (Phase 3 / Query-Aware Upgrade).

Reconstructs chronological attack progression over query-scoped events,
detects temporal clusters, extracts multi-step causal sequences (fed directly to
ThreatAgent and Orchestrator), and identifies missing timestamps or time gaps.
"""
from __future__ import annotations

from datetime import datetime

from app.agents.base_agent import AgentResult, BaseAgent, InvestigationState
from app.agents.tools import AgentToolRegistry
from app.llm.base import BaseLLMProvider


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


class TimelineAgent(BaseAgent):
    name = "timeline_agent"

    def run(
        self,
        state: InvestigationState,
        tools: AgentToolRegistry,
        llm: BaseLLMProvider,
    ) -> AgentResult:
        all_events = tools.get_timeline(limit=300)
        if state.focused_event_ids:
            focused = set(state.focused_event_ids)
            events = [e for e in all_events if e.get("id") in focused]
            if not events:
                events = list(state.timeline)
        else:
            events = list(state.timeline) or all_events

        ordered = sorted(
            events,
            key=lambda e: (_parse_iso(e.get("timestamp")) is None, e.get("timestamp") or "", e.get("id") or ""),
        )
        state.timeline = ordered
        evidence_ids = [e["id"] for e in ordered if e.get("id")]

        # 1. Temporal clustering (events separated by <= 10 minutes)
        clusters: list[dict] = []
        current_cluster: list[dict] = []
        last_ts: datetime | None = None
        for ev in ordered:
            ts = _parse_iso(ev.get("timestamp"))
            if ts is None:
                continue
            if last_ts is None or (ts - last_ts).total_seconds() <= 600:
                current_cluster.append(ev)
            else:
                if current_cluster:
                    clusters.append(self._format_cluster(current_cluster))
                current_cluster = [ev]
            last_ts = ts
        if current_cluster:
            clusters.append(self._format_cluster(current_cluster))

        # 2. Behavioral sequence detection (fed downstream to ThreatAgent)
        suspicious_sequences: list[dict] = []
        failed_logins = [
            e for e in ordered
            if (e.get("event_type") or "").lower() in ("login_failure", "failed_login", "login_failed", "login_failure_burst", "multiple_failed_logins")
        ]
        login_events = [e for e in ordered if (e.get("event_type") or "").lower() in ("login_success", "logon")]
        high_proc_events = [
            e for e in ordered
            if e.get("process_name") and (e.get("severity") in ("critical", "high", "medium") or e.get("matched_rules"))
        ]
        net_or_file_events = [
            e for e in ordered
            if e.get("destination_ip") or e.get("file_path") or "download" in (e.get("event_type") or "").lower()
        ]
        archive_events = [
            e for e in ordered
            if "compress-archive" in (e.get("command_line") or "").lower()
            or ".zip" in (e.get("file_path") or "").lower()
        ]
        delete_events = [
            e for e in ordered
            if "file_deleted" in (e.get("event_type") or "").lower()
            or " del " in f" {(e.get('command_line') or '').lower()} "
        ]
        webshell_events = [
            e for e in ordered
            if (e.get("parent_process") or "").lower() in ("php-fpm", "nginx", "httpd", "apache2")
            or "shell.php" in (e.get("file_path") or "").lower()
        ]

        if len(failed_logins) >= 2 and login_events:
            seq_ids = [*(e["id"] for e in failed_logins), login_events[0]["id"]]
            suspicious_sequences.append(
                {
                    "sequence_type": "auth_spray_before_success",
                    "description": (
                        f"{len(failed_logins)} failed authentication attempts preceded successful logon "
                        f"for user '{login_events[0].get('user') or 'unknown'}' on {login_events[0].get('host') or 'unknown'}."
                    ),
                    "evidence_ids": list(dict.fromkeys(seq_ids)),
                }
            )

        if login_events and high_proc_events:
            seq_ids = [login_events[0]["id"], *(e["id"] for e in high_proc_events[:5])]
            suspicious_sequences.append(
                {
                    "sequence_type": "auth_to_suspicious_execution",
                    "description": (
                        f"Authentication ({login_events[0].get('user') or 'unknown'} -> {login_events[0].get('host') or 'unknown'}) "
                        f"followed by suspicious process activity ({', '.join(sorted({e.get('process_name') for e in high_proc_events if e.get('process_name')}))})."
                    ),
                    "evidence_ids": list(dict.fromkeys(seq_ids)),
                }
            )

        if high_proc_events and net_or_file_events:
            seq_ids = [*(e["id"] for e in high_proc_events[:4]), *(e["id"] for e in net_or_file_events[:4])]
            suspicious_sequences.append(
                {
                    "sequence_type": "execution_to_network_or_file_impact",
                    "description": "Suspicious process execution followed by external network communication or file staging/modification.",
                    "evidence_ids": list(dict.fromkeys(seq_ids)),
                }
            )

        if archive_events and (net_or_file_events or delete_events):
            seq_ids = [*(e["id"] for e in archive_events), *(e["id"] for e in delete_events), *(e["id"] for e in net_or_file_events[:3])]
            suspicious_sequences.append(
                {
                    "sequence_type": "archive_exfil_and_cleanup",
                    "description": "Data archiving followed by external transfer and/or staged file deletion.",
                    "evidence_ids": list(dict.fromkeys(seq_ids)),
                }
            )

        if webshell_events and high_proc_events:
            seq_ids = list(dict.fromkeys([*(e["id"] for e in webshell_events), *(e["id"] for e in high_proc_events[:3])]))
            suspicious_sequences.append(
                {
                    "sequence_type": "webshell_to_reverse_shell",
                    "description": "Web worker / PHP execution chain followed by OS command shell and external transfer.",
                    "evidence_ids": seq_ids,
                }
            )

        state.timeline_sequences = suspicious_sequences

        # 3. Missing timeline links / gaps
        gaps: list[dict] = []
        untimestamped = [e["id"] for e in ordered if not e.get("timestamp")]
        if untimestamped:
            gaps.append(
                {
                    "gap_type": "missing_timestamps",
                    "description": f"{len(untimestamped)} event(s) lack timestamps and cannot be placed precisely on the timeline.",
                    "evidence_ids": untimestamped,
                }
            )

        prev_ev: dict | None = None
        prev_ts: datetime | None = None
        for ev in ordered:
            ts = _parse_iso(ev.get("timestamp"))
            if ts is not None and prev_ts is not None:
                delta_min = (ts - prev_ts).total_seconds() / 60.0
                if delta_min > 30:
                    gaps.append(
                        {
                            "gap_type": "temporal_gap",
                            "description": (
                                f"Gap of {round(delta_min, 1)} minutes between {prev_ev.get('timestamp')} "
                                f"and {ev.get('timestamp')} across the focused events."
                            ),
                            "evidence_ids": [prev_ev["id"], ev["id"]],
                        }
                    )
            if ev.get("process_name") and ev.get("parent_process"):
                known_procs = {(e.get("process_name") or "").lower() for e in ordered if e.get("process_name")}
                parent = (ev.get("parent_process") or "").lower()
                if parent not in known_procs:
                    gaps.append(
                        {
                            "gap_type": "missing_parent_process_event",
                            "description": (
                                f"Process '{ev.get('process_name')}' references parent '{ev.get('parent_process')}', "
                                "whose own creation event is absent from the focused event set."
                            ),
                            "evidence_ids": [ev["id"]],
                        }
                    )
            if ts is not None:
                prev_ev, prev_ts = ev, ts

        state.timeline_gaps = gaps

        timeline_summary = [
            {
                "event_id": e["id"],
                "timestamp": e.get("timestamp"),
                "event_type": e.get("event_type"),
                "host": e.get("host"),
                "user": e.get("user"),
                "process_name": e.get("process_name"),
                "severity": e.get("severity"),
            }
            for e in ordered
        ]

        if not llm.is_deterministic and timeline_summary:
            llm.generate(
                "You are a forensic timeline agent. Summarize the query-scoped chronological progression and gaps factually.",
                f"Query: {state.query}",
                context_data={"clusters": clusters, "sequences": suspicious_sequences, "gaps": gaps},
            )

        claims = [
            f"Constructed query-scoped chronological timeline of {len(ordered)} event(s) in {len(clusters)} cluster(s).",
            *(s["description"] for s in suspicious_sequences),
            *(g["description"] for g in gaps[:3]),
        ]
        confidence = round(min(1.0, 0.5 + 0.05 * len(ordered)) if ordered else 0.0, 2)
        payload = {
            "agent": self.name,
            "claim_type": "OBSERVATION",
            "timeline": timeline_summary,
            "events": ordered,
            "clusters": clusters,
            "suspicious_sequences": suspicious_sequences,
            "gaps": gaps,
            "evidence_ids": evidence_ids,
            "confidence": confidence,
        }
        return AgentResult(
            agent=self.name,
            claims=claims,
            evidence_ids=evidence_ids,
            confidence=confidence,
            payload=payload,
        )

    @staticmethod
    def _format_cluster(items: list[dict]) -> dict:
        return {
            "start": items[0].get("timestamp"),
            "end": items[-1].get("timestamp"),
            "event_count": len(items),
            "hosts": sorted({e.get("host") for e in items if e.get("host")}),
            "evidence_ids": [e["id"] for e in items if e.get("id")],
        }
