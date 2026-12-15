"""
Module 2 & Module 5: Evidence Linking, Checking & Provenance Chains (Phase 4).

For every structured Claim:
  1. Retrieves referenced ForensicEvents scoped strictly to `investigation_id`.
  2. Verifies evidence existence & EvidenceFile SHA-256 provenance.
  3. Checks relevance of event fields to the claim's (subject, predicate, object).
  4. Checks timestamps & chronological ordering.
  5. Checks Knowledge Graph entity & relationship links.
  6. Detects explicit contradictions (e.g. claim asserts external IP or Office parent,
     while cited events explicitly show a private IP or non-Office parent).
  7. Builds an auditable Evidence Provenance Chain:
       Claim -> Event -> Entity/Host/Process -> Timestamp -> Relationship -> EvidenceFile (SHA-256)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entity import Entity
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.models.relationship import Relationship
from app.verification.claims import ExtractedClaim
from app.verification.rules import VerificationRule, get_rule

_OFFICE_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
_SCRIPT_PROCS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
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


@dataclass
class EvidenceCheckResult:
    claim: ExtractedClaim
    rule: VerificationRule
    conditions: dict[str, bool]
    contradictions: list[str] = field(default_factory=list)
    events: list[ForensicEvent] = field(default_factory=list)
    entities: list[Entity] = field(default_factory=list)
    relationships: list[Relationship] = field(default_factory=list)
    evidence_files: list[EvidenceFile] = field(default_factory=list)
    evidence_chain: list[dict[str, Any]] = field(default_factory=list)
    provenance_records: list[dict[str, Any]] = field(default_factory=list)


class EvidenceChecker:
    """Resolves and checks a Claim against persisted Phase 1 & Phase 2 records."""

    def check(self, db: Session, investigation_id: str, claim: ExtractedClaim) -> EvidenceCheckResult:
        rule = get_rule(claim.rule_id)
        cited_ids = [eid for eid in claim.evidence_ids if eid]

        events: list[ForensicEvent] = []
        if cited_ids:
            events = list(
                db.scalars(
                    select(ForensicEvent)
                    .where(
                        ForensicEvent.investigation_id == investigation_id,
                        ForensicEvent.id.in_(cited_ids),
                    )
                    .order_by(ForensicEvent.timestamp.is_(None), ForensicEvent.timestamp.asc(), ForensicEvent.id.asc())
                )
            )

        ev_file_ids = {e.evidence_file_id for e in events if e.evidence_file_id}
        evidence_files_by_id = {
            ef.id: ef
            for ef in db.scalars(
                select(EvidenceFile).where(
                    EvidenceFile.investigation_id == investigation_id,
                    EvidenceFile.id.in_(ev_file_ids),
                )
            )
        } if ev_file_ids else {}

        found_ev_ids = {e.id for e in events}
        rels = list(
            db.scalars(
                select(Relationship).where(
                    Relationship.investigation_id == investigation_id,
                    Relationship.source_event_id.in_(found_ev_ids),
                )
            )
        ) if found_ev_ids else []

        ent_ids = {r.source_entity_id for r in rels} | {r.target_entity_id for r in rels}
        entities = list(
            db.scalars(
                select(Entity).where(Entity.investigation_id == investigation_id, Entity.id.in_(ent_ids))
            )
        ) if ent_ids else []

        missing_cited_ids = [eid for eid in cited_ids if eid not in found_ev_ids]
        has_supporting_events = len(events) > 0
        has_valid_provenance = (
            has_supporting_events
            and len(missing_cited_ids) == 0
            and all(e.evidence_file_id in evidence_files_by_id for e in events)
        )

        # Evaluate cybersecurity predicates directly from persisted event & graph fields
        has_office_parent_spawn = any(
            (e.parent_process or "").lower() in _OFFICE_APPS and (e.process_name or "").lower() in _SCRIPT_PROCS
            for e in events
        )
        has_spawned_relationship = any(r.relationship_type == "spawned" for r in rels)
        has_powershell_process = any((e.process_name or "").lower() in ("powershell.exe", "pwsh.exe") for e in events)
        has_encoded_command = any(
            any(m in (e.command_line or "").lower() for m in ("-enc", "-encodedcommand", "frombase64string", " -e "))
            or "encoded_command" in (e.matched_rules or [])
            for e in events
        )
        has_external_network_destination = any(
            _is_external_ip(e.destination_ip)
            or "http://" in (e.command_line or "").lower()
            or "https://" in (e.command_line or "").lower()
            for e in events
        )
        has_web_protocol_indicator = any(
            (e.protocol or "").lower() in ("http", "https")
            or e.destination_port in (80, 443, 8080, 8443)
            or "http://" in (e.command_line or "").lower()
            or "https://" in (e.command_line or "").lower()
            or "get " in (e.command_line or "").lower()
            or "post " in (e.command_line or "").lower()
            for e in events
        )
        has_connected_to_relationship = any(r.relationship_type == "connected_to" for r in rels)
        has_download_indicator = any(
            "download" in (e.event_type or "").lower()
            or any(m in (e.command_line or "").lower() for m in ("invoke-webrequest", "curl", "wget", "downloadfile", "downloadstring", "certutil"))
            for e in events
        ) or any(r.relationship_type == "downloaded" for r in rels)
        has_target_file = any(bool(e.file_path) for e in events) or any(e.entity_type == "file" for e in entities)
        has_credential_tool_indicator = any(
            any(k in (e.command_line or "").lower() or k in (e.process_name or "").lower() for k in ("mimikatz", "sekurlsa", "lsass"))
            for e in events
        )
        has_executed_relationship = any(r.relationship_type == "executed" for r in rels)
        has_persistence_path = any(
            any(k in (e.file_path or "").lower() or k in (e.command_line or "").lower()
                for k in ("start menu", "\\startup\\", "currentversion\\run"))
            for e in events
        )
        has_persistence_write_action = any(
            any(k in (e.file_path or "").lower() or k in (e.command_line or "").lower()
                for k in ("start menu", "\\startup\\", "currentversion\\run"))
            and (
                (e.event_type or "").lower() in ("file_creation", "file_modified", "registry_set", "registry_value_set")
                or any(r.relationship_type in ("created", "modified") for r in rels if r.source_event_id == e.id)
                or any(w in (e.command_line or "").lower() for w in ("reg add", "set-itemproperty", "copy ", "out-file", "write"))
            )
            for e in events
        )
        failed_auth_events = [
            e for e in events
            if (e.event_type or "").lower() in ("login_failure", "failed_login", "login_failed", "login_failure_burst", "multiple_failed_logins")
        ]
        has_burst_event = any(
            (e.event_type or "").lower() in ("login_failure_burst", "multiple_failed_logins")
            for e in failed_auth_events
        )
        fail_ts = sorted(e.timestamp for e in failed_auth_events if e.timestamp is not None)
        max_window_failures = 0
        for idx, start_ts in enumerate(fail_ts):
            count = sum(1 for ts in fail_ts[idx:] if (ts - start_ts).total_seconds() <= 900.0)
            if count > max_window_failures:
                max_window_failures = count
        has_failed_login_burst = has_burst_event or max_window_failures >= 5
        timestamps = [e.timestamp for e in events if e.timestamp is not None]
        has_multi_event_temporal_order = len(events) >= 2 and timestamps == sorted(timestamps)
        has_multi_hop_relationships = len(rels) >= 2

        observed_conditions = {
            "has_supporting_events": has_supporting_events,
            "has_valid_provenance": has_valid_provenance,
            "has_office_parent_spawn": has_office_parent_spawn,
            "has_spawned_relationship": has_spawned_relationship,
            "has_powershell_process": has_powershell_process,
            "has_encoded_command": has_encoded_command,
            "has_external_network_destination": has_external_network_destination,
            "has_web_protocol_indicator": has_web_protocol_indicator,
            "has_connected_to_relationship": has_connected_to_relationship,
            "has_download_indicator": has_download_indicator,
            "has_target_file": has_target_file,
            "has_credential_tool_indicator": has_credential_tool_indicator,
            "has_executed_relationship": has_executed_relationship,
            "has_persistence_path": has_persistence_path,
            "has_persistence_write_action": has_persistence_write_action,
            "has_failed_login_burst": has_failed_login_burst,
            "has_multi_event_temporal_order": has_multi_event_temporal_order,
            "has_multi_hop_relationships": has_multi_hop_relationships,
        }

        # Contradiction detection: explicit conflict between claim and persisted evidence
        contradictions: list[str] = []
        if has_supporting_events:
            if claim.rule_id == "R-C2-NET-001":
                dst_ips = [e.destination_ip for e in events if e.destination_ip]
                if dst_ips and not has_external_network_destination:
                    contradictions.append(
                        f"Claim asserts external IP connection, but cited event(s) only contain private/internal IP(s): {', '.join(dst_ips)}."
                    )
            if claim.rule_id == "R-MACRO-PS-001":
                parents = [e.parent_process for e in events if e.parent_process]
                if parents and not any((p or "").lower() in _OFFICE_APPS for p in parents):
                    contradictions.append(
                        f"Claim asserts Office parent process, but cited event(s) record non-Office parent(s): {', '.join(parents)}."
                    )
            if claim.rule_id == "R-PS-ENC-001":
                procs = [e.process_name for e in events if e.process_name]
                if procs and not has_powershell_process and not has_encoded_command:
                    contradictions.append(
                        f"Claim asserts PowerShell encoded execution, but cited event(s) record process(es) {', '.join(procs)} without encoded arguments."
                    )
            if claim.rule_id == "R-CRED-001":
                if not has_credential_tool_indicator:
                    contradictions.append(
                        "Claim asserts credential dumping, but cited events contain no credential access process/command indicators."
                    )
            if claim.rule_id == "R-AUTH-FAIL-001":
                if all((e.event_type or "").lower() == "login_success" for e in events):
                    contradictions.append(
                        "Claim asserts failed authentication, but cited events record only successful logins (login_success)."
                    )

        # Build structured Evidence Chain & Provenance records
        evidence_chain: list[dict[str, Any]] = []
        provenance_records: list[dict[str, Any]] = []
        for ev in events:
            ef = evidence_files_by_id.get(ev.evidence_file_id or "")
            ts_str = ev.timestamp.isoformat() if ev.timestamp else None
            chain_step = {
                "claim_id": claim.claim_id,
                "event_id": ev.id,
                "raw_event_id": ev.raw_event_id,
                "timestamp": ts_str,
                "host": ev.host,
                "user": ev.user,
                "process": ev.process_name,
                "parent_process": ev.parent_process,
                "destination_ip": ev.destination_ip,
                "file_path": ev.file_path,
                "source_file": ev.source_file,
                "evidence_file_id": ev.evidence_file_id,
                "evidence_sha256": ef.sha256 if ef else None,
            }
            evidence_chain.append(chain_step)
            provenance_records.append(
                {
                    "source_event_id": ev.id,
                    "raw_event_id": ev.raw_event_id,
                    "source_file": ev.source_file,
                    "evidence_file_id": ev.evidence_file_id,
                    "evidence_sha256": ef.sha256 if ef else None,
                    "timestamp": ts_str,
                    "entities": [
                        x for x in (ev.user, ev.host, ev.process_name, ev.destination_ip, ev.file_path) if x
                    ],
                    "agent": claim.source_agent,
                    "verification_rule": rule.rule_id,
                }
            )

        return EvidenceCheckResult(
            claim=claim,
            rule=rule,
            conditions={k: observed_conditions.get(k, False) for k in rule.required_conditions},
            contradictions=contradictions,
            events=events,
            entities=entities,
            relationships=rels,
            evidence_files=list(evidence_files_by_id.values()),
            evidence_chain=evidence_chain,
            provenance_records=provenance_records,
        )


# Preserve Phase 1 placeholder class name for backward compatibility
EvidenceLinker = EvidenceChecker
