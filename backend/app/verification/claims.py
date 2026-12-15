"""
Module 1: Structured Claim Extraction (Phase 4).

Converts Phase 3 agent findings and observations into structured logical claims:
  claim_id, subject, predicate, object, timestamp_range, evidence_ids, source_agent, confidence

Important:
  Findings are never left as unstructured prose alone; every claim carries explicit
  entity/action/target triples and rule hints for symbolic Z3 verification.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from app.models.finding import Finding

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class ExtractedClaim:
    claim_id: str
    subject: str
    predicate: str
    object: str
    claim_text: str
    timestamp_range: tuple[str | None, str | None] = (None, None)
    evidence_ids: list[str] = field(default_factory=list)
    source_agent: str = "unknown"
    confidence: float = 0.0
    finding_id: str | None = None
    rule_id: str = "R-OBS-001"
    claim_type: str = "FINDING"

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "subject": self.subject,
            "predicate": self.predicate,
            "object": self.object,
            "claim_text": self.claim_text,
            "timestamp_range": list(self.timestamp_range),
            "evidence_ids": list(self.evidence_ids),
            "source_agent": self.source_agent,
            "confidence": self.confidence,
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "claim_type": self.claim_type,
        }


def _make_claim_id(finding_id: str | None, subject: str, predicate: str, obj: str, idx: int) -> str:
    raw = f"{finding_id or 'none'}|{subject}|{predicate}|{obj}|{idx}"
    return "CLM-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10].upper()


class ClaimExtractor:
    """Deterministically decomposes Phase 3 Findings into verifiable structured claims."""

    def extract_from_finding(self, finding: Finding, event_timestamps: dict[str, str | None] | None = None) -> list[ExtractedClaim]:
        ev_ids = list(finding.evidence_ids or [])
        ts_list = sorted(
            ts for eid in ev_ids if event_timestamps and (ts := event_timestamps.get(eid))
        )
        ts_range = (ts_list[0], ts_list[-1]) if ts_list else (None, None)
        agents = list(finding.source_agents or ["unknown"])
        primary_agent = agents[0]
        title_l = (finding.title or "").lower()
        desc_l = (finding.description or "").lower()
        combined = f"{title_l} {desc_l}"

        claims: list[ExtractedClaim] = []

        def add(subj: str, pred: str, obj: str, text: str, rule_id: str) -> None:
            cid = _make_claim_id(finding.id, subj, pred, obj, len(claims))
            claims.append(
                ExtractedClaim(
                    claim_id=cid,
                    subject=subj,
                    predicate=pred,
                    object=obj,
                    claim_text=text,
                    timestamp_range=ts_range,
                    evidence_ids=list(ev_ids),
                    source_agent=primary_agent,
                    confidence=float(finding.confidence or 0.0),
                    finding_id=finding.id,
                    rule_id=rule_id,
                    claim_type=finding.claim_type,
                )
            )

        # 1. Office macro dropper pattern
        if "macro" in combined or "office" in combined or ("winword" in combined and "powershell" in combined):
            office_app = "winword.exe" if "winword" in combined else "office_application"
            child = "powershell.exe" if "powershell" in combined else "script_interpreter"
            add(
                office_app,
                "spawned",
                child,
                f"Office application '{office_app}' spawned '{child}' (suspicious macro-dropper pattern).",
                "R-MACRO-PS-001",
            )

        # 2. Encoded / obfuscated PowerShell command
        if "encoded" in combined or "obfuscated" in combined or "-enc" in combined:
            subj = "powershell.exe" if "powershell" in combined else "script_interpreter"
            add(
                subj,
                "executed",
                "encoded_command",
                f"{subj} executed an encoded/obfuscated command.",
                "R-PS-ENC-001",
            )

        # 3. External C2 network communication
        if "c2" in combined or "external ip" in combined or "payload retrieval" in combined or "network" in combined:
            ips = _IP_RE.findall(finding.description or "")
            target_ip = ips[0] if ips else "external_ip"
            add(
                "host_process",
                "connected_to",
                target_ip,
                f"Host process initiated outbound network connection to external IP ({target_ip}).",
                "R-C2-NET-001",
            )

        # 4. Payload download / staging
        if "download" in combined or "ingress" in combined or "payload" in combined:
            add(
                "powershell.exe" if "powershell" in combined else "process",
                "downloaded",
                "staged_file",
                "Process downloaded or staged a payload file from remote infrastructure.",
                "R-DL-STAGE-001",
            )

        # 5. Credential dumping
        if "credential" in combined or "mimikatz" in combined or "lsass" in combined or "sekurlsa" in combined:
            add(
                "suspicious_process",
                "accessed",
                "os_credentials",
                "Credential dumping / OS credential material access occurred.",
                "R-CRED-001",
            )

        # 6. Persistence
        if "persistence" in combined or "start menu" in combined or "startup" in combined:
            add(
                "process",
                "created_persistence",
                "startup_location",
                "Process wrote artifact into autostart/startup persistence location.",
                "R-PERSIST-001",
            )

        # 7. Authentication anomaly
        if "failed authentication" in combined or "brute" in combined or "login_failure" in combined:
            add(
                "user_account",
                "experienced",
                "failed_logins",
                "Account experienced anomalous or failed authentication attempts.",
                "R-AUTH-FAIL-001",
            )

        # 8. Multi-stage attack chain
        if "attack chain" in combined or "correlated causal path" in combined:
            add(
                "compromised_host",
                "traversed_attack_chain",
                "external_impact",
                finding.description[:300],
                "R-CHAIN-001",
            )

        # 9. Generic factual observation fallback (ensures every finding produces >=1 structured claim)
        if not claims:
            add(
                "investigation_subject",
                "observed_activity",
                finding.title[:120],
                finding.description[:300] or finding.title,
                "R-OBS-001",
            )

        return claims

    def extract_from_findings(
        self,
        findings: list[Finding],
        event_timestamps: dict[str, str | None] | None = None,
    ) -> list[ExtractedClaim]:
        out: list[ExtractedClaim] = []
        for f in findings:
            out.extend(self.extract_from_finding(f, event_timestamps=event_timestamps))
        return out
