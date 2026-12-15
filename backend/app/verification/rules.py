"""
Module 3: Formal Cybersecurity Verification Rules (Phase 4).

Each rule specifies explicit Boolean evidence/relationship preconditions.
A rule NEVER concludes an attack pattern holds from a single isolated indicator
when multiple conditions are required; every required condition is checked
symbolically via Z3.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class VerificationRule:
    rule_id: str
    name: str
    description: str
    required_conditions: tuple[str, ...]
    mitre_techniques: tuple[str, ...] = ()
    requires_graph_relationship: bool = False


RULES_BY_ID: dict[str, VerificationRule] = {
    "R-MACRO-PS-001": VerificationRule(
        rule_id="R-MACRO-PS-001",
        name="Office Application Spawned Script Interpreter",
        description=(
            "IF an Office application (winword/excel/outlook/powerpnt) spawned a shell/script process "
            "(powershell/cmd/wscript/mshta) AND a `spawned` graph relationship exists "
            "AND valid evidence provenance exists THEN office_macro_dropper_pattern = TRUE."
        ),
        required_conditions=(
            "has_supporting_events",
            "has_valid_provenance",
            "has_office_parent_spawn",
            "has_spawned_relationship",
        ),
        mitre_techniques=("T1204.002", "T1566.001"),
        requires_graph_relationship=True,
    ),
    "R-PS-ENC-001": VerificationRule(
        rule_id="R-PS-ENC-001",
        name="PowerShell Encoded Command Execution",
        description=(
            "IF a PowerShell/interpreter process executed AND command_line contains encoded/obfuscated flags "
            "AND valid evidence provenance exists THEN encoded_execution_pattern = TRUE."
        ),
        required_conditions=(
            "has_supporting_events",
            "has_valid_provenance",
            "has_powershell_process",
            "has_encoded_command",
        ),
        mitre_techniques=("T1059.001", "T1027"),
    ),
    "R-C2-NET-001": VerificationRule(
        rule_id="R-C2-NET-001",
        name="Outbound External Web / C2 Communication",
        description=(
            "IF supporting event records a non-private destination IP or external URL "
            "AND HTTP/HTTPS protocol or web port (80/443/8080/8443) or HTTP(S) URI indicator "
            "AND a `connected_to` graph relationship exists AND valid evidence provenance exists "
            "THEN external_web_c2_pattern = TRUE."
        ),
        required_conditions=(
            "has_supporting_events",
            "has_valid_provenance",
            "has_external_network_destination",
            "has_web_protocol_indicator",
            "has_connected_to_relationship",
        ),
        mitre_techniques=("T1071.001",),
        requires_graph_relationship=True,
    ),
    "R-DL-STAGE-001": VerificationRule(
        rule_id="R-DL-STAGE-001",
        name="Remote Payload Download / File Staging",
        description=(
            "IF a download event/command or `downloaded` relationship exists "
            "AND a target file artifact is recorded AND valid evidence provenance exists "
            "THEN payload_download_pattern = TRUE."
        ),
        required_conditions=(
            "has_supporting_events",
            "has_valid_provenance",
            "has_download_indicator",
            "has_target_file",
        ),
        mitre_techniques=("T1105",),
    ),
    "R-CRED-001": VerificationRule(
        rule_id="R-CRED-001",
        name="OS Credential Dumping Indicators",
        description=(
            "IF process/command telemetry references credential dumping tools (mimikatz/lsass/sekurlsa) "
            "AND host/process execution relationship exists AND valid evidence provenance exists "
            "THEN credential_access_pattern = TRUE."
        ),
        required_conditions=(
            "has_supporting_events",
            "has_valid_provenance",
            "has_credential_tool_indicator",
            "has_executed_relationship",
        ),
        mitre_techniques=("T1003",),
        requires_graph_relationship=True,
    ),
    "R-PERSIST-001": VerificationRule(
        rule_id="R-PERSIST-001",
        name="Startup / Run-Key Persistence Artifact",
        description=(
            "IF telemetry targets an autostart/Run-key path AND records an explicit "
            "file-creation, modification, or registry-write action/edge AND valid evidence "
            "provenance exists THEN persistence_pattern = TRUE."
        ),
        required_conditions=(
            "has_supporting_events",
            "has_valid_provenance",
            "has_persistence_path",
            "has_persistence_write_action",
        ),
        mitre_techniques=("T1547.001",),
    ),
    "R-AUTH-FAIL-001": VerificationRule(
        rule_id="R-AUTH-FAIL-001",
        name="Brute-Force / Authentication Failure Burst",
        description=(
            "IF >= 5 failed authentication events occur within a 15-minute (900 s) window "
            "(or a pre-aggregated login_failure_burst record) with valid timestamps and "
            "provenance THEN brute_force_auth_pattern = TRUE."
        ),
        required_conditions=(
            "has_supporting_events",
            "has_valid_provenance",
            "has_failed_login_burst",
        ),
        mitre_techniques=("T1110",),
    ),
    "R-CHAIN-001": VerificationRule(
        rule_id="R-CHAIN-001",
        name="Correlated Multi-Stage Attack Chain",
        description=(
            "IF >= 2 supporting events are chronologically ordered AND >= 2 graph relationships connect "
            "the involved entities AND valid evidence provenance exists THEN attack_chain_pattern = TRUE."
        ),
        required_conditions=(
            "has_supporting_events",
            "has_valid_provenance",
            "has_multi_event_temporal_order",
            "has_multi_hop_relationships",
        ),
        requires_graph_relationship=True,
    ),
    "R-OBS-001": VerificationRule(
        rule_id="R-OBS-001",
        name="Grounded Forensic Event Observation",
        description=(
            "IF supporting events exist inside the investigation AND carry valid evidence provenance "
            "THEN grounded_observation = TRUE."
        ),
        required_conditions=(
            "has_supporting_events",
            "has_valid_provenance",
        ),
    ),
}


def get_rule(rule_id: str) -> VerificationRule:
    return RULES_BY_ID.get(rule_id, RULES_BY_ID["R-OBS-001"])
