"""
RULE-BASED INITIAL TRIAGE.

This is explicitly NOT machine learning - it is a small, versioned registry
of hand-written, individually-testable rules over normalized event fields,
used to give an analyst a fast, explainable first pass at severity. Every
verdict lists exactly which rules fired (`matched_rules`) and why
(`reasons`), so nothing is a black box. Future ML/LLM-based triage should
live in its own service and clearly be labeled as such, never merged into
this one.

The resulting `risk_score` is an INITIAL FORENSIC PRIORITIZATION SCORE ONLY.
It is a deterministic sum of hand-picked rule weights (0-100, capped), NOT a
statistically calibrated probability of maliciousness. It exists to help an
analyst decide what to look at first, not to make an automated verdict.

Adding a new indicator means adding a new `TriageRule` to `RULES` below -
never editing this module's control flow. Each rule is independently
testable (see tests/test_triage_service.py) and carries its own id/version
so a later change to a rule's logic can be tracked and explained.
"""
from dataclasses import dataclass, field
from typing import Callable

# Ruleset version: bump whenever a rule is added, removed, or has its
# scoring/logic changed, so triage results remain auditable over time
# even as the ruleset evolves.
#
# 1.1.0: `failed_login` now matches an explicit set of canonical
# single-failed-login event_type spellings ("login_failure",
# "failed_login", "login_failed") instead of a loose "failed" + "login"
# substring check, which missed the "login_failure" spelling entirely
# (see tests/test_triage_service.py::test_failed_login_rule_matches_canonical_event_types).
RULESET_VERSION = "1.1.0"

SUSPICIOUS_PROCESS_NAMES = {
    "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "certutil.exe", "regsvr32.exe", "rundll32.exe",
}
OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
ENCODED_COMMAND_MARKERS = ("-enc", "-encodedcommand", "-e ", "frombase64string")
REMOTE_CODE_MARKERS = ("iex(", "invoke-expression", "downloadstring", "downloadfile", ".sct", "scrobj.dll")
SUSPICIOUS_DESTINATION_PORTS = {4444, 4445, 1337, 31337, 6666, 6667}

# Extremely small private/reserved range check - good enough for Phase 1
# "external IP" heuristic without pulling in a geo-IP dependency.
PRIVATE_PREFIXES = ("10.", "192.168.", "127.", "169.254.")


@dataclass
class RuleMatch:
    rule_id: str
    description: str
    points: int
    version: str
    reason: str


@dataclass
class TriageResult:
    severity: str
    risk_score: int
    matched_rules: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    rule_version: str = RULESET_VERSION


def _is_private_ip(ip: str | None) -> bool:
    if not ip:
        return True
    if ip.startswith(PRIVATE_PREFIXES):
        return True
    if ip.startswith("172."):
        try:
            second_octet = int(ip.split(".")[1])
            return 16 <= second_octet <= 31
        except (IndexError, ValueError):
            return False
    return False


@dataclass
class TriageRule:
    """
    One explicit, independently-testable triage rule.

    `evaluate` receives the normalized event fields (lowercased strings for
    text fields are handled by the caller) and returns a human-readable
    reason string if the rule fires, or None if it doesn't. Keeping rules as
    small, named objects (rather than one large function) is what makes the
    ruleset "explicit, testable, explainable, versioned, configurable" per
    the project spec - each rule can be unit tested, disabled, reweighted,
    or removed independently.
    """

    id: str
    description: str
    points: int
    version: str
    evaluate: Callable[[dict], str | None]


def _rule_suspicious_process(e: dict) -> str | None:
    process_name = e["process_name"]
    if process_name in SUSPICIOUS_PROCESS_NAMES:
        return f"Process '{process_name}' is commonly abused for living-off-the-land attacks"
    return None


def _rule_encoded_command(e: dict) -> str | None:
    if any(marker in e["command_line"] for marker in ENCODED_COMMAND_MARKERS):
        return "Command line contains an encoded/obfuscated command indicator"
    return None


def _rule_remote_code_download(e: dict) -> str | None:
    if any(marker in e["command_line"] for marker in REMOTE_CODE_MARKERS):
        return "Command line references remote script execution/download (e.g. IEX, DownloadString, .sct)"
    return None


def _rule_office_spawned_suspicious_process(e: dict) -> str | None:
    if e["parent_process"] in OFFICE_PARENTS and e["process_name"] in SUSPICIOUS_PROCESS_NAMES:
        return (
            f"Office application '{e['parent_process']}' spawned '{e['process_name']}' "
            "(classic macro-dropper pattern)"
        )
    return None


def _rule_external_destination(e: dict) -> str | None:
    destination_ip = e["destination_ip_raw"]
    if destination_ip and not _is_private_ip(destination_ip):
        return f"Outbound connection to external IP {destination_ip}"
    return None


def _rule_suspicious_destination_port(e: dict) -> str | None:
    port = e["destination_port"]
    if port is not None and port in SUSPICIOUS_DESTINATION_PORTS:
        return f"Outbound connection to a port commonly associated with C2/backdoor listeners ({port})"
    return None


# Canonical event_type spellings a normalized single failed-login event may
# use. Kept as an explicit, exact-match set (rather than a loose substring
# check) so this rule never overlaps with `_rule_login_failure_burst`'s own
# exact-match event types below - each rule fires on a disjoint, named set
# of event types, so `matched_rules` never double-counts one real event.
SINGLE_FAILED_LOGIN_EVENT_TYPES = {"login_failure", "failed_login", "login_failed"}


def _rule_failed_login(e: dict) -> str | None:
    if e["event_type"] in SINGLE_FAILED_LOGIN_EVENT_TYPES:
        return "Failed login event"
    return None


def _rule_login_failure_burst(e: dict) -> str | None:
    if e["event_type"] in ("login_failure_burst", "multiple_failed_logins"):
        return "Multiple failed login attempts detected in a short window"
    return None


# The registry. Order doesn't affect the score (all matching rules fire),
# but is kept stable so `matched_rules` output is deterministic.
RULES: list[TriageRule] = [
    TriageRule("suspicious_process", "Known LOLBin process executed", 25, "1.0.0", _rule_suspicious_process),
    TriageRule("encoded_command", "Encoded/obfuscated command line", 35, "1.0.0", _rule_encoded_command),
    TriageRule("remote_code_download", "Remote script download/execution pattern", 30, "1.0.0", _rule_remote_code_download),
    TriageRule("office_macro_dropper", "Office app spawned a LOLBin (macro-dropper pattern)", 30, "1.0.0", _rule_office_spawned_suspicious_process),
    TriageRule("external_destination", "Outbound connection to a non-private IP", 15, "1.0.0", _rule_external_destination),
    TriageRule("suspicious_destination_port", "Outbound connection to a known C2/backdoor port", 20, "1.0.0", _rule_suspicious_destination_port),
    TriageRule("failed_login", "Single failed login event", 10, "1.1.0", _rule_failed_login),
    TriageRule("login_failure_burst", "Burst of failed login attempts", 25, "1.0.0", _rule_login_failure_burst),
]


def triage_event(event: dict) -> TriageResult:
    """
    Accepts a dict of normalized event fields (event_type, process_name,
    parent_process, command_line, destination_ip, destination_port, etc.)
    and returns a severity + risk_score + matched_rules + human-readable
    reasons, all traceable to the exact ruleset version that produced them.

    Unknown/missing fields are treated as absent (never guessed), so a
    partially-populated event only triggers the rules its available fields
    can support.
    """
    normalized = {
        "process_name": (event.get("process_name") or "").lower(),
        "parent_process": (event.get("parent_process") or "").lower(),
        "command_line": (event.get("command_line") or "").lower(),
        "event_type": (event.get("event_type") or "").lower(),
        "destination_ip_raw": event.get("destination_ip"),
        "destination_port": event.get("destination_port"),
    }

    score = 0
    matched_rules: list[str] = []
    reasons: list[str] = []

    for rule in RULES:
        reason = rule.evaluate(normalized)
        if reason is None:
            continue
        score += rule.points
        matched_rules.append(rule.id)
        reasons.append(reason)

    score = min(score, 100)

    if score >= 70:
        severity = "critical"
    elif score >= 45:
        severity = "high"
    elif score >= 20:
        severity = "medium"
    elif score > 0:
        severity = "low"
    else:
        severity = "informational"
        reasons.append("No rule-based indicators matched; informational event")

    return TriageResult(
        severity=severity,
        risk_score=score,
        matched_rules=matched_rules,
        reasons=reasons,
        rule_version=RULESET_VERSION,
    )
