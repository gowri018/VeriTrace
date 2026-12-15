"""
Query-Aware Evidence & Intent Scoping for Multi-Agent Forensic Investigation.

Ensures every agent run answers the analyst's specific question rather than
replaying the same static case-wide findings on every query:
  - Extracts explicit entities mentioned in the query (hosts, users, processes, IPs, files)
  - Detects forensic investigation intents (execution, network/C2, auth/credential,
    persistence, exfiltration, webshell/linux, lateral movement, benign traffic, broad overview)
  - Scores and scopes candidate events using both GraphRAG retrieval results and
    structured field/entity matching, expanding to connected 1-hop graph neighbors
    when reconstructing causal chains.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_STOPWORDS = {
    "what", "where", "when", "which", "who", "how", "did", "was", "were", "are", "is",
    "there", "this", "that", "these", "those", "with", "from", "about", "into", "onto",
    "for", "and", "the", "any", "show", "find", "check", "tell", "list", "trace",
    "investigate", "activity", "events", "event", "host", "user", "process", "file",
    "evidence", "happened", "occurred", "investigation", "suspicious", "related",
}

_TOPIC_KEYWORDS: dict[str, tuple[str, ...]] = {
    "execution": ("powershell", "pwsh", "cmd", "winword", "word", "excel", "outlook", "macro", "encoded", "encodedcommand", "script", "spawn", "executed", "execution", "regsvr32", "mshta", "certutil", "/bin/sh", "bash"),
    "network": ("network", "c2", "connect", "connection", "connections", "outbound", "egress", "external", "ip", "port", "http", "https", "proxy", "socket", "reverse", "beacon", "dns"),
    "download": ("download", "downloaded", "downloads", "dropper", "stage", "staging", "curl", "wget", "invoke-webrequest", "payload", "transfer", "ingress"),
    "auth": ("login", "logins", "logon", "auth", "authentication", "brute", "spray", "password", "failed", "ssh", "sshd", "rdp", "3389", "4624", "4625"),
    "credential": ("credential", "credentials", "mimikatz", "lsass", "sekurlsa", "dump", "dumping", "kerberoast"),
    "persistence": ("persistence", "persist", "startup", "start menu", "schtasks", "scheduled task", "scheduled tasks", "4698", "autorun", "registry", "onlogon"),
    "exfiltration": ("exfil", "exfiltrate", "exfiltration", "archive", "archiving", "compress", "zip", "upload", "uploaded", "put", "payroll", "export", "delete", "deleted"),
    "webshell": ("webshell", "shell.php", "php-fpm", "nginx", "apache", "waf", "www-data", "linpeas", "scp"),
    "lateral": ("lateral", "pivot", "smb", "445", "wmi", "wmiprvse", "multiple hosts", "propagat"),
    "benign": ("benign", "normal", "legitimate", "routine", "maintenance", "chrome", "teams", "update", "windowsupdate"),
}

_BENIGN_NET_PROCS = {"chrome.exe", "teams.exe", "onedrive.exe", "wuauclt.exe"}


def _has_kw(q_lower: str, kw: str) -> bool:
    if " " in kw or "/" in kw or "." in kw:
        return kw in q_lower
    return re.search(rf"\b{re.escape(kw)}\b", q_lower) is not None

_BROAD_PHRASES = (
    "what happened",
    "how did",
    "become compromised",
    "full attack",
    "full investigation",
    "overall compromise",
    "kill chain",
    "attack chain",
    "summarize everything",
    "all suspicious",
)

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
class QueryScopeResult:
    query: str
    intents: set[str] = field(default_factory=set)
    is_broad: bool = False
    is_benign_query: bool = False
    matched_entities: set[str] = field(default_factory=set)
    focused_events: list[dict[str, Any]] = field(default_factory=list)
    focused_event_ids: list[str] = field(default_factory=list)
    rag_event_ids: set[str] = field(default_factory=set)
    reason: str = ""


def _event_matches_topic(ev: dict[str, Any], topic: str) -> bool:
    etype = (ev.get("event_type") or "").lower()
    proc = (ev.get("process_name") or "").lower()
    parent = (ev.get("parent_process") or "").lower()
    cmd = (ev.get("command_line") or "").lower()
    fpath = (ev.get("file_path") or "").lower()
    src_log = (ev.get("log_source") or "").lower()
    rules = " ".join(ev.get("matched_rules") or []).lower()
    dst_ip = ev.get("destination_ip")
    port = ev.get("destination_port")
    text = f"{etype} {proc} {parent} {cmd} {fpath} {src_log} {rules}"

    if topic == "execution":
        if "process" in etype and proc in _BENIGN_NET_PROCS:
            return False
        return (
            any(k in text for k in ("powershell", "pwsh", "cmd.exe", "winword", "excel", "outlook", "encoded", "-enc", "sh", "regsvr32", "mshta", "python3", "mimikatz"))
            or ("process" in etype and ev.get("severity") in ("critical", "high", "medium"))
        )
    if topic == "network":
        if proc in _BENIGN_NET_PROCS and ev.get("severity") == "informational":
            return False
        return _is_external_ip(dst_ip) or "http://" in cmd or "https://" in cmd or port in (22, 445, 3389, 4444, 8080, 8443) or ev.get("severity") in ("critical", "high", "medium")
    if topic == "download":
        return "download" in etype or any(k in text for k in ("invoke-webrequest", "curl", "wget", "downloadfile", "downloadstring", "certutil", "stage2", "linpeas"))
    if topic == "auth":
        return "login" in etype or "auth" in src_log or port in (22, 3389) or str(ev.get("event_id") or "") in ("4624", "4625")
    if topic == "credential":
        return any(k in text for k in ("mimikatz", "lsass", "sekurlsa", "credential"))
    if topic == "persistence":
        return "scheduled_task" in etype or any(k in text for k in ("startup", "start menu", "schtasks", "currentversion\\run", "4698", "persist"))
    if topic == "exfiltration":
        return any(k in text for k in ("compress-archive", "invoke-restmethod", "put ", ".zip", "payroll", "export", "file_deleted", "del "))
    if topic == "webshell":
        return any(k in text for k in ("shell.php", "php-fpm", "nginx", "www-data", "linpeas", ".cache_upd", "waf"))
    if topic == "lateral":
        return port in (445, 3389) or "wmiprvse" in parent or "services.exe" in parent or "smb" in (ev.get("protocol") or "").lower()
    if topic == "benign":
        return proc in ("chrome.exe", "teams.exe", "svchost.exe", "wuauclt.exe") and ev.get("severity") in ("informational", "low")
    return False


def _event_matches_term(ev: dict[str, Any], term: str) -> bool:
    fields = [
        ev.get("host"),
        ev.get("user"),
        ev.get("process_name"),
        ev.get("parent_process"),
        ev.get("command_line"),
        ev.get("file_path"),
        ev.get("source_ip"),
        ev.get("destination_ip"),
        ev.get("event_type"),
        ev.get("log_source"),
        ev.get("source_file"),
        str(ev.get("destination_port") or ""),
        str(ev.get("event_id") or ""),
    ]
    blob = " ".join(str(x).lower() for x in fields if x)
    return term in blob


def scope_events_for_query(
    query: str,
    *,
    all_events: list[dict[str, Any]],
    rag_items: list[dict[str, Any]],
    entities: list[dict[str, Any]],
    relationships: list[dict[str, Any]],
) -> QueryScopeResult:
    q_lower = (query or "").strip().lower()
    tokens = [t.strip(".,?!:;\"'()[]{}") for t in re.split(r"\s+", q_lower)]
    content_tokens = [t for t in tokens if len(t) >= 2 and t not in _STOPWORDS]

    intents: set[str] = set()
    for topic, kws in _TOPIC_KEYWORDS.items():
        if any(_has_kw(q_lower, kw) for kw in kws):
            intents.add(topic)

    is_broad = any(p in q_lower for p in _BROAD_PHRASES) or (not intents and len(content_tokens) <= 2)
    is_benign_query = ("benign" in intents) and len(intents) == 1 and not is_broad

    # Known entities explicitly referenced in the query (host, user, process, IP, file)
    matched_entities: set[str] = set()
    matched_host_only = True
    for ent in entities:
        name = (ent.get("name") or "").strip().lower()
        if not name or len(name) < 3:
            continue
        if name in q_lower:
            matched_entities.add(name)
            if ent.get("entity_type") != "host":
                matched_host_only = False
        elif "\\" in name:
            basename = name.rsplit("\\", 1)[-1]
            if len(basename) >= 3 and basename in q_lower:
                matched_entities.add(basename)
                if ent.get("entity_type") != "host":
                    matched_host_only = False
    for ip in _IP_RE.findall(q_lower):
        matched_entities.add(ip)
        matched_host_only = False

    rag_event_ids = {
        item["event"]["id"]
        for item in rag_items
        if item.get("event", {}).get("id")
    }

    # Explicit unknown-topic / nonexistent-indicator tokens (tokens >= 4 chars that aren't topic keywords)
    all_known_kw = {kw for kws in _TOPIC_KEYWORDS.values() for kw in kws} | set(_STOPWORDS)
    specific_terms = [t for t in content_tokens if len(t) >= 4 and t not in all_known_kw]

    scored: list[tuple[float, dict[str, Any]]] = []
    has_non_host_entity = bool(matched_entities) and not matched_host_only
    for ev in all_events:
        score = 0.0
        ev_id = ev.get("id")

        ent_hit = any(_event_matches_term(ev, ent) for ent in matched_entities)
        term_hit = any(_event_matches_term(ev, t) for t in specific_terms)
        topic_hits = sum(1 for topic in intents if _event_matches_topic(ev, topic))

        if ent_hit:
            score += 4.0
        if term_hit:
            score += 3.0
        if topic_hits > 0:
            score += 2.5 * topic_hits
        if ev_id in rag_event_ids:
            # Hybrid GraphRAG match gets weight, unless caller strictly asked for benign traffic
            score += 0.5 if is_benign_query else 1.5

        if is_benign_query:
            # Strict benign query should NOT surface unrelated high-severity attacks unless directly named
            if _event_matches_topic(ev, "benign") or ent_hit:
                scored.append((max(score, 2.0), ev))
            continue

        # When the query names a concrete non-host target (IP/process/user/file) and is NOT broad,
        # require an entity match (or explicit term match) so generic topic noise is excluded.
        if has_non_host_entity and not is_broad:
            if ent_hit or term_hit:
                scored.append((score, ev))
        elif intents or matched_entities or specific_terms:
            if ent_hit or term_hit or topic_hits > 0:
                scored.append((score, ev))
        elif ev_id in rag_event_ids or is_broad:
            scored.append((max(score, 1.0), ev))

    # If broad case question ("What happened on HOST-01?"), expand up to 2 graph hops
    # from matched events so lateral pivots / multi-stage chains remain connected.
    focused_ids = {ev["id"] for _, ev in scored if ev.get("id")}
    if is_broad and focused_ids and not is_benign_query:
        events_by_id = {ev["id"]: ev for ev in all_events if ev.get("id")}
        ent_to_ev: dict[str, set[str]] = {}
        for r in relationships:
            sev_id = r.get("source_event_id")
            if sev_id:
                ent_to_ev.setdefault(r["source_entity_id"], set()).add(sev_id)
                ent_to_ev.setdefault(r["target_entity_id"], set()).add(sev_id)
        for _hop in range(2):
            frontier_entities = {
                r[col]
                for r in relationships
                if r.get("source_event_id") in focused_ids
                for col in ("source_entity_id", "target_entity_id")
            }
            added = False
            for eid_ent in frontier_entities:
                for rel_ev_id in ent_to_ev.get(eid_ent, set()):
                    if rel_ev_id in events_by_id and rel_ev_id not in focused_ids:
                        focused_ids.add(rel_ev_id)
                        scored.append((1.2, events_by_id[rel_ev_id]))
                        added = True
            if not added:
                break

    # Order focused events chronologically while removing duplicates
    seen_ids: set[str] = set()
    selected: list[dict[str, Any]] = []
    for _sc, ev in sorted(
        scored,
        key=lambda pair: (pair[1].get("timestamp") is None, pair[1].get("timestamp") or "", pair[1].get("id") or ""),
    ):
        eid = ev.get("id")
        if eid and eid not in seen_ids:
            seen_ids.add(eid)
            selected.append(ev)

    # Cap extreme noisy broad matches at 120 events while prioritizing suspicious + retrieved records
    if len(selected) > 120:
        priority_map = {ev["id"]: sc for sc, ev in scored if ev.get("id")}
        top_subset = sorted(
            selected,
            key=lambda e: (
                e.get("severity") in ("critical", "high"),
                priority_map.get(e["id"], 0.0),
            ),
            reverse=True,
        )[:120]
        selected = sorted(
            top_subset,
            key=lambda e: (e.get("timestamp") is None, e.get("timestamp") or "", e.get("id") or ""),
        )

    reason = (
        f"intents={sorted(intents) or ['broad']}, entities={sorted(matched_entities) or ['none']}, "
        f"focused={len(selected)}/{len(all_events)}"
    )
    return QueryScopeResult(
        query=query,
        intents=intents,
        is_broad=is_broad,
        is_benign_query=is_benign_query,
        matched_entities=matched_entities,
        focused_events=selected,
        focused_event_ids=[e["id"] for e in selected if e.get("id")],
        rag_event_ids=rag_event_ids,
        reason=reason,
    )
