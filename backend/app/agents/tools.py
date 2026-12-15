"""
Controlled Agent Tool Registry (Phase 3).

Agents NEVER access arbitrary OS resources, filesystem paths, or raw DB connections directly.
Every read goes through these investigation-scoped, ownership-verified tools, and every
invocation is logged with timing, arguments, returned evidence IDs, and errors.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.graph import queries as graph_queries
from app.models.entity import Entity
from app.models.forensic_event import ForensicEvent
from app.models.investigation import Investigation
from app.models.relationship import Relationship
from app.schemas.hybrid_retrieval import GraphRetrievalRequest
from app.services.embedding_service import EmbeddingService, get_embedding_service
from app.services.retrieval.graph_retriever import GraphRetriever
from app.services.retrieval.graphrag_context import GraphRAGContextBuilder
from app.services.retrieval.hybrid_retriever import HybridRetrievalUnavailableError

# Structured MITRE ATT&CK Catalog used by `get_mitre_technique()` and `MitreAgent`.
MITRE_CATALOG: dict[str, dict[str, Any]] = {
    "T1059.001": {
        "technique_id": "T1059.001",
        "technique_name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "description": "Adversaries may abuse PowerShell commands and scripts for execution, including encoded commands.",
    },
    "T1059.003": {
        "technique_id": "T1059.003",
        "technique_name": "Command and Scripting Interpreter: Windows Command Shell",
        "tactic": "Execution",
        "description": "Adversaries may abuse the Windows command shell (cmd.exe) for execution.",
    },
    "T1204.002": {
        "technique_id": "T1204.002",
        "technique_name": "User Execution: Malicious File",
        "tactic": "Execution",
        "description": "An adversary may rely upon a user opening a malicious document or file (e.g. Office app spawning a shell).",
    },
    "T1566.001": {
        "technique_id": "T1566.001",
        "technique_name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
        "description": "Adversaries may send spearphishing emails with a malicious attachment to gain access.",
    },
    "T1027": {
        "technique_id": "T1027",
        "technique_name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "description": "Adversaries may attempt to make an executable or command difficult to analyze via Base64/encoded commands.",
    },
    "T1105": {
        "technique_id": "T1105",
        "technique_name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Adversaries may transfer tools or files from an external system into a compromised environment.",
    },
    "T1218": {
        "technique_id": "T1218",
        "technique_name": "System Binary Proxy Execution",
        "tactic": "Defense Evasion",
        "description": "Adversaries may bypass process/application controls by proxying execution through trusted binaries (regsvr32, mshta, certutil, rundll32).",
    },
    "T1003": {
        "technique_id": "T1003",
        "technique_name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "description": "Adversaries may attempt to dump credentials to obtain account login and credential material.",
    },
    "T1078": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Defense Evasion / Initial Access",
        "description": "Adversaries may obtain and abuse credentials of existing accounts as a means of gaining access.",
    },
    "T1021": {
        "technique_id": "T1021",
        "technique_name": "Remote Services",
        "tactic": "Lateral Movement",
        "description": "Adversaries may use valid accounts to log into a service specifically designed to accept remote connections.",
    },
    "T1071.001": {
        "technique_id": "T1071.001",
        "technique_name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using OSI application layer protocols (HTTP/HTTPS) to external endpoints.",
    },
    "T1547.001": {
        "technique_id": "T1547.001",
        "technique_name": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        "tactic": "Persistence",
        "description": "Adversaries may achieve persistence by adding a program to a startup folder or Run registry key.",
    },
    "T1110": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown.",
    },
    "T1505.003": {
        "technique_id": "T1505.003",
        "technique_name": "Server Software Component: Web Shell",
        "tactic": "Persistence",
        "description": "Adversaries may backdoor web servers with web shells to establish persistent access and execute commands.",
    },
    "T1059.004": {
        "technique_id": "T1059.004",
        "technique_name": "Command and Scripting Interpreter: Unix Shell",
        "tactic": "Execution",
        "description": "Adversaries may abuse Unix shell commands and scripts (sh/bash) for execution.",
    },
    "T1560": {
        "technique_id": "T1560",
        "technique_name": "Archive Collected Data",
        "tactic": "Collection",
        "description": "Adversaries may compress or encrypt collected data prior to exfiltration.",
    },
    "T1048": {
        "technique_id": "T1048",
        "technique_name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "description": "Adversaries may steal data by exfiltrating it over an alternate/non-standard transfer channel or web upload.",
    },
    "T1070.004": {
        "technique_id": "T1070.004",
        "technique_name": "Indicator Removal: File Deletion",
        "tactic": "Defense Evasion",
        "description": "Adversaries may delete files left behind by their actions (staged archives/droppers) to remove evidence.",
    },
}


@dataclass
class ToolCallRecord:
    tool_name: str
    arguments: dict[str, Any]
    timestamp: str
    duration_ms: int
    result_count: int
    evidence_ids: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "timestamp": self.timestamp,
            "duration_ms": self.duration_ms,
            "result_count": self.result_count,
            "evidence_ids": list(self.evidence_ids),
            "error": self.error,
        }


class AgentToolRegistry:
    """Controlled, investigation-scoped toolset with automatic call logging."""

    ALLOWED_TOOLS = (
        "search_evidence",
        "search_graph",
        "get_entity",
        "get_related_events",
        "get_timeline",
        "get_attack_paths",
        "get_mitre_technique",
    )

    def __init__(
        self,
        db: Session,
        investigation_id: str,
        requester_id: str,
        embedder: EmbeddingService | None = None,
    ):
        inv = db.get(Investigation, investigation_id)
        if inv is None:
            raise ValueError(f"Investigation '{investigation_id}' not found")
        if inv.owner_id != requester_id:
            raise PermissionError("Caller does not own this investigation")
        self._db = db
        self.investigation_id = investigation_id
        self.requester_id = requester_id
        self._embedder = embedder or get_embedding_service()
        self._context_builder = GraphRAGContextBuilder()
        self._graph_retriever = GraphRetriever()
        self._logs: list[ToolCallRecord] = []

    @property
    def logs(self) -> list[ToolCallRecord]:
        return list(self._logs)

    def _record(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        started_perf: float,
        *,
        result_count: int = 0,
        evidence_ids: list[str] | None = None,
        error: str | None = None,
    ) -> None:
        duration_ms = int((time.perf_counter() - started_perf) * 1000)
        self._logs.append(
            ToolCallRecord(
                tool_name=tool_name,
                arguments=arguments,
                timestamp=datetime.now(timezone.utc).isoformat(),
                duration_ms=duration_ms,
                result_count=result_count,
                evidence_ids=sorted(set(evidence_ids or [])),
                error=error,
            )
        )

    def search_evidence(self, query: str, *, top_k: int = 12, graph_max_depth: int = 3) -> dict[str, Any]:
        """Controlled GraphRAG hybrid retrieval returning grounded evidence, entities, relationships, timeline, attack_paths."""
        t0 = time.perf_counter()
        args = {"query": query, "top_k": top_k, "graph_max_depth": graph_max_depth}
        try:
            ctx = self._context_builder.build(
                self._db,
                self.investigation_id,
                query,
                requester_id=self.requester_id,
                embedder=self._embedder,
                top_k=top_k,
                min_score=0.0,
                graph_max_depth=graph_max_depth,
            )
            data = ctx.model_dump(mode="json")
            ev_ids = list(dict.fromkeys([
                *(ctx.source_ids.get("event_ids") or []),
                *(ev.id for ev in ctx.timeline),
            ]))
            self._record("search_evidence", args, t0, result_count=len(ctx.evidence), evidence_ids=ev_ids)
            return data
        except HybridRetrievalUnavailableError as exc:
            self._record("search_evidence", args, t0, result_count=0, evidence_ids=[], error=str(exc))
            return {
                "query": query,
                "investigation_id": self.investigation_id,
                "evidence": [],
                "evidence_sources": [],
                "entities": [],
                "relationships": [],
                "timeline": [],
                "attack_paths": [],
                "provenance": [],
                "source_ids": {},
                "unavailable_reason": str(exc),
                "grounded": True,
            }
        except Exception as exc:
            self._record("search_evidence", args, t0, error=str(exc))
            raise

    def search_graph(self, query: str, *, max_depth: int = 3, max_results: int = 50) -> dict[str, Any]:
        """Controlled graph traversal around entities resolved in the query."""
        t0 = time.perf_counter()
        args = {"query": query, "max_depth": max_depth, "max_results": max_results}
        try:
            resp = self._graph_retriever.retrieve(
                self._db,
                GraphRetrievalRequest(
                    investigation_id=self.investigation_id,
                    query=query,
                    max_depth=min(4, max(1, max_depth)),
                    max_results=max_results,
                ),
                requester_id=self.requester_id,
            )
            ev_ids = sorted({r.event.id for r in resp.results})
            self._record("search_graph", args, t0, result_count=len(resp.results), evidence_ids=ev_ids)
            return resp.model_dump(mode="json")
        except Exception as exc:
            self._record("search_graph", args, t0, error=str(exc))
            raise

    def get_entity(
        self,
        *,
        name: str | None = None,
        entity_id: str | None = None,
        entity_type: str | None = None,
    ) -> dict[str, Any] | None:
        """Look up a single entity in this investigation with its neighbors and associated events."""
        t0 = time.perf_counter()
        args = {"name": name, "entity_id": entity_id, "entity_type": entity_type}
        ent = graph_queries.find_entity(
            self._db,
            self.investigation_id,
            entity_id=entity_id,
            entity_type=entity_type,
            name=name,
        )
        if ent is None:
            self._record("get_entity", args, t0, result_count=0, evidence_ids=[])
            return None
        events = graph_queries.find_events_associated_with_entity(self._db, self.investigation_id, ent.id)
        neighbors = graph_queries.find_neighbors(self._db, self.investigation_id, ent.id, direction="both", max_depth=1)
        ev_ids = [e.id for e in events]
        self._record("get_entity", args, t0, result_count=1, evidence_ids=ev_ids)
        return {
            "id": ent.id,
            "entity_type": ent.entity_type,
            "name": ent.name,
            "first_seen": ent.first_seen.isoformat() if ent.first_seen else None,
            "last_seen": ent.last_seen.isoformat() if ent.last_seen else None,
            "risk_score": ent.risk_score,
            "max_severity": ent.max_severity,
            "event_count": len(events),
            "source_event_ids": ev_ids,
            "neighbors": [
                {
                    "entity_id": n.entity.id,
                    "entity_type": n.entity.entity_type,
                    "name": n.entity.name,
                    "relationship_id": n.relationship.id,
                    "relationship_type": n.relationship.relationship_type,
                    "direction": n.direction,
                }
                for n in neighbors
            ],
        }

    def get_related_events(
        self,
        *,
        entity_name: str | None = None,
        host: str | None = None,
        process_name: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Retrieve normalized forensic events matching an entity, host, or process inside this investigation."""
        t0 = time.perf_counter()
        args = {"entity_name": entity_name, "host": host, "process_name": process_name, "limit": limit}
        events: list[ForensicEvent] = []
        if entity_name:
            ent = graph_queries.find_entity(self._db, self.investigation_id, name=entity_name)
            if ent is not None:
                events = graph_queries.find_events_associated_with_entity(self._db, self.investigation_id, ent.id)
        if not events:
            stmt = select(ForensicEvent).where(ForensicEvent.investigation_id == self.investigation_id)
            if host:
                stmt = stmt.where(func.lower(ForensicEvent.host) == host.strip().lower())
            if process_name:
                stmt = stmt.where(func.lower(ForensicEvent.process_name) == process_name.strip().lower())
            events = list(
                self._db.scalars(stmt.order_by(ForensicEvent.timestamp.asc(), ForensicEvent.id.asc()).limit(limit))
            )
        else:
            events = events[:limit]

        serialized = [self._serialize_event(ev) for ev in events]
        self._record(
            "get_related_events",
            args,
            t0,
            result_count=len(serialized),
            evidence_ids=[ev["id"] for ev in serialized],
        )
        return serialized

    def get_timeline(self, *, limit: int = 250) -> list[dict[str, Any]]:
        """Retrieve all normalized forensic events in chronological order for this investigation."""
        t0 = time.perf_counter()
        args = {"limit": limit}
        events = list(
            self._db.scalars(
                select(ForensicEvent)
                .where(ForensicEvent.investigation_id == self.investigation_id)
                .order_by(ForensicEvent.timestamp.is_(None), ForensicEvent.timestamp.asc(), ForensicEvent.id.asc())
                .limit(limit)
            )
        )
        serialized = [self._serialize_event(ev) for ev in events]
        self._record(
            "get_timeline",
            args,
            t0,
            result_count=len(serialized),
            evidence_ids=[ev["id"] for ev in serialized],
        )
        return serialized

    def get_attack_paths(
        self,
        *,
        start_entity_id: str | None = None,
        target_entity_id: str | None = None,
        max_depth: int = 8,
    ) -> dict[str, Any]:
        """Retrieve causal multi-hop attack paths and investigation graph entities/edges."""
        t0 = time.perf_counter()
        args = {"start_entity_id": start_entity_id, "target_entity_id": target_entity_id, "max_depth": max_depth}
        paths = graph_queries.find_attack_path(
            self._db,
            self.investigation_id,
            start_entity_id=start_entity_id,
            target_entity_id=target_entity_id,
            max_depth=max_depth,
            max_paths=10,
        )
        entities = list(
            self._db.scalars(
                select(Entity)
                .where(Entity.investigation_id == self.investigation_id)
                .order_by(Entity.risk_score.desc(), Entity.entity_type.asc(), Entity.name.asc())
            )
        )
        rels = list(
            self._db.scalars(
                select(Relationship)
                .where(Relationship.investigation_id == self.investigation_id)
                .order_by(Relationship.timestamp.asc(), Relationship.id.asc())
            )
        )
        ev_ids = sorted(
            {
                step.source_event_id
                for p in paths
                for step in p.steps
                if step.source_event_id
            }
            | {r.source_event_id for r in rels if r.source_event_id}
        )
        self._record("get_attack_paths", args, t0, result_count=len(paths), evidence_ids=ev_ids)
        return {
            "paths": [p.model_dump(mode="json") for p in paths],
            "nodes": [
                {
                    "id": e.id,
                    "entity_type": e.entity_type,
                    "name": e.name,
                    "risk_score": e.risk_score,
                    "max_severity": e.max_severity,
                    "source_event_ids": list(e.source_event_ids or []),
                }
                for e in entities
            ],
            "edges": [
                {
                    "id": r.id,
                    "relationship_type": r.relationship_type,
                    "source_entity_id": r.source_entity_id,
                    "target_entity_id": r.target_entity_id,
                    "source_event_id": r.source_event_id,
                    "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                    "confidence": r.confidence,
                    "source": r.source,
                }
                for r in rels
            ],
        }

    def get_mitre_technique(
        self,
        *,
        technique_id: str | None = None,
        keyword: str | None = None,
    ) -> list[dict[str, Any]]:
        """Look up structured MITRE ATT&CK definitions by technique_id or keyword."""
        t0 = time.perf_counter()
        args = {"technique_id": technique_id, "keyword": keyword}
        matches: list[dict[str, Any]] = []
        if technique_id:
            item = MITRE_CATALOG.get(technique_id.upper())
            if item:
                matches.append(dict(item))
        elif keyword:
            kw = keyword.lower()
            for item in MITRE_CATALOG.values():
                if kw in item["technique_name"].lower() or kw in item["description"].lower() or kw in item["tactic"].lower():
                    matches.append(dict(item))
        else:
            matches = [dict(v) for v in MITRE_CATALOG.values()]
        self._record("get_mitre_technique", args, t0, result_count=len(matches), evidence_ids=[])
        return matches

    @staticmethod
    def _serialize_event(ev: ForensicEvent) -> dict[str, Any]:
        return {
            "id": ev.id,
            "evidence_file_id": ev.evidence_file_id,
            "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
            "event_type": ev.event_type,
            "host": ev.host,
            "user": ev.user,
            "source_ip": ev.source_ip,
            "destination_ip": ev.destination_ip,
            "destination_port": ev.destination_port,
            "protocol": ev.protocol,
            "process_name": ev.process_name,
            "parent_process": ev.parent_process,
            "command_line": ev.command_line,
            "file_path": ev.file_path,
            "severity": ev.severity,
            "risk_score": ev.risk_score,
            "matched_rules": list(ev.matched_rules or []),
            "triage_reasons": list(ev.triage_reasons or []),
            "source_file": ev.source_file,
            "raw_event_id": ev.raw_event_id,
        }
