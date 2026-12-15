"""
Shared Agent Interface & State Definition (Phase 3).

Defines `InvestigationState` (the controlled state-machine payload passed across
orchestrator nodes) and `BaseAgent` / `AgentResult`.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from app.agents.tools import AgentToolRegistry
from app.llm.base import BaseLLMProvider


@dataclass
class AgentResult:
    agent: str
    claims: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    confidence: float = 0.0
    payload: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


@dataclass
class InvestigationState:
    """Controlled state-machine representation passed sequentially through the Phase 3 orchestrator."""

    query: str
    investigation_id: str
    retrieved_evidence: list[dict[str, Any]] = field(default_factory=list)
    evidence_sources: list[dict[str, Any]] = field(default_factory=list)
    entities: list[dict[str, Any]] = field(default_factory=list)
    relationships: list[dict[str, Any]] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    timeline_sequences: list[dict[str, Any]] = field(default_factory=list)
    timeline_gaps: list[dict[str, Any]] = field(default_factory=list)
    focused_event_ids: list[str] = field(default_factory=list)
    query_intents: list[str] = field(default_factory=list)
    is_benign_query: bool = False
    query_scope_reason: str = ""
    attack_paths: list[dict[str, Any]] = field(default_factory=list)
    graph_insights: dict[str, Any] = field(default_factory=dict)
    threat_hypotheses: list[dict[str, Any]] = field(default_factory=list)
    mitre_mappings: list[dict[str, Any]] = field(default_factory=list)
    agent_outputs: dict[str, dict[str, Any]] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    insufficient_evidence: bool = False
    errors: list[str] = field(default_factory=list)


class BaseAgent(ABC):
    name: str = "base_agent"

    @abstractmethod
    def run(
        self,
        state: InvestigationState,
        tools: AgentToolRegistry,
        llm: BaseLLMProvider,
    ) -> AgentResult:
        """Execute this specialized forensic agent using only controlled `tools` and `llm`."""
        ...
