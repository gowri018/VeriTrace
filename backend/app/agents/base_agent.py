"""
FUTURE INTEGRATION POINT - not implemented in Phase 1.

Defines the shared interface every investigation agent (evidence, timeline,
threat, graph, MITRE, verification) will implement once the multi-agent
orchestration layer (Phase 5, LangGraph-based) is built. Agents must never
fabricate findings - every claim they produce has to cite concrete
evidence_ids so it can be checked against the verification module.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class AgentResult:
    agent: str
    claims: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    confidence: float = 0.0


class BaseAgent(ABC):
    name: str = "base_agent"

    @abstractmethod
    def run(self, investigation_id: str) -> AgentResult:
        """TODO(Phase 5): implement with LangGraph + LLM reasoning over the
        knowledge graph and vector retrieval layer. Must raise
        NotImplementedError until then - do not return fabricated results."""
        raise NotImplementedError(f"{self.name} is a Phase 1 placeholder and is not yet implemented")
