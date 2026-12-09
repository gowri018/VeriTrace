"""
FUTURE INTEGRATION POINT (Phase 5).

Will coordinate the individual agents (evidence, timeline, threat, graph,
MITRE, verification) using LangGraph, merging their AgentResults into a
single explainable investigation summary. Left as a stub interface so the
API layer can add a `/investigations/{id}/agents/run` endpoint later
without reshaping anything else.
"""
from app.agents.base_agent import AgentResult


class AgentOrchestrator:
    def __init__(self):
        self.agents = []  # TODO(Phase 5): register EvidenceAgent, TimelineAgent, etc.

    def run_all(self, investigation_id: str) -> list[AgentResult]:
        raise NotImplementedError("Multi-agent orchestration is a Phase 5 roadmap item")
