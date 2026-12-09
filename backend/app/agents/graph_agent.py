"""FUTURE INTEGRATION POINT - see base_agent.py. Planned for Phase 5 (multi-agent
investigation) / Phase 6 (MITRE) / Phase 7 (verification) per the roadmap."""
from app.agents.base_agent import AgentResult, BaseAgent


class GraphAgent(BaseAgent):
    name = "graph_agent"

    def run(self, investigation_id: str) -> AgentResult:
        raise NotImplementedError("GraphAgent is a planned Phase-2+ component, not yet implemented")
