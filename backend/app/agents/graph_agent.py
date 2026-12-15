"""
Agent 4: Graph Investigation Agent (Phase 3 / Query-Aware Upgrade).

Traverses the Knowledge Graph via controlled tools, scopes attack paths to the
focused query evidence, detects lateral movement and high-centrality pivot nodes,
and feeds structured graph insights to MitreAgent and Orchestrator.
"""
from __future__ import annotations

from collections import defaultdict

from app.agents.base_agent import AgentResult, BaseAgent, InvestigationState
from app.agents.tools import AgentToolRegistry
from app.llm.base import BaseLLMProvider


class GraphAgent(BaseAgent):
    name = "graph_agent"

    def run(
        self,
        state: InvestigationState,
        tools: AgentToolRegistry,
        llm: BaseLLMProvider,
    ) -> AgentResult:
        graph_data = tools.get_attack_paths(max_depth=8)
        search_hits = tools.search_graph(state.query, max_depth=3, max_results=50)

        all_nodes = graph_data.get("nodes") or []
        all_edges = graph_data.get("edges") or []
        all_paths = graph_data.get("paths") or []
        focused_set = set(state.focused_event_ids)

        if focused_set:
            edges = [
                r for r in all_edges
                if r.get("source_event_id") in focused_set
            ] or list(state.relationships) or all_edges
            edge_ent_ids = {r[c] for r in edges for c in ("source_entity_id", "target_entity_id")}
            nodes = [
                n for n in all_nodes
                if n.get("id") in edge_ent_ids or (set(n.get("source_event_ids") or []) & focused_set)
            ] or all_nodes
            paths = [
                p for p in all_paths
                if any(step.get("source_event_id") in focused_set for step in (p.get("steps") or []))
            ]
            # Only fall back to global attack paths if query is not strictly benign & matched no focused steps
            if not paths and not state.is_benign_query and not focused_set:
                paths = all_paths
        else:
            nodes, edges, paths = all_nodes, all_edges, all_paths

        state.attack_paths = paths
        if nodes:
            state.entities = nodes
        if edges:
            state.relationships = edges

        node_by_id = {n["id"]: n for n in nodes}
        degree: dict[str, int] = defaultdict(int)
        user_hosts: dict[str, set[str]] = defaultdict(set)
        ip_hosts: dict[str, set[str]] = defaultdict(set)

        for edge in edges:
            degree[edge["source_entity_id"]] += 1
            degree[edge["target_entity_id"]] += 1
            src = node_by_id.get(edge["source_entity_id"])
            tgt = node_by_id.get(edge["target_entity_id"])
            if not src or not tgt:
                continue
            if edge["relationship_type"] == "logged_into" and src["entity_type"] == "user" and tgt["entity_type"] == "host":
                user_hosts[src["name"]].add(tgt["name"])
            if edge["relationship_type"] == "connected_to":
                if src["entity_type"] == "ip" and tgt["entity_type"] == "host":
                    ip_hosts[src["name"]].add(tgt["name"])
                elif src["entity_type"] == "host" and tgt["entity_type"] == "ip":
                    ip_hosts[tgt["name"]].add(src["name"])

        lateral_movement_paths: list[dict] = []
        for user_name, hosts in user_hosts.items():
            if len(hosts) > 1:
                lateral_movement_paths.append(
                    {
                        "kind": "multi_host_user_logon",
                        "actor": user_name,
                        "hosts": sorted(hosts),
                        "description": f"User '{user_name}' authenticated across multiple hosts: {', '.join(sorted(hosts))}.",
                    }
                )
        for ip_name, hosts in ip_hosts.items():
            if len(hosts) > 1:
                lateral_movement_paths.append(
                    {
                        "kind": "shared_remote_ip_across_hosts",
                        "indicator": ip_name,
                        "hosts": sorted(hosts),
                        "description": f"IP '{ip_name}' is linked across multiple hosts: {', '.join(sorted(hosts))}.",
                    }
                )

        bridge_entities = [
            {
                "id": nid,
                "entity_type": node_by_id[nid]["entity_type"],
                "name": node_by_id[nid]["name"],
                "degree": deg,
            }
            for nid, deg in sorted(degree.items(), key=lambda kv: kv[1], reverse=True)[:5]
            if nid in node_by_id
        ]

        suspicious_chains = [
            {
                "path_id": p["path_id"],
                "summary": p["summary"],
                "score": p["score"],
                "max_severity": p["max_severity"],
                "evidence_ids": sorted({s["source_event_id"] for s in p.get("steps", []) if s.get("source_event_id")}),
            }
            for p in paths
        ]

        state.graph_insights = {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "path_count": len(paths),
            "bridge_entities": bridge_entities,
            "lateral_movement_paths": lateral_movement_paths,
        }

        evidence_ids = sorted(
            {
                *(r["source_event_id"] for r in edges if r.get("source_event_id")),
                *(
                    hit["event"]["id"]
                    for hit in (search_hits.get("results") or [])
                    if hit.get("event", {}).get("id")
                    and (not focused_set or hit["event"]["id"] in focused_set)
                ),
            }
        )

        claims = [
            f"Analyzed query-scoped graph: {len(nodes)} node(s), {len(edges)} relationship edge(s), and {len(paths)} matching attack path(s).",
            *(f"Attack chain ({c['max_severity']}): {c['summary']}" for c in suspicious_chains[:3]),
            *(lm["description"] for lm in lateral_movement_paths),
        ]
        if bridge_entities:
            claims.append(
                "Highest-degree bridge entities: "
                + ", ".join(f"{b['entity_type']}:{b['name']} (deg={b['degree']})" for b in bridge_entities[:3])
            )

        if not llm.is_deterministic and suspicious_chains:
            llm.generate(
                "You are a forensic graph analysis agent. Summarize the query-scoped attack paths and pivot nodes strictly from graph data.",
                f"Query: {state.query}",
                context_data={"attack_paths": suspicious_chains[:3], "lateral_movement": lateral_movement_paths, "bridge_entities": bridge_entities},
            )

        confidence = round(min(1.0, 0.45 + 0.1 * len(paths) + 0.02 * len(edges)) if (nodes or edges) else 0.0, 2)
        payload = {
            "agent": self.name,
            "claim_type": "OBSERVATION",
            "nodes": nodes,
            "edges": edges,
            "paths": paths,
            "lateral_movement_paths": lateral_movement_paths,
            "bridge_entities": bridge_entities,
            "suspicious_chains": suspicious_chains,
            "evidence_ids": evidence_ids,
            "confidence": confidence,
        }
        return AgentResult(
            agent=self.name,
            claims=claims,
            evidence_ids=evidence_ids,
            confidence=confidence,
            payload=payload,
        )
