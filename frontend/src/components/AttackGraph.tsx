import { useMemo, useState } from "react";
import ReactFlow, {
  Background, Controls, type Edge, MarkerType, type Node,
} from "reactflow";
import "reactflow/dist/style.css";
import type { InvestigationGraph } from "../types";
import EmptyState from "./EmptyState";
import GraphNode from "./GraphNode";

const nodeTypes = { entity: GraphNode };

// Simple layered layout: group nodes by type into columns so the graph is
// readable without pulling in a full auto-layout dependency in Phase 1.
const TYPE_ORDER = ["user", "host", "process", "file", "ip", "domain", "hash", "session"];

function layout(graph: InvestigationGraph): { nodes: Node[]; edges: Edge[] } {
  const columns: Record<string, number> = {};
  const nodes: Node[] = graph.nodes.map((n) => {
    const col = TYPE_ORDER.indexOf(n.type);
    const row = columns[n.type] ?? 0;
    columns[n.type] = row + 1;
    return {
      id: n.id,
      type: "entity",
      position: { x: col * 220, y: row * 100 },
      data: { label: n.label, type: n.type, severity: n.max_severity, eventCount: n.event_count },
    };
  });

  const edges: Edge[] = graph.edges.map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.relationship_type,
    animated: false,
    style: { stroke: "#293445" },
    labelStyle: { fill: "#94a3b8", fontSize: 10 },
    markerEnd: { type: MarkerType.ArrowClosed, color: "#293445" },
  }));

  return { nodes, edges };
}

export default function AttackGraph({ graph, onSelectNode }: { graph: InvestigationGraph; onSelectNode: (nodeId: string) => void }) {
  const { nodes, edges } = useMemo(() => layout(graph), [graph]);
  const [ready] = useState(true);

  if (graph.nodes.length === 0) {
    return <EmptyState title="No attack graph yet" description="The graph is generated automatically once evidence is ingested." />;
  }

  return (
    <div className="h-[560px] panel">
      {ready && (
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          onNodeClick={(_, node) => onSelectNode(node.id)}
          fitView
          proOptions={{ hideAttribution: true }}
        >
          <Background color="#1b2430" gap={20} />
          <Controls className="!bg-base-850 !border-base-700 [&>button]:!bg-base-850 [&>button]:!border-base-700 [&>button]:!text-slate-400" />
        </ReactFlow>
      )}
    </div>
  );
}
