import { AlertTriangle, Clock, ExternalLink, GitBranch, RefreshCw, Shield, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import ReactFlow, {
  Background,
  Controls,
  type Edge,
  MarkerType,
  MiniMap,
  type Node,
} from "reactflow";
import "reactflow/dist/style.css";
import * as apiService from "../services/api";
import type { AttackPathOut, EntityDetailOut, GraphEdge, GraphNode as BackendGraphNode, InvestigationGraph } from "../types";
import EmptyState from "./EmptyState";
import GraphNode from "./GraphNode";
import LoadingState from "./LoadingState";
import SeverityBadge from "./SeverityBadge";

const nodeTypes = { entity: GraphNode };

function hashSeed(str: string): number {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) / 4294967295;
}

/**
 * Deterministic Fruchterman-Reingold force-directed layout so connected entities
 * cluster organically like a network graph rather than a rigid table grid.
 */
function computeForceDirectedLayout(
  rawNodes: BackendGraphNode[],
  rawEdges: GraphEdge[],
  seedSalt: number
): Map<string, { x: number; y: number }> {
  const n = rawNodes.length;
  const pos = new Map<string, { x: number; y: number }>();
  if (n === 0) return pos;

  const centerX = 520;
  const centerY = 340;
  const area = Math.max(900 * 650, n * 38000);
  const k = Math.sqrt(area / n) * 0.85;

  // Deterministic golden-angle spiral initialization (zero overlaps)
  rawNodes.forEach((node, i) => {
    const jitter = hashSeed(node.id + String(seedSalt)) * 0.4;
    const angle = i * 2.3999632 + jitter;
    const radius = 90 + 48 * Math.sqrt(i + 1);
    pos.set(node.id, {
      x: centerX + radius * Math.cos(angle),
      y: centerY + radius * Math.sin(angle),
    });
  });

  const disp = new Map<string, { dx: number; dy: number }>();
  const iterations = Math.min(140, Math.max(70, n * 4));
  let temp = Math.max(120, Math.sqrt(area) * 0.14);
  const cool = temp / (iterations + 1);

  for (let iter = 0; iter < iterations; iter++) {
    for (const u of rawNodes) disp.set(u.id, { dx: 0, dy: 0 });

    // Repulsive forces between every pair
    for (let i = 0; i < n; i++) {
      const u = rawNodes[i];
      const pu = pos.get(u.id)!;
      const du = disp.get(u.id)!;
      for (let j = i + 1; j < n; j++) {
        const v = rawNodes[j];
        const pv = pos.get(v.id)!;
        const dv = disp.get(v.id)!;
        let dx = pu.x - pv.x;
        let dy = pu.y - pv.y;
        let dist = Math.hypot(dx, dy);
        if (dist < 1) {
          dx = 1;
          dy = 1;
          dist = 1.414;
        }
        const force = (k * k) / dist;
        const rx = (dx / dist) * force;
        const ry = (dy / dist) * force;
        du.dx += rx;
        du.dy += ry;
        dv.dx -= rx;
        dv.dy -= ry;
      }
    }

    // Spring attraction along edges
    for (const e of rawEdges) {
      const ps = pos.get(e.source);
      const pt = pos.get(e.target);
      const ds = disp.get(e.source);
      const dt = disp.get(e.target);
      if (!ps || !pt || !ds || !dt) continue;
      const dx = ps.x - pt.x;
      const dy = ps.y - pt.y;
      const dist = Math.max(1, Math.hypot(dx, dy));
      const force = (dist * dist) / (k * 1.15);
      const ax = (dx / dist) * force;
      const ay = (dy / dist) * force;
      ds.dx -= ax;
      ds.dy -= ay;
      dt.dx += ax;
      dt.dy += ay;
    }

    // Gentle gravity toward center so disconnected components stay in view
    for (const u of rawNodes) {
      const p = pos.get(u.id)!;
      const d = disp.get(u.id)!;
      d.dx += (centerX - p.x) * 0.08;
      d.dy += (centerY - p.y) * 0.08;
      const dLen = Math.max(1, Math.hypot(d.dx, d.dy));
      const step = Math.min(dLen, temp);
      p.x += (d.dx / dLen) * step;
      p.y += (d.dy / dLen) * step;
    }
    temp = Math.max(4, temp - cool);
  }

  return pos;
}

function buildFlow(
  graph: InvestigationGraph,
  highlightedNodeIds: Set<string>,
  highlightedEdgeIds: Set<string>,
  selectedNodeId: string | null,
  selectedEdgeId: string | null,
  layoutPositions: Map<string, { x: number; y: number }>
): { nodes: Node[]; edges: Edge[] } {
  const nodes: Node[] = graph.nodes.map((n, idx) => {
    const dimmed = highlightedNodeIds.size > 0 && !highlightedNodeIds.has(n.id);
    const pt = layoutPositions.get(n.id) ?? { x: (idx % 5) * 200, y: Math.floor(idx / 5) * 160 };
    return {
      id: n.id,
      type: "entity",
      selected: n.id === selectedNodeId,
      position: pt,
      style: dimmed ? { opacity: 0.24 } : undefined,
      data: {
        label: n.label,
        type: n.type,
        severity: n.max_severity,
        eventCount: n.event_count,
        riskScore: n.risk_score ?? 0,
      },
    };
  });

  const edges: Edge[] = graph.edges.map((e) => {
    const isSelected = e.id === selectedEdgeId;
    const isHighlighted = highlightedEdgeIds.has(e.id);
    const dimmed = highlightedEdgeIds.size > 0 && !isHighlighted;
    const stroke = isSelected ? "#7dd3fc" : isHighlighted ? "#818cf8" : "#64748b";
    return {
      id: e.id,
      type: "default",
      source: e.source,
      target: e.target,
      label: e.relationship_type,
      animated: isHighlighted || isSelected,
      style: {
        stroke,
        strokeWidth: isSelected || isHighlighted ? 2.6 : 1.5,
        opacity: dimmed ? 0.2 : 0.85,
      },
      labelStyle: { fill: isSelected ? "#e0f2fe" : "#cbd5e1", fontSize: 10, fontWeight: 500 },
      labelBgPadding: [6, 3] as [number, number],
      labelBgBorderRadius: 10,
      labelBgStyle: { fill: "#0a0e17", fillOpacity: 0.88, stroke: "#334155" },
      markerEnd: { type: MarkerType.ArrowClosed, color: stroke },
    };
  });

  return { nodes, edges };
}

function formatTs(v?: string | null): string {
  if (!v) return "—";
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? v : d.toLocaleString();
}

export default function AttackGraph({
  investigationId,
  graph,
  onSelectNode,
  onOpenEvent,
}: {
  investigationId?: string;
  graph: InvestigationGraph;
  onSelectNode?: (nodeId: string) => void;
  onOpenEvent?: (eventId: string) => void;
}) {
  const [selectedNode, setSelectedNode] = useState<BackendGraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [entityDetail, setEntityDetail] = useState<EntityDetailOut | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const [attackPaths, setAttackPaths] = useState<AttackPathOut[]>([]);
  const [activePathId, setActivePathId] = useState<string | null>(null);
  const [layoutSalt, setLayoutSalt] = useState(0);

  useEffect(() => {
    setSelectedNode(null);
    setSelectedEdge(null);
    setEntityDetail(null);
    setActivePathId(null);
    if (!investigationId || graph.nodes.length === 0) {
      setAttackPaths([]);
      return;
    }
    apiService
      .getInvestigationGraphPaths(investigationId)
      .then(setAttackPaths)
      .catch(() => setAttackPaths([]));
  }, [investigationId, graph.nodes.length]);

  useEffect(() => {
    if (!selectedNode || !investigationId) {
      setEntityDetail(null);
      return;
    }
    setDetailLoading(true);
    setDetailError(null);
    apiService
      .getInvestigationEntityDetail(investigationId, selectedNode.id)
      .then(setEntityDetail)
      .catch((e: Error) => setDetailError(e.message))
      .finally(() => setDetailLoading(false));
  }, [investigationId, selectedNode]);

  const activePath = useMemo(
    () => attackPaths.find((p) => p.path_id === activePathId) ?? null,
    [attackPaths, activePathId]
  );

  const { highlightedNodeIds, highlightedEdgeIds } = useMemo(() => {
    const nSet = new Set<string>();
    const eSet = new Set<string>();
    if (activePath) {
      activePath.nodes.forEach((n) => nSet.add(n.id));
      activePath.steps.forEach((s) => eSet.add(s.relationship_id));
    }
    return { highlightedNodeIds: nSet, highlightedEdgeIds: eSet };
  }, [activePath]);

  const layoutPositions = useMemo(
    () => computeForceDirectedLayout(graph.nodes, graph.edges, layoutSalt),
    [graph.nodes, graph.edges, layoutSalt]
  );

  const { nodes, edges } = useMemo(
    () =>
      buildFlow(
        graph,
        highlightedNodeIds,
        highlightedEdgeIds,
        selectedNode?.id ?? null,
        selectedEdge?.id ?? null,
        layoutPositions
      ),
    [graph, highlightedNodeIds, highlightedEdgeIds, selectedNode?.id, selectedEdge?.id, layoutPositions]
  );

  const nodeMap = useMemo(() => {
    const m = new Map<string, BackendGraphNode>();
    graph.nodes.forEach((n) => m.set(n.id, n));
    return m;
  }, [graph.nodes]);

  const edgeMap = useMemo(() => {
    const m = new Map<string, GraphEdge>();
    graph.edges.forEach((e) => m.set(e.id, e));
    return m;
  }, [graph.edges]);

  if (graph.nodes.length === 0) {
    return <EmptyState title="No attack graph yet" description="The graph is generated automatically once evidence is ingested." />;
  }

  return (
    <div className="space-y-3">
      {attackPaths.length > 0 && (
        <div className="panel p-3 flex flex-wrap items-center gap-2">
          <span className="flex items-center gap-1.5 text-xs text-slate-400 font-medium">
            <GitBranch size={13} className="text-accent-cyan" /> Attack Paths:
          </span>
          {attackPaths.map((p) => (
            <button
              key={p.path_id}
              onClick={() => setActivePathId((cur) => (cur === p.path_id ? null : p.path_id))}
              className={`text-[11px] px-2.5 py-1 rounded border text-left transition-colors ${
                activePathId === p.path_id
                  ? "border-accent-cyan bg-accent-cyan/10 text-accent-cyan"
                  : "border-base-700 text-slate-400 hover:text-slate-200"
              }`}
              title={p.summary}
            >
              {p.nodes[0]?.name} &rarr; {p.nodes[p.nodes.length - 1]?.name} ({p.steps.length} hops)
            </button>
          ))}
          {activePathId && (
            <button onClick={() => setActivePathId(null)} className="text-[11px] text-slate-500 hover:text-slate-300 ml-auto">
              Clear highlight
            </button>
          )}
        </div>
      )}

      {activePath && (
        <div className="panel p-3 border-accent-cyan/30 text-xs text-slate-300 flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono break-all">{activePath.summary}</span>
          <SeverityBadge severity={activePath.max_severity} />
        </div>
      )}

      {/* Geometric Shape & Color Legend */}
      <div className="panel p-3.5 flex flex-wrap items-center justify-between gap-3 text-[11px]">
        <div className="flex flex-wrap items-center gap-3 text-slate-300">
          <span className="text-slate-400 font-semibold uppercase tracking-wider text-[10px]">Node Shapes:</span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-3 rounded-full bg-indigo-400/80 border border-indigo-300" /> User (Circle)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3.5 h-3 bg-sky-400/80" style={{ clipPath: "polygon(25% 0%, 75% 0%, 100% 50%, 75% 100%, 25% 100%, 0% 50%)" }} /> Host (Hexagon)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-4 h-2.5 rounded-xl bg-violet-400/80" /> Process (Capsule)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-3 bg-amber-400/80" style={{ clipPath: "polygon(0 0, 75% 0, 100% 25%, 100% 100%, 0 100%)" }} /> File (Document)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rotate-45 bg-rose-400/80" /> IP (Diamond)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-3 bg-fuchsia-400/80" style={{ clipPath: "polygon(30% 0%, 70% 0%, 100% 30%, 100% 70%, 70% 100%, 30% 100%, 0% 70%, 0% 30%)" }} /> Domain (Octagon)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3.5 h-2.5 rounded-full bg-cyan-400/80" /> Event/Session
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-slate-400 border-l border-slate-700/50 pl-3">
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full border-2 border-rose-400" /> Critical</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full border-2 border-amber-400" /> High</span>
          <span className="inline-flex items-center gap-1"><span className="w-4 h-0.5 bg-indigo-400" /> Attack Path</span>
          <button
            type="button"
            onClick={() => setLayoutSalt((s) => s + 1)}
            className="btn-secondary py-1 px-2.5 text-[11px]"
            title="Re-compute force-directed positions"
          >
            <RefreshCw size={11} /> Re-arrange Graph
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className={`h-[600px] panel overflow-hidden ${selectedNode || selectedEdge ? "lg:col-span-2" : "lg:col-span-3"}`}>
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            nodesDraggable
            onNodeClick={(_, node) => {
              const found = nodeMap.get(node.id) ?? null;
              setSelectedEdge(null);
              setSelectedNode(found);
              onSelectNode?.(node.id);
            }}
            onEdgeClick={(_, edge) => {
              const found = edgeMap.get(edge.id) ?? null;
              setSelectedNode(null);
              setSelectedEdge(found);
            }}
            fitView
            proOptions={{ hideAttribution: true }}
          >
            <Background color="#1e293b" gap={24} />
            <MiniMap
              nodeColor="#6366f1"
              maskColor="rgba(10, 14, 23, 0.75)"
              className="!bg-base-900/90 !border-slate-700/60 !rounded-xl"
            />
            <Controls className="!bg-base-850 !border-slate-700/60 !rounded-xl [&>button]:!bg-base-850 [&>button]:!border-slate-700/50 [&>button]:!text-slate-300" />
          </ReactFlow>
        </div>

        {selectedNode && (
          <div className="panel p-4 h-[560px] overflow-y-auto space-y-4">
            <div className="flex items-start justify-between gap-2 border-b border-base-700 pb-3">
              <div>
                <p className="text-[11px] uppercase tracking-wide text-slate-500">{selectedNode.type}</p>
                <p className="text-sm font-semibold text-slate-100 break-all mt-0.5">{selectedNode.label}</p>
              </div>
              <button onClick={() => setSelectedNode(null)} className="text-slate-500 hover:text-slate-300">
                <X size={15} />
              </button>
            </div>

            <div className="flex items-center justify-between">
              <SeverityBadge severity={selectedNode.max_severity} />
              <span className="text-xs font-mono text-slate-400 flex items-center gap-1">
                <Shield size={12} className="text-accent-cyan" /> Risk score: {selectedNode.risk_score ?? 0}
              </span>
            </div>

            <dl className="grid grid-cols-1 gap-2 text-xs">
              <div>
                <dt className="text-[11px] text-slate-500">First Seen</dt>
                <dd className="text-slate-300 font-mono">{formatTs(selectedNode.first_seen)}</dd>
              </div>
              <div>
                <dt className="text-[11px] text-slate-500">Last Seen</dt>
                <dd className="text-slate-300 font-mono">{formatTs(selectedNode.last_seen)}</dd>
              </div>
              <div>
                <dt className="text-[11px] text-slate-500">Associated Events</dt>
                <dd className="text-slate-300">{selectedNode.event_count}</dd>
              </div>
              <div>
                <dt className="text-[11px] text-slate-500">Provenance Files</dt>
                <dd className="text-slate-300 font-mono text-[11px] break-all">
                  {(entityDetail?.provenance_files ?? selectedNode.provenance ?? []).join(", ") || "—"}
                </dd>
              </div>
            </dl>

            {detailLoading && <LoadingState label="Loading entity details" />}
            {detailError && (
              <div className="text-xs text-status-critical flex items-center gap-1.5">
                <AlertTriangle size={13} /> {detailError}
              </div>
            )}

            {entityDetail && (
              <>
                <div className="space-y-2">
                  <p className="text-xs uppercase tracking-wide text-slate-500">
                    Related Events ({entityDetail.related_events.length})
                  </p>
                  {entityDetail.related_events.length === 0 ? (
                    <p className="text-xs text-slate-500">No directly linked events.</p>
                  ) : (
                    <div className="space-y-1.5">
                      {entityDetail.related_events.map((ev) => (
                        <div key={ev.id} className="bg-base-900 border border-base-700 rounded p-2.5 text-xs space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <SeverityBadge severity={ev.severity} />
                            <span className="text-[11px] text-slate-500 font-mono">{formatTs(ev.timestamp)}</span>
                          </div>
                          <p className="text-slate-200 font-mono">{ev.event_type || "event"} {ev.process_name ? `· ${ev.process_name}` : ""}</p>
                          {ev.command_line && (
                            <p className="text-[11px] text-slate-400 font-mono truncate" title={ev.command_line}>
                              {ev.command_line}
                            </p>
                          )}
                          {onOpenEvent && (
                            <button
                              onClick={() => onOpenEvent(ev.id)}
                              className="inline-flex items-center gap-1 text-[11px] text-accent-cyan hover:underline pt-0.5"
                            >
                              <ExternalLink size={11} /> Inspect Event
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {entityDetail.relationships.length > 0 && (
                  <div className="space-y-1.5">
                    <p className="text-xs uppercase tracking-wide text-slate-500">
                      Connected Relationships ({entityDetail.relationships.length})
                    </p>
                    {entityDetail.relationships.map((r) => (
                      <div key={r.id} className="text-[11px] bg-base-900 border border-base-700 rounded px-2.5 py-1.5 font-mono text-slate-300">
                        {r.source_entity_name} <span className="text-accent-cyan">-[{r.relationship_type}]-&gt;</span> {r.target_entity_name}
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {selectedEdge && !selectedNode && (
          <div className="panel p-4 h-[560px] overflow-y-auto space-y-4">
            <div className="flex items-start justify-between gap-2 border-b border-base-700 pb-3">
              <div>
                <p className="text-[11px] uppercase tracking-wide text-slate-500">Relationship Edge</p>
                <p className="text-sm font-semibold text-accent-cyan font-mono mt-0.5">{selectedEdge.relationship_type}</p>
              </div>
              <button onClick={() => setSelectedEdge(null)} className="text-slate-500 hover:text-slate-300">
                <X size={15} />
              </button>
            </div>

            <div className="bg-base-900 border border-base-700 rounded p-3 text-xs font-mono space-y-1">
              <p className="text-slate-400">
                Source: <span className="text-slate-200">{nodeMap.get(selectedEdge.source)?.label ?? selectedEdge.source}</span>
              </p>
              <p className="text-slate-400">
                Target: <span className="text-slate-200">{nodeMap.get(selectedEdge.target)?.label ?? selectedEdge.target}</span>
              </p>
            </div>

            <dl className="space-y-2.5 text-xs">
              <div>
                <dt className="text-[11px] text-slate-500 flex items-center gap-1">
                  <Clock size={11} /> Timestamp
                </dt>
                <dd className="text-slate-300 font-mono mt-0.5">{formatTs(selectedEdge.timestamp)}</dd>
              </div>
              <div>
                <dt className="text-[11px] text-slate-500">Confidence</dt>
                <dd className="text-slate-300 font-mono mt-0.5">
                  {((selectedEdge.confidence ?? 1.0) * 100).toFixed(0)}% ({(selectedEdge.confidence ?? 1.0).toFixed(2)})
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-slate-500">Provenance Source</dt>
                <dd className="text-slate-300 font-mono mt-0.5 break-all">{selectedEdge.provenance_source || "deterministic_extractor"}</dd>
              </div>
              <div>
                <dt className="text-[11px] text-slate-500">Source Event ID</dt>
                <dd className="text-slate-300 font-mono mt-0.5 break-all">{selectedEdge.event_id ?? "—"}</dd>
              </div>
            </dl>

            {selectedEdge.event_id && onOpenEvent && (
              <button
                onClick={() => onOpenEvent(selectedEdge.event_id as string)}
                className="w-full flex items-center justify-center gap-1.5 text-xs px-3 py-2 rounded border border-accent-cyan/40 text-accent-cyan hover:bg-accent-cyan/10"
              >
                <ExternalLink size={13} /> Open Source Event
              </button>
            )}
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between text-[11px] text-slate-500 px-1">
        <span>Click any node to inspect entity details, risk, and related events. Click any edge to inspect relationship provenance.</span>
        {graph.backend && <span className="font-mono">graph backend: {graph.backend}</span>}
      </div>
    </div>
  );
}
