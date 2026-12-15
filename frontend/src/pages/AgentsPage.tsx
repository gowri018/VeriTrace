import {
  Activity,
  AlertTriangle,
  Bot,
  Clock,
  Cpu,
  ExternalLink,
  GitBranch,
  Search,
  ShieldAlert,
  Swords,
  Wrench,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import * as apiService from "../services/api";
import EmptyState from "../components/EmptyState";
import ErrorState from "../components/ErrorState";
import LoadingState from "../components/LoadingState";
import PageHeader from "../components/PageHeader";
import type { AgentRunDetailOut, AgentRunSummaryOut, AgentTraceOut, LLMStatusOut } from "../types";

const AGENT_META: Record<string, { label: string; role: string; icon: typeof Search; accent: string }> = {
  evidence_agent: {
    label: "Evidence Agent",
    role: "Scopes GraphRAG & telemetry to the question",
    icon: Search,
    accent: "text-sky-300 border-sky-400/35 bg-sky-500/10",
  },
  timeline_agent: {
    label: "Timeline Agent",
    role: "Orders chronology, clusters & attack sequences",
    icon: Clock,
    accent: "text-indigo-300 border-indigo-400/35 bg-indigo-500/10",
  },
  threat_agent: {
    label: "Threat Analysis Agent",
    role: "Correlates sequences into behavioral hypotheses",
    icon: ShieldAlert,
    accent: "text-amber-300 border-amber-400/35 bg-amber-500/10",
  },
  graph_agent: {
    label: "Graph Investigation Agent",
    role: "Finds bridge entities, lateral pivots & attack paths",
    icon: GitBranch,
    accent: "text-violet-300 border-violet-400/35 bg-violet-500/10",
  },
  mitre_agent: {
    label: "MITRE ATT&CK Agent",
    role: "Maps evidenced techniques & tactics only",
    icon: Swords,
    accent: "text-rose-300 border-rose-400/35 bg-rose-500/10",
  },
};

function summarizeContribution(trace: AgentTraceOut, detail: AgentRunDetailOut): string[] {
  const out = trace.output_payload as Record<string, unknown>;
  const citedCount = detail.findings.filter((f) => f.source_agents.includes(trace.agent_name)).length;
  const bullets: string[] = [];

  if (trace.status === "skipped") {
    bullets.push("Skipped cleanly because Evidence Agent found insufficient matching evidence for the query.");
    return bullets;
  }

  if (trace.agent_name === "evidence_agent") {
    const scope = String(out.query_scope || "");
    const obs = (out.observations as string[] | undefined) || [];
    if (scope) bullets.push(`Query Scope: ${scope}`);
    if (obs[0]) bullets.push(obs[0]);
  } else if (trace.agent_name === "timeline_agent") {
    const clusters = (out.clusters as unknown[] | undefined) || [];
    const seqs = (out.suspicious_sequences as { description?: string }[] | undefined) || [];
    const gaps = (out.gaps as { description?: string }[] | undefined) || [];
    bullets.push(`Organized ${trace.retrieved_evidence_ids.length} scoped event(s) into ${clusters.length} temporal cluster(s).`);
    seqs.slice(0, 2).forEach((s) => s.description && bullets.push(`Sequence fed to Threat Agent: ${s.description}`));
    if (gaps.length > 0 && gaps[0].description) bullets.push(`Timeline Gap Flagged: ${gaps[0].description}`);
  } else if (trace.agent_name === "threat_agent") {
    const hyps = (out.hypotheses as { title?: string; severity?: string }[] | undefined) || [];
    if (hyps.length === 0) {
      bullets.push("Zero malicious hypotheses generated (consistent with benign/insufficient query evidence).");
    } else {
      bullets.push(`Synthesized ${hyps.length} evidence-backed hypothesis/hypotheses: ${hyps.map((h) => h.title).join("; ")}.`);
    }
  } else if (trace.agent_name === "graph_agent") {
    const paths = (out.paths as unknown[] | undefined) || [];
    const bridge = (out.bridge_entities as { entity_type?: string; name?: string; degree?: number }[] | undefined) || [];
    const lateral = (out.lateral_movement_paths as { description?: string }[] | undefined) || [];
    bullets.push(`Evaluated ${paths.length} query-scoped causal attack path(s).`);
    if (bridge.length > 0) {
      bullets.push(
        `Top pivot entities: ${bridge.slice(0, 3).map((b) => `${b.entity_type}:${b.name} (${b.degree} edges)`).join(", ")}.`
      );
    }
    lateral.slice(0, 2).forEach((l) => l.description && bullets.push(`Lateral Pivot: ${l.description}`));
  } else if (trace.agent_name === "mitre_agent") {
    const maps = (out.mitre_mappings as { technique_id?: string; technique_name?: string }[] | undefined) || [];
    if (maps.length === 0) {
      bullets.push("Assigned 0 ATT&CK techniques (strictly abstained without behavioral evidence).");
    } else {
      bullets.push(`Mapped ${maps.length} ATT&CK technique(s): ${maps.map((m) => `${m.technique_id} (${m.technique_name})`).join(", ")}.`);
    }
  }

  bullets.push(`Directly contributed to ${citedCount} of ${detail.findings.length} final conclusion record(s).`);
  return bullets;
}

export default function AgentsPage() {
  const [status, setStatus] = useState<LLMStatusOut | null>(null);
  const [runs, setRuns] = useState<AgentRunSummaryOut[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [runDetail, setRunDetail] = useState<AgentRunDetailOut | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError(null);
    Promise.all([apiService.getAgentsStatus(), apiService.listAllAgentRuns()])
      .then(([st, r]) => {
        setStatus(st);
        setRuns(r);
        if (r.length > 0 && !selectedRunId) {
          setSelectedRunId(r[0].id);
        }
      })
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  };
  useEffect(load, []);

  useEffect(() => {
    const target = runs.find((r) => r.id === selectedRunId);
    if (!target) {
      setRunDetail(null);
      return;
    }
    setDetailLoading(true);
    apiService
      .getInvestigationAgentRunDetail(target.investigation_id, target.id)
      .then(setRunDetail)
      .catch(() => setRunDetail(null))
      .finally(() => setDetailLoading(false));
  }, [selectedRunId, runs]);

  if (loading) return <LoadingState label="Loading multi-agent contribution analytics" />;
  if (error) return <ErrorState message={error} onRetry={load} />;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Multi-Agent Contribution & Orchestration"
        description="Inspect how each specialized agent contributes scope, chronology, graph pivots, threat hypotheses, and MITRE mappings to the final conclusion"
      />

      {status && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="panel p-4 space-y-2">
            <div className="flex items-center gap-2 text-xs uppercase tracking-wider text-slate-400 font-medium">
              <Cpu size={14} className="text-sky-300" /> Execution Engine
            </div>
            <p className="text-sm font-semibold text-slate-100">
              {status.is_deterministic ? "Deterministic Evidence Synthesis Mode" : `${status.provider} (${status.model})`}
            </p>
            <p className="text-xs text-slate-400">
              {status.is_deterministic
                ? "Deterministic analytical synthesis without fabricated LLM text."
                : "External LLM configured via environment variables."}
            </p>
          </div>

          <div className="panel p-4 space-y-2">
            <div className="flex items-center gap-2 text-xs uppercase tracking-wider text-slate-400 font-medium">
              <Bot size={14} className="text-sky-300" /> Collaborative Pipeline ({status.agents.length})
            </div>
            <div className="flex flex-wrap gap-1.5">
              {status.agents.map((a) => (
                <span key={a} className="text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-base-950/70 border border-slate-700/60 text-slate-200">
                  {a}
                </span>
              ))}
            </div>
          </div>

          <div className="panel p-4 space-y-2">
            <div className="flex items-center gap-2 text-xs uppercase tracking-wider text-slate-400 font-medium">
              <Wrench size={14} className="text-sky-300" /> Audited Agent Tools ({status.allowed_tools.length})
            </div>
            <div className="flex flex-wrap gap-1.5">
              {status.allowed_tools.map((t) => (
                <span key={t} className="text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-base-950/70 border border-slate-700/60 text-sky-300">
                  {t}()
                </span>
              ))}
            </div>
          </div>
        </div>
      )}

      {runs.length === 0 ? (
        <div className="panel p-6">
          <EmptyState
            title="No orchestration runs yet"
            description="Open an investigation and ask a question inside the Investigation AI tab to inspect live agent contributions."
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {/* Left: Run selector */}
          <div className="panel p-4 space-y-2.5 max-h-[720px] overflow-y-auto">
            <p className="text-xs uppercase tracking-wider text-slate-400 font-semibold px-1">
              Investigation Queries ({runs.length})
            </p>
            {runs.map((r) => {
              const active = r.id === selectedRunId;
              return (
                <button
                  key={r.id}
                  onClick={() => setSelectedRunId(r.id)}
                  className={`w-full text-left p-3.5 rounded-2xl border transition-all ${
                    active
                      ? "border-sky-400/50 bg-indigo-500/15 shadow-sm"
                      : "border-slate-700/50 bg-base-950/50 hover:border-slate-600"
                  }`}
                >
                  <p className="text-xs font-medium text-slate-100 line-clamp-2">{r.query}</p>
                  <div className="flex items-center justify-between text-[11px] text-slate-400 font-mono mt-2">
                    <span>{r.status}</span>
                    <span>{String(r.research_metrics?.findings_generated ?? 0)} findings</span>
                  </div>
                  <p className="text-[10px] text-slate-500 font-mono mt-1">
                    {new Date(r.started_at).toLocaleString()}
                  </p>
                </button>
              );
            })}
          </div>

          {/* Right: Live 5-Agent Contribution Matrix for selected run */}
          <div className="lg:col-span-2 space-y-4">
            {detailLoading && <LoadingState label="Loading agent contribution trace" />}

            {!detailLoading && runDetail && (
              <>
                <div className="panel p-5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="text-[11px] uppercase tracking-wider text-sky-300 font-semibold">
                        Run Synthesis &rarr; Conclusion Contribution
                      </p>
                      <h3 className="text-sm font-semibold text-slate-50 mt-0.5">{runDetail.query}</h3>
                    </div>
                    <Link
                      to={`/investigations/${runDetail.investigation_id}?tab=ai`}
                      className="btn-secondary"
                    >
                      <ExternalLink size={12} /> Open in Case
                    </Link>
                  </div>

                  <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 text-xs">
                    <div className="rounded-xl bg-base-950/60 border border-slate-700/50 p-2.5">
                      <span className="text-slate-400 block text-[11px]">Conclusion Findings</span>
                      <span className="font-mono text-base font-bold text-slate-100">{runDetail.findings.length}</span>
                    </div>
                    <div className="rounded-xl bg-base-950/60 border border-slate-700/50 p-2.5">
                      <span className="text-slate-400 block text-[11px]">Tool Invocations</span>
                      <span className="font-mono text-base font-bold text-sky-300">
                        {String(runDetail.research_metrics?.total_tool_calls ?? 0)}
                      </span>
                    </div>
                    <div className="rounded-xl bg-base-950/60 border border-slate-700/50 p-2.5">
                      <span className="text-slate-400 block text-[11px]">Evidence Grounded</span>
                      <span className="font-mono text-base font-bold text-slate-100">
                        {String((runDetail.research_metrics?.retrieval_quality as Record<string, unknown> | undefined)?.unique_evidence_ids_count ?? 0)} events
                      </span>
                    </div>
                    <div className="rounded-xl bg-base-950/60 border border-slate-700/50 p-2.5">
                      <span className="text-slate-400 block text-[11px]">Pipeline Time</span>
                      <span className="font-mono text-base font-bold text-slate-100">
                        {String(runDetail.research_metrics?.execution_time_ms ?? 0)} ms
                      </span>
                    </div>
                  </div>
                </div>

                {/* 5-Agent Contribution Cards */}
                <div className="space-y-3">
                  {runDetail.traces.map((tr) => {
                    const meta = AGENT_META[tr.agent_name] ?? {
                      label: tr.agent_name,
                      role: "Specialized Agent",
                      icon: Activity,
                      accent: "text-slate-300 border-slate-600/50 bg-slate-700/20",
                    };
                    const Icon = meta.icon;
                    const bullets = summarizeContribution(tr, runDetail);
                    const findingsCited = runDetail.findings.filter((f) => f.source_agents.includes(tr.agent_name)).length;
                    const sharePct = runDetail.findings.length > 0 ? Math.round((findingsCited / runDetail.findings.length) * 100) : 0;

                    return (
                      <div key={tr.id} className="panel p-4 space-y-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2.5">
                            <div className={`w-8 h-8 rounded-xl border flex items-center justify-center ${meta.accent}`}>
                              <Icon size={15} />
                            </div>
                            <div>
                              <p className="text-xs font-semibold text-slate-100">{meta.label}</p>
                              <p className="text-[11px] text-slate-400">{meta.role}</p>
                            </div>
                          </div>
                          <div className="flex items-center gap-3 text-[11px] font-mono text-slate-400">
                            <span>{tr.tools_used.length} tools</span>
                            <span>{tr.retrieved_evidence_ids.length} ev</span>
                            <span>{tr.duration_ms} ms</span>
                            <span className="px-2.5 py-0.5 rounded-full bg-indigo-500/15 border border-indigo-400/30 text-sky-300">
                              {sharePct}% conclusion impact
                            </span>
                          </div>
                        </div>

                        <div className="h-1.5 w-full rounded-full bg-base-950 overflow-hidden">
                          <div
                            className="h-full rounded-full bg-gradient-to-r from-indigo-500 to-sky-400 transition-all"
                            style={{ width: `${Math.max(tr.status === "skipped" ? 0 : 8, sharePct)}%` }}
                          />
                        </div>

                        <ul className="space-y-1 text-xs text-slate-300 pl-1">
                          {bullets.map((b, idx) => (
                            <li key={idx} className="flex items-start gap-2">
                              <span className="text-sky-300 mt-0.5">&bull;</span>
                              <span>{b}</span>
                            </li>
                          ))}
                        </ul>

                        {tr.errors.length > 0 && (
                          <div className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-xl p-2 flex items-center gap-1.5">
                            <AlertTriangle size={12} /> {tr.errors.join("; ")}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
