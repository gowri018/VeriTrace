import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Cpu,
  ExternalLink,
  Loader2,
  Play,
  ShieldAlert,
  SkipForward,
  Swords,
  Wrench,
} from "lucide-react";
import { useEffect, useState } from "react";
import * as apiService from "../services/api";
import type {
  AgentRunDetailOut,
  AgentRunSummaryOut,
  AgentTraceOut,
  ClaimType,
  FindingOut,
  FindingStatus,
} from "../types";
import EmptyState from "./EmptyState";
import SeverityBadge from "./SeverityBadge";

const PIPELINE_STEPS = [
  { key: "evidence_agent", label: "Evidence Agent" },
  { key: "timeline_agent", label: "Timeline Agent" },
  { key: "threat_agent", label: "Threat Agent" },
  { key: "graph_agent", label: "Graph Agent" },
  { key: "mitre_agent", label: "MITRE Agent" },
] as const;

const CLAIM_STYLE: Record<ClaimType, string> = {
  OBSERVATION: "bg-accent-blue/10 text-accent-cyan border-accent-blue/30",
  HYPOTHESIS: "bg-status-suspicious/10 text-status-suspicious border-status-suspicious/30",
  FINDING: "bg-status-safe/10 text-status-safe border-status-safe/30",
};

const STATUS_STYLE: Record<FindingStatus, string> = {
  SUPPORTED: "bg-status-safe/15 text-status-safe border-status-safe/30",
  HYPOTHESIS: "bg-status-suspicious/15 text-status-suspicious border-status-suspicious/30",
  REQUIRES_REVIEW: "bg-amber-500/15 text-amber-300 border-amber-500/30",
};

function formatTs(v?: string | null): string {
  if (!v) return "—";
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? v : d.toLocaleString();
}

function TraceCard({ trace, onOpenEvent }: { trace: AgentTraceOut; onOpenEvent?: (id: string) => void }) {
  const [open, setOpen] = useState(false);

  return (
    <div className="bg-base-900 border border-base-700 rounded-lg overflow-hidden">
      <button
        onClick={() => setOpen((v) => !v)}
        className="w-full px-3.5 py-2.5 flex items-center justify-between gap-2 text-left hover:bg-base-800/40"
      >
        <div className="flex items-center gap-2.5 min-w-0">
          {open ? <ChevronDown size={14} className="text-slate-400" /> : <ChevronRight size={14} className="text-slate-400" />}
          {trace.status === "completed" ? (
            <CheckCircle2 size={14} className="text-accent-cyan shrink-0" />
          ) : trace.status === "skipped" ? (
            <SkipForward size={14} className="text-slate-500 shrink-0" />
          ) : (
            <AlertTriangle size={14} className="text-status-critical shrink-0" />
          )}
          <span className="text-xs font-mono text-slate-200">{trace.agent_name}</span>
          <span className="text-[11px] text-slate-500 uppercase">{trace.status}</span>
        </div>
        <div className="flex items-center gap-3 text-[11px] font-mono text-slate-400">
          <span>{trace.tools_used.length} tool(s)</span>
          <span>{trace.retrieved_evidence_ids.length} evidence</span>
          <span>{trace.duration_ms} ms</span>
        </div>
      </button>

      {open && (
        <div className="px-4 py-3 border-t border-base-700 space-y-3 text-xs">
          <div className="grid grid-cols-2 gap-2 text-[11px] text-slate-400 font-mono">
            <div>Start: {formatTs(trace.start_time)}</div>
            <div>End: {formatTs(trace.end_time)}</div>
          </div>

          {trace.tools_used.length > 0 && (
            <div className="space-y-1.5">
              <p className="text-[11px] uppercase tracking-wide text-slate-500 flex items-center gap-1">
                <Wrench size={11} /> Tool Calls
              </p>
              {trace.tools_used.map((tc, i) => (
                <div key={i} className="bg-base-950 border border-base-700 rounded p-2 font-mono text-[11px] text-slate-300 space-y-0.5">
                  <div className="flex items-center justify-between">
                    <span className="text-accent-cyan">{tc.tool_name}()</span>
                    <span className="text-slate-500">
                      {tc.result_count} results &middot; {tc.duration_ms} ms
                    </span>
                  </div>
                  <p className="text-slate-500 break-all">args: {JSON.stringify(tc.arguments)}</p>
                  {tc.error && <p className="text-status-critical">error: {tc.error}</p>}
                </div>
              ))}
            </div>
          )}

          {trace.retrieved_evidence_ids.length > 0 && (
            <div className="space-y-1">
              <p className="text-[11px] uppercase tracking-wide text-slate-500">Retrieved Evidence IDs</p>
              <div className="flex flex-wrap gap-1.5">
                {trace.retrieved_evidence_ids.map((eid) =>
                  onOpenEvent ? (
                    <button
                      key={eid}
                      onClick={() => onOpenEvent(eid)}
                      className="inline-flex items-center gap-1 text-[11px] font-mono px-2 py-0.5 rounded bg-base-850 border border-base-700 text-accent-cyan hover:border-accent-blue"
                    >
                      <ExternalLink size={10} /> {eid.slice(0, 8)}…
                    </button>
                  ) : (
                    <span key={eid} className="text-[11px] font-mono px-2 py-0.5 rounded bg-base-850 border border-base-700 text-slate-400">
                      {eid}
                    </span>
                  )
                )}
              </div>
            </div>
          )}

          {trace.errors.length > 0 && (
            <div className="text-xs text-status-critical bg-status-critical/10 border border-status-critical/25 rounded p-2">
              {trace.errors.join("; ")}
            </div>
          )}

          <div>
            <p className="text-[11px] uppercase tracking-wide text-slate-500 mb-1">Agent Output</p>
            <pre className="bg-base-950 border border-base-700 rounded p-2.5 text-[11px] text-slate-300 font-mono max-h-48 overflow-auto whitespace-pre-wrap break-words">
              {JSON.stringify(trace.output_payload, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}

export default function InvestigationAIPanel({
  investigationId,
  defaultHost,
  onOpenEvent,
}: {
  investigationId: string;
  defaultHost?: string | null;
  onOpenEvent?: (eventId: string) => void;
}) {
  const [query, setQuery] = useState(defaultHost ? `What happened on ${defaultHost}?` : "What happened in this investigation?");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeRun, setActiveRun] = useState<AgentRunDetailOut | null>(null);
  const [recentRuns, setRecentRuns] = useState<AgentRunSummaryOut[]>([]);

  useEffect(() => {
    apiService
      .listInvestigationAgentRuns(investigationId)
      .then((runs) => {
        setRecentRuns(runs);
        if (runs.length > 0) {
          apiService.getInvestigationAgentRunDetail(investigationId, runs[0].id).then(setActiveRun).catch(() => {});
        }
      })
      .catch(() => {});
  }, [investigationId]);

  async function handleRun(e: React.FormEvent) {
    e.preventDefault();
    if (!query.trim()) return;
    setRunning(true);
    setError(null);
    try {
      const res = await apiService.runInvestigationAgents(investigationId, query.trim());
      setActiveRun(res);
      apiService.listInvestigationAgentRuns(investigationId).then(setRecentRuns).catch(() => {});
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setRunning(false);
    }
  }

  function loadRun(runId: string) {
    setError(null);
    apiService
      .getInvestigationAgentRunDetail(investigationId, runId)
      .then(setActiveRun)
      .catch((err: Error) => setError(err.message));
  }

  const traceByAgent = new Map<string, AgentTraceOut>();
  activeRun?.traces.forEach((t) => traceByAgent.set(t.agent_name, t));

  return (
    <div className="space-y-5">
      {/* Run Form */}
      <form onSubmit={handleRun} className="panel p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Bot size={16} className="text-accent-cyan" />
            <h3 className="text-sm font-semibold text-slate-100">Multi-Agent Forensic Investigation</h3>
          </div>
          {activeRun && (
            <span className="inline-flex items-center gap-1.5 text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-base-900 border border-base-700 text-slate-300">
              <Cpu size={11} className="text-accent-cyan" />
              {activeRun.llm_mode === "deterministic"
                ? "Deterministic Development Mode"
                : `${activeRun.llm_provider} (${activeRun.llm_model})`}
            </span>
          )}
        </div>

        <div className="flex gap-2">
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            maxLength={2000}
            placeholder="e.g. What happened on HOST-01?"
            className="flex-1 bg-base-900 border border-base-700 rounded-lg px-3.5 py-2 text-sm text-slate-200 focus:outline-none focus:border-accent-blue"
          />
          <button
            type="submit"
            disabled={running || !query.trim()}
            className="inline-flex items-center gap-1.5 text-xs font-medium px-4 py-2 rounded-lg bg-accent-blue hover:bg-accent-cyan text-base-950 transition-colors disabled:opacity-40"
          >
            {running ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}
            {running ? "Investigating..." : "Run Agents"}
          </button>
        </div>

        {recentRuns.length > 1 && (
          <div className="flex flex-wrap items-center gap-2 pt-1 text-[11px] text-slate-500">
            <span>Previous runs:</span>
            {recentRuns.slice(0, 5).map((r) => (
              <button
                key={r.id}
                type="button"
                onClick={() => loadRun(r.id)}
                className={`px-2 py-0.5 rounded border font-mono ${
                  activeRun?.id === r.id
                    ? "border-accent-cyan text-accent-cyan bg-accent-blue/10"
                    : "border-base-700 text-slate-400 hover:text-slate-200"
                }`}
              >
                {new Date(r.started_at).toLocaleTimeString()} ({r.status})
              </button>
            ))}
          </div>
        )}
      </form>

      {error && (
        <div className="text-xs text-status-critical bg-status-critical/10 border border-status-critical/25 rounded-lg px-3.5 py-2.5">
          {error}
        </div>
      )}

      {/* Progress Pipeline */}
      {(running || activeRun) && (
        <div className="panel p-4 space-y-3">
          <p className="text-xs uppercase tracking-wide text-slate-400">Investigation Progress Pipeline</p>
          <div className="grid grid-cols-2 md:grid-cols-6 gap-2">
            {PIPELINE_STEPS.map((step) => {
              const tr = traceByAgent.get(step.key);
              const stateLabel = running ? "running" : tr?.status ?? "pending";
              return (
                <div
                  key={step.key}
                  className={`rounded-2xl border p-3 text-xs space-y-1.5 transition-all ${
                    stateLabel === "completed"
                      ? "border-sky-400/35 bg-indigo-500/10"
                      : stateLabel === "failed"
                      ? "border-rose-400/40 bg-rose-500/10"
                      : "border-slate-700/60 bg-base-950/60"
                  }`}
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="font-semibold text-slate-100 truncate">{step.label}</span>
                    {running ? (
                      <Loader2 size={12} className="animate-spin text-sky-300 shrink-0" />
                    ) : stateLabel === "completed" ? (
                      <CheckCircle2 size={12} className="text-sky-300 shrink-0" />
                    ) : stateLabel === "skipped" ? (
                      <SkipForward size={12} className="text-slate-500 shrink-0" />
                    ) : null}
                  </div>
                  <p className="text-[10px] font-mono text-slate-400">
                    {tr
                      ? `${tr.retrieved_evidence_ids.length} ev · ${tr.tools_used.length} tools · ${tr.duration_ms}ms`
                      : running
                      ? "executing"
                      : "pending"}
                  </p>
                  {tr && activeRun && (
                    <p className="text-[10px] text-sky-300/90 font-mono">
                      {activeRun.findings.filter((f) => f.source_agents.includes(step.key)).length} finding(s) backed
                    </p>
                  )}
                </div>
              );
            })}

            <div
              className={`rounded-lg border p-2.5 text-xs space-y-1 ${
                activeRun && activeRun.findings.length > 0
                  ? "border-accent-cyan/50 bg-accent-blue/15"
                  : "border-base-700 bg-base-900"
              }`}
            >
              <div className="flex items-center justify-between gap-1">
                <span className="font-medium text-slate-200">Findings</span>
                <ShieldAlert size={12} className="text-accent-cyan shrink-0" />
              </div>
              <p className="text-[10px] font-mono text-slate-400">
                {activeRun ? `${activeRun.findings.length} generated` : "pending"}
              </p>
            </div>
          </div>
        </div>
      )}

      {!running && !activeRun && (
        <div className="panel">
          <EmptyState
            title="No multi-agent investigation run yet"
            description='Enter a question such as "What happened on HOST-01?" and click Run Agents to orchestrate Evidence, Timeline, Threat, Graph, and MITRE ATT&CK analysis.'
          />
        </div>
      )}

      {activeRun && (
        <>
          {activeRun.status === "insufficient_evidence" && (
            <div className="panel p-4 border-status-suspicious/30 text-xs text-status-suspicious">
              Insufficient evidence found in this investigation. Downstream speculative agents were safely skipped without fabricating findings.
            </div>
          )}

          {/* Evidence-Backed Findings */}
          <div className="panel p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs uppercase tracking-wider text-slate-300 font-semibold">
                Query-Scoped Findings ({activeRun.findings.length})
              </p>
              <span className="text-[11px] font-mono px-3 py-1 rounded-full bg-indigo-500/10 border border-indigo-400/30 text-sky-300">
                {String((activeRun.state_snapshot as Record<string, unknown>)?.query_scope_reason || "5-Agent Controlled Pipeline")}
              </span>
            </div>

            {activeRun.findings.length === 0 ? (
              <p className="text-xs text-slate-400">No findings generated for this query scope.</p>
            ) : (
              <div className="space-y-3">
                {activeRun.findings.map((f: FindingOut) => (
                  <div key={f.id} className="bg-base-950/60 border border-slate-700/50 rounded-2xl p-4 space-y-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${CLAIM_STYLE[f.claim_type]}`}>
                        {f.claim_type}
                      </span>
                      <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${STATUS_STYLE[f.status]}`}>
                        {f.status}
                      </span>
                      <span className="ml-auto text-[11px] font-mono text-slate-400">
                        conf {(f.confidence * 100).toFixed(0)}%
                      </span>
                    </div>

                    <h4 className="text-sm font-semibold text-slate-100">{f.title}</h4>
                    <p className="text-xs text-slate-300 leading-relaxed">{f.description}</p>

                    {f.mitre_techniques.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Swords size={12} className="text-accent-cyan" />
                        {f.mitre_techniques.map((m) => (
                          <span
                            key={m.technique_id}
                            className="text-[11px] font-mono px-2 py-0.5 rounded bg-base-850 border border-base-700 text-slate-200"
                            title={m.technique_name}
                          >
                            {m.technique_id} · {m.technique_name}
                          </span>
                        ))}
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-base-700 text-[11px]">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-slate-500">Evidence:</span>
                        {f.evidence_ids.map((eid) =>
                          onOpenEvent ? (
                            <button
                              key={eid}
                              onClick={() => onOpenEvent(eid)}
                              className="inline-flex items-center gap-1 font-mono px-1.5 py-0.5 rounded bg-base-850 border border-base-700 text-accent-cyan hover:border-accent-blue"
                            >
                              <ExternalLink size={10} /> {eid.slice(0, 8)}…
                            </button>
                          ) : (
                            <span key={eid} className="font-mono text-slate-400">{eid.slice(0, 8)}…</span>
                          )
                        )}
                      </div>
                      <span className="text-slate-500 font-mono">
                        agents: {f.source_agents.join(", ")}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Agent Execution Trace & Research Metrics */}
          <div className="panel p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs uppercase tracking-wide text-slate-400 flex items-center gap-1.5">
                <Clock size={13} className="text-accent-cyan" /> Agent Execution Trace ({activeRun.traces.length})
              </p>
              {activeRun.research_metrics && (
                <div className="flex flex-wrap gap-3 text-[11px] font-mono text-slate-400">
                  <span>total_time: {String(activeRun.research_metrics.execution_time_ms ?? 0)}ms</span>
                  <span>tool_calls: {String(activeRun.research_metrics.total_tool_calls ?? 0)}</span>
                  <span>unsupported_claims: {String(activeRun.research_metrics.unsupported_claims ?? 0)}</span>
                </div>
              )}
            </div>
            <div className="space-y-2">
              {activeRun.traces.map((tr) => (
                <TraceCard key={tr.id} trace={tr} onOpenEvent={onOpenEvent} />
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
