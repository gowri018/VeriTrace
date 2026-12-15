import { Download, FlaskConical, Play } from "lucide-react";
import { useEffect, useState } from "react";
import * as apiService from "../services/api";
import ErrorState from "../components/ErrorState";
import LoadingState from "../components/LoadingState";
import PageHeader from "../components/PageHeader";
import type { ExperimentRunOut, Investigation } from "../types";

export default function EvaluationPage() {
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [experiments, setExperiments] = useState<ExperimentRunOut[]>([]);
  const [selectedInvId, setSelectedInvId] = useState("");
  const [query, setQuery] = useState("How did HOST-01 become compromised?");
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError(null);
    Promise.all([apiService.listInvestigations(), apiService.listExperiments()])
      .then(([invs, exps]) => {
        setInvestigations(invs);
        setExperiments(exps);
        if (!selectedInvId && invs.length > 0) setSelectedInvId(invs[0].id);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  const handleRun = async () => {
    if (!selectedInvId || !query.trim()) return;
    setRunning(true);
    setError(null);
    try {
      const created = await apiService.runInvestigationEvaluation(selectedInvId, {
        query: query.trim(),
      });
      setExperiments((prev) => [...created, ...prev]);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Evaluation failed");
    } finally {
      setRunning(false);
    }
  };

  const fmtPct = (v: unknown) => (typeof v === "number" ? `${(v * 100).toFixed(1)}%` : "—");
  const fmtNum = (v: unknown) => (typeof v === "number" ? v.toFixed(3) : "—");

  return (
    <div>
      <PageHeader
        title="Research Evaluation"
        description="Run unfabricated 5-baseline experiments (Rule Triage, Vector RAG, GraphRAG, Multi-Agent GraphRAG, Multi-Agent GraphRAG + Verification)"
      />

      <div className="panel p-4 mb-5 space-y-3">
        <div className="flex items-center gap-2 text-xs text-slate-300 font-medium">
          <FlaskConical className="w-4 h-4 text-accent-cyan" />
          Execute Baseline Comparison
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <select
            value={selectedInvId}
            onChange={(e) => setSelectedInvId(e.target.value)}
            className="bg-base-950 border border-base-700 rounded px-3 py-2 text-xs text-slate-200"
          >
            {investigations.map((inv) => (
              <option key={inv.id} value={inv.id}>
                {inv.case_id} — {inv.case_name}
              </option>
            ))}
          </select>
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Evaluation query..."
            className="md:col-span-2 bg-base-950 border border-base-700 rounded px-3 py-2 text-xs text-slate-200"
          />
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={handleRun}
            disabled={!selectedInvId || running}
            className="inline-flex items-center gap-1.5 bg-accent-cyan/90 hover:bg-accent-cyan text-base-950 font-medium text-xs px-3.5 py-2 rounded disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            {running ? "Running 5 Baselines..." : "Run 5-Baseline Comparison"}
          </button>
          <button
            onClick={() => apiService.downloadExperimentsCsv()}
            className="inline-flex items-center gap-1.5 border border-base-700 hover:border-accent-cyan/60 text-slate-200 text-xs px-3 py-2 rounded"
          >
            <Download className="w-3.5 h-3.5 text-accent-cyan" />
            Export Results CSV
          </button>
        </div>
      </div>

      {error && <ErrorState message={error} onRetry={load} />}
      {loading && <LoadingState label="Loading experiment runs" />}

      {!loading && experiments.length === 0 ? (
        <div className="panel p-8 text-center text-xs text-slate-400">
          No recorded experiments yet. Select an investigation and run a baseline comparison to measure real metrics.
        </div>
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-base-700 text-slate-400">
                <th className="py-2.5 px-3">Batch</th>
                <th className="py-2.5 px-3">Method</th>
                <th className="py-2.5 px-3">Retrieved</th>
                <th className="py-2.5 px-3">Claims (Sup / Unsup)</th>
                <th className="py-2.5 px-3">Precision / Recall / F1</th>
                <th className="py-2.5 px-3">Verif Rate</th>
                <th className="py-2.5 px-3">Unsup Rate</th>
                <th className="py-2.5 px-3">Coverage</th>
                <th className="py-2.5 px-3">Trace / Explain</th>
                <th className="py-2.5 px-3">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-base-800/80">
              {experiments.map((r) => {
                const det = r.metrics.detection || {};
                const ver = r.metrics.verification || {};
                const exp = r.metrics.explainability || {};
                return (
                  <tr key={r.id} className="hover:bg-base-900/50">
                    <td className="py-2.5 px-3 font-mono text-slate-400">{r.experiment_id}</td>
                    <td className="py-2.5 px-3 font-mono text-sky-300">{r.method}</td>
                    <td className="py-2.5 px-3 font-mono">{r.retrieved_evidence.length}</td>
                    <td className="py-2.5 px-3 font-mono">
                      {r.generated_claims} ({r.verified_claims} / {r.unsupported_claims})
                    </td>
                    <td className="py-2.5 px-3 font-mono">
                      {fmtNum(det.precision)} / {fmtNum(det.recall)} / {fmtNum(det.f1)}
                    </td>
                    <td className="py-2.5 px-3 font-mono">{fmtPct(ver.verification_rate)}</td>
                    <td className="py-2.5 px-3 font-mono">{fmtPct(ver.unsupported_claim_rate)}</td>
                    <td className="py-2.5 px-3 font-mono">{fmtPct(ver.evidence_coverage)}</td>
                    <td className="py-2.5 px-3 font-mono">
                      {fmtPct(exp.evidence_traceability)} / {fmtPct(exp.explanation_completeness)}
                    </td>
                    <td className="py-2.5 px-3 font-mono">{r.execution_time_ms} ms</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
