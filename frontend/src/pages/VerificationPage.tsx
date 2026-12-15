import { Play, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import * as apiService from "../services/api";
import ErrorState from "../components/ErrorState";
import LoadingState from "../components/LoadingState";
import PageHeader from "../components/PageHeader";
import VerificationStatusBadge from "../components/VerificationStatusBadge";
import type { Investigation, VerificationClaimOut } from "../types";

const STATUS_FILTERS = [
  "",
  "SUPPORTED",
  "PARTIALLY_SUPPORTED",
  "UNSUPPORTED",
  "CONTRADICTED",
  "INSUFFICIENT_EVIDENCE",
];

export default function VerificationPage() {
  const [claims, setClaims] = useState<VerificationClaimOut[]>([]);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [selectedInvId, setSelectedInvId] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError(null);
    Promise.all([
      apiService.listAllVerificationClaims({
        investigation_id: selectedInvId || undefined,
        status: statusFilter || undefined,
      }),
      apiService.listInvestigations(),
    ])
      .then(([c, invs]) => {
        setClaims(c);
        setInvestigations(invs);
        if (!selectedInvId && invs.length > 0) setSelectedInvId(invs[0].id);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(load, [statusFilter]);

  const handleRunVerify = async () => {
    if (!selectedInvId) return;
    setRunning(true);
    setError(null);
    try {
      await apiService.verifyInvestigation(selectedInvId);
      const updated = await apiService.listAllVerificationClaims({
        status: statusFilter || undefined,
      });
      setClaims(updated);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Verification run failed");
    } finally {
      setRunning(false);
    }
  };

  const caseName = (invId: string) =>
    investigations.find((i) => i.id === invId)?.case_id || invId.slice(0, 8);

  return (
    <div>
      <PageHeader
        title="Formal Verification"
        description="Z3 symbolic rule evaluation, provenance chains, contradiction checks, and grounded explainability"
      />

      <div className="panel p-4 mb-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <select
            value={selectedInvId}
            onChange={(e) => setSelectedInvId(e.target.value)}
            className="bg-base-950 border border-base-700 rounded px-3 py-1.5 text-xs text-slate-200"
          >
            {investigations.map((inv) => (
              <option key={inv.id} value={inv.id}>
                {inv.case_id} — {inv.case_name}
              </option>
            ))}
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="bg-base-950 border border-base-700 rounded px-3 py-1.5 text-xs text-slate-200"
          >
            {STATUS_FILTERS.map((s) => (
              <option key={s || "all"} value={s}>
                {s ? `Status: ${s}` : "All Verification States"}
              </option>
            ))}
          </select>
        </div>

        <button
          onClick={handleRunVerify}
          disabled={!selectedInvId || running}
          className="inline-flex items-center gap-1.5 bg-accent-cyan/90 hover:bg-accent-cyan text-base-950 font-medium text-xs px-3.5 py-2 rounded disabled:opacity-50"
        >
          <Play className="w-3.5 h-3.5" />
          {running ? "Verifying with Z3..." : "Verify Selected Case"}
        </button>
      </div>

      {error && <ErrorState message={error} onRetry={load} />}
      {loading && <LoadingState label="Loading verified claims" />}

      {!loading && claims.length === 0 && (
        <div className="panel p-8 text-center text-xs text-slate-400">
          No verification claims found. Run Investigation AI on a case, then click &ldquo;Verify Selected Case&rdquo;.
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {claims.map((c) => (
          <div key={c.id} className="panel p-4 space-y-3 border border-base-700">
            <div className="flex items-center justify-between gap-2">
              <VerificationStatusBadge status={c.verification_status} showRawStatus />
              <Link
                to={`/investigations/${c.investigation_id}?tab=verification`}
                className="text-xs font-mono text-accent-cyan hover:underline"
              >
                {caseName(c.investigation_id)} →
              </Link>
            </div>

            <div>
              <p className="text-[11px] uppercase tracking-wide text-slate-500 mb-0.5">Claim</p>
              <p className="text-sm font-medium text-slate-100">{c.claim_text}</p>
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs bg-base-950/60 border border-base-800 rounded p-2.5">
              <div>
                <span className="text-slate-500">Rule: </span>
                <span className="font-mono text-sky-300">{c.rule_id}</span>
              </div>
              <div>
                <span className="text-slate-500">Source Agent: </span>
                <span className="font-mono text-slate-200">{c.source_agent}</span>
              </div>
              <div>
                <span className="text-slate-500">Confidence: </span>
                <span className="font-mono text-slate-200">{c.confidence.toFixed(2)}</span>
              </div>
              <div>
                <span className="text-slate-500">Forensic Triage Risk: </span>
                <span className="font-mono text-sky-300">{c.triage_risk_score}/100</span>
              </div>
            </div>

            <div className="text-xs">
              <span className="text-slate-500">Evidence ({c.evidence_ids.length}): </span>
              <span className="font-mono text-slate-300">
                {c.evidence_ids.length > 0 ? c.evidence_ids.map((id) => id.slice(0, 8)).join(", ") : "None"}
              </span>
            </div>

            {c.contradictions.length > 0 && (
              <div className="text-xs text-red-300 bg-red-500/10 border border-red-500/30 rounded p-2">
                <ShieldCheck className="w-3.5 h-3.5 inline mr-1" />
                Contradiction: {c.contradictions.join("; ")}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
