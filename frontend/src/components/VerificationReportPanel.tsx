import { CheckCircle2, Download, FileText, Play, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import * as apiService from "../services/api";
import type { ForensicReportOut, VerificationClaimOut, VerifyResponse } from "../types";
import ErrorState from "./ErrorState";
import LoadingState from "./LoadingState";
import VerificationStatusBadge from "./VerificationStatusBadge";

interface Props {
  investigationId: string;
  caseId: string;
  onOpenEvent: (eventId: string) => void;
}

export default function VerificationReportPanel({ investigationId, caseId, onOpenEvent }: Props) {
  const [claims, setClaims] = useState<VerificationClaimOut[]>([]);
  const [lastVerify, setLastVerify] = useState<VerifyResponse | null>(null);
  const [report, setReport] = useState<ForensicReportOut | null>(null);
  const [selectedClaim, setSelectedClaim] = useState<VerificationClaimOut | null>(null);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [loadingReport, setLoadingReport] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError(null);
    apiService
      .listInvestigationVerification(investigationId)
      .then((rows) => {
        setClaims(rows);
        if (rows.length > 0 && !selectedClaim) setSelectedClaim(rows[0]);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(load, [investigationId]);

  const handleRunVerify = async () => {
    setVerifying(true);
    setError(null);
    try {
      const res = await apiService.verifyInvestigation(investigationId);
      setLastVerify(res);
      setClaims(res.claims);
      if (res.claims.length > 0) setSelectedClaim(res.claims[0]);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Verification failed");
    } finally {
      setVerifying(false);
    }
  };

  const handleLoadReport = async () => {
    setLoadingReport(true);
    setError(null);
    try {
      const rep = await apiService.getInvestigationReport(investigationId);
      setReport(rep);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load forensic report");
    } finally {
      setLoadingReport(false);
    }
  };

  if (loading) return <LoadingState label="Loading formal verification results" />;

  return (
    <div className="space-y-5">
      <div className="panel p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-sm font-medium text-slate-100 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-accent-cyan" />
            Z3 Formal Rule Verification &amp; Forensic Triage
          </p>
          <p className="text-xs text-slate-400 mt-0.5">
            Reduces unsupported claims by verifying extracted AI claims against evidence existence, SHA-256 provenance, graph relationships, and symbolic rules.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={handleRunVerify}
            disabled={verifying}
            className="inline-flex items-center gap-1.5 bg-accent-cyan/90 hover:bg-accent-cyan text-base-950 font-medium text-xs px-3.5 py-2 rounded disabled:opacity-60"
          >
            <Play className="w-3.5 h-3.5" />
            {verifying ? "Running Z3 Solver..." : "Run Formal Verification"}
          </button>
          <button
            onClick={handleLoadReport}
            disabled={loadingReport}
            className="inline-flex items-center gap-1.5 border border-base-700 hover:border-accent-cyan/60 text-slate-200 text-xs px-3 py-2 rounded"
          >
            <FileText className="w-3.5 h-3.5 text-accent-cyan" />
            {loadingReport ? "Building Report..." : "Preview 13-Section Report"}
          </button>
          <button
            onClick={() => apiService.downloadInvestigationReportPdf(investigationId, caseId)}
            className="inline-flex items-center gap-1.5 border border-sky-400/40 bg-sky-500/10 hover:bg-sky-500/20 text-sky-300 text-xs px-3.5 py-2 rounded-full font-medium"
          >
            <Download className="w-3.5 h-3.5" />
            Export PDF
          </button>
          <button
            onClick={() => apiService.downloadInvestigationReportMarkdown(investigationId, caseId)}
            className="inline-flex items-center gap-1.5 border border-base-700 hover:border-accent-cyan/60 text-slate-200 text-xs px-3 py-2 rounded"
          >
            <Download className="w-3.5 h-3.5 text-accent-cyan" />
            Export Markdown
          </button>
        </div>
      </div>

      {error && <ErrorState message={error} onRetry={load} />}

      {lastVerify && (
        <div className="panel p-3 text-xs text-sky-300 border-sky-400/40 bg-sky-500/5 flex flex-wrap gap-4 items-center">
          <span className="flex items-center gap-1.5 font-medium">
            <CheckCircle2 className="w-4 h-4" />
            Verified {lastVerify.claims_count} claims across {lastVerify.findings_count} findings
          </span>
          <span>Max Forensic Triage Risk Score: <strong className="font-mono">{lastVerify.max_triage_risk_score}/100</strong></span>
          {Object.entries(lastVerify.status_counts).map(([k, v]) => (
            <span key={k} className="text-slate-400">
              {k}: <strong className="text-slate-200">{v}</strong>
            </span>
          ))}
        </div>
      )}

      {claims.length === 0 ? (
        <div className="panel p-6 text-center text-xs text-slate-400">
          No verification claims persisted yet. First run the Investigation AI agents, then click &ldquo;Run Formal Verification&rdquo;.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="panel p-3 space-y-2 max-h-[640px] overflow-y-auto">
            <p className="text-xs uppercase tracking-wide text-slate-500 px-1">
              Verified Claims ({claims.length})
            </p>
            {claims.map((c) => (
              <button
                key={c.id}
                onClick={() => setSelectedClaim(c)}
                className={`w-full text-left p-3 rounded border transition-colors ${
                  selectedClaim?.id === c.id
                    ? "border-accent-cyan bg-accent-cyan/10"
                    : "border-base-700 hover:border-base-600 bg-base-900/50"
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <VerificationStatusBadge status={c.verification_status} />
                  <span className="text-[11px] font-mono text-slate-400">
                    Risk {c.triage_risk_score}/100
                  </span>
                </div>
                <p className="text-xs text-slate-100 font-medium line-clamp-2">{c.claim_text}</p>
                <div className="flex items-center justify-between text-[11px] text-slate-500 mt-1.5 font-mono">
                  <span>{c.rule_id}</span>
                  <span>{c.source_agent}</span>
                </div>
              </button>
            ))}
          </div>

          <div className="lg:col-span-2 space-y-4">
            {selectedClaim && (
              <>
                <div className="panel p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <VerificationStatusBadge status={selectedClaim.verification_status} showRawStatus />
                    <div className="text-xs font-mono text-slate-400">
                      Rule: <span className="text-accent-cyan">{selectedClaim.rule_id}</span> · Confidence:{" "}
                      <span className="text-slate-200">{selectedClaim.confidence.toFixed(2)}</span> · Triage Score:{" "}
                      <span className="text-sky-300 font-semibold">{selectedClaim.triage_risk_score}/100</span>
                    </div>
                  </div>
                  <p className="text-sm font-medium text-slate-100">{selectedClaim.claim_text}</p>
                  <div className="grid grid-cols-3 gap-2 text-xs bg-base-950/60 border border-base-800 rounded p-2.5">
                    <div><span className="text-slate-500">Subject:</span> <span className="font-mono text-slate-200">{selectedClaim.subject}</span></div>
                    <div><span className="text-slate-500">Predicate:</span> <span className="font-mono text-accent-cyan">{selectedClaim.predicate}</span></div>
                    <div><span className="text-slate-500">Object:</span> <span className="font-mono text-slate-200">{selectedClaim.object}</span></div>
                  </div>

                  {selectedClaim.contradictions.length > 0 && (
                    <div className="border border-red-500/40 bg-red-500/10 rounded p-2.5 text-xs text-red-300 space-y-1">
                      <p className="font-medium uppercase tracking-wide text-[11px]">Contradictions Detected</p>
                      {selectedClaim.contradictions.map((ct, idx) => (
                        <p key={idx}>• {ct}</p>
                      ))}
                    </div>
                  )}

                  <div className="bg-base-950/60 border border-base-800 rounded p-3 text-xs space-y-1.5">
                    <p className="text-[11px] uppercase tracking-wide text-slate-500">
                      Z3 Symbolic Solver Trace ({selectedClaim.z3_result.solver_status || "checked"})
                    </p>
                    {selectedClaim.z3_result.formula && (
                      <p className="font-mono text-[11px] text-sky-300">{selectedClaim.z3_result.formula}</p>
                    )}
                    <div className="flex flex-wrap gap-2 pt-1">
                      {(selectedClaim.z3_result.satisfied_conditions || []).map((cond) => (
                        <span key={cond} className="px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-400/30 text-[11px] font-mono">
                          + {cond}
                        </span>
                      ))}
                      {(selectedClaim.z3_result.missing_conditions || []).map((cond) => (
                        <span key={cond} className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 text-[11px] font-mono">
                          - missing: {cond}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="panel p-4 space-y-3">
                  <p className="text-xs uppercase tracking-wide text-slate-500">
                    Grounded Explainability (6 Structured Questions)
                  </p>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                    <div className="bg-base-950/50 border border-base-800 rounded p-3">
                      <p className="text-slate-500 mb-1 font-medium">1. WHAT happened?</p>
                      <p className="text-slate-200">{selectedClaim.explanation?.what_happened || "—"}</p>
                    </div>
                    <div className="bg-base-950/50 border border-base-800 rounded p-3">
                      <p className="text-slate-500 mb-1 font-medium">2. WHY does the system believe this?</p>
                      <p className="text-slate-200">{selectedClaim.explanation?.why_believed || "—"}</p>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <p className="text-xs text-slate-400 font-medium">
                      3. Evidence Provenance Chain (Click an Event ID to inspect Raw Event)
                    </p>
                    <div className="flex flex-wrap gap-2">
                      {selectedClaim.evidence_ids.map((eid) => (
                        <button
                          key={eid}
                          onClick={() => onOpenEvent(eid)}
                          className="text-[11px] font-mono px-2.5 py-1 rounded bg-accent-cyan/15 text-accent-cyan border border-accent-cyan/30 hover:bg-accent-cyan/25"
                        >
                          Event: {eid.slice(0, 12)}…
                        </button>
                      ))}
                    </div>
                    {selectedClaim.evidence_chain.length > 0 && (
                      <div className="border border-base-800 rounded divide-y divide-base-800/80 text-xs mt-2">
                        {selectedClaim.evidence_chain.slice(0, 8).map((step, i) => (
                          <div key={i} className="px-3 py-2 flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono text-[11px] text-sky-300">{step.claim_id}</span>
                            <span className="text-slate-300 flex-1 truncate">
                              {step.host || "—"} · {step.process || "—"} · {step.source_file || "—"}
                              {step.evidence_sha256 ? ` (sha256:${step.evidence_sha256.slice(0, 8)}…)` : ""}
                            </span>
                            {step.event_id && (
                              <button
                                onClick={() => onOpenEvent(step.event_id)}
                                className="text-[11px] font-mono text-accent-cyan hover:underline"
                              >
                                Inspect Raw Event
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {(selectedClaim.explanation?.uncertainties || []).length > 0 && (
                    <div className="text-xs bg-amber-500/10 border border-amber-500/30 rounded p-3 text-amber-200">
                      <p className="font-medium mb-1">6. What remains uncertain?</p>
                      {(selectedClaim.explanation.uncertainties || []).map((u, i) => (
                        <p key={i}>• {u}</p>
                      ))}
                    </div>
                  )}

                  <div className="text-[11px] text-slate-500 bg-base-950/40 border border-base-800 rounded p-2.5">
                    <span className="font-medium text-slate-300">Forensic Triage Risk Score Breakdown: </span>
                    {JSON.stringify(selectedClaim.triage_breakdown)}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {report && (
        <div className="panel p-4 space-y-3">
          <div className="flex items-center justify-between">
            <p className="text-sm font-medium text-slate-100">
              Structured Forensic Report (13 Sections)
            </p>
            <span className="text-xs font-mono text-sky-300">
              Forensic Triage Risk Score: {report.risk_assessment.forensic_triage_risk_score}/100
            </span>
          </div>
          <p className="text-xs text-slate-400">
            {String(report.investigation_summary.research_integrity_note || report.risk_assessment.note)}
          </p>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            <div className="bg-base-950/60 border border-base-800 rounded p-2.5">
              <span className="text-slate-500 block">Timeline Events</span>
              <span className="font-mono text-slate-100">{report.attack_timeline.length}</span>
            </div>
            <div className="bg-base-950/60 border border-base-800 rounded p-2.5">
              <span className="text-slate-500 block">Attack Paths</span>
              <span className="font-mono text-slate-100">{report.attack_path.length}</span>
            </div>
            <div className="bg-base-950/60 border border-base-800 rounded p-2.5">
              <span className="text-slate-500 block">MITRE Techniques</span>
              <span className="font-mono text-slate-100">{report.mitre_mapping.length}</span>
            </div>
            <div className="bg-base-950/60 border border-base-800 rounded p-2.5">
              <span className="text-slate-500 block">Evidence Files</span>
              <span className="font-mono text-slate-100">{report.evidence_table.length}</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
