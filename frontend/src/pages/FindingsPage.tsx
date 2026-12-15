import { ChevronDown, ChevronRight, ExternalLink, FolderKanban, Swords } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import * as apiService from "../services/api";
import EmptyState from "../components/EmptyState";
import ErrorState from "../components/ErrorState";
import EventDetailPanel from "../components/EventDetailPanel";
import LoadingState from "../components/LoadingState";
import PageHeader from "../components/PageHeader";
import SeverityBadge from "../components/SeverityBadge";
import VerificationStatusBadge from "../components/VerificationStatusBadge";
import type { AnalystDisposition, ClaimType, FindingOut, FindingStatus, Investigation } from "../types";

export default function FindingsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [findings, setFindings] = useState<FindingOut[]>([]);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [selectedInvId, setSelectedInvId] = useState<string>(searchParams.get("investigation_id") || "");
  const [statusFilter, setStatusFilter] = useState<"" | FindingStatus>("");
  const [claimFilter, setClaimFilter] = useState<"" | ClaimType>("");
  const [collapsedCases, setCollapsedCases] = useState<Record<string, boolean>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<{ invId: string; evId: string } | null>(null);
  const [notesDraft, setNotesDraft] = useState<Record<string, string>>({});
  const [savingId, setSavingId] = useState<string | null>(null);

  const load = useCallback(() => {
    setLoading(true);
    setError(null);
    Promise.all([
      apiService.listAllFindings({
        status: statusFilter || undefined,
        claim_type: claimFilter || undefined,
      }),
      apiService.listInvestigations(),
    ])
      .then(([f, invs]) => {
        setFindings(f);
        setInvestigations(invs);
      })
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  }, [statusFilter, claimFilter]);

  useEffect(load, [load]);

  const handleSelectInv = (invId: string) => {
    setSelectedInvId(invId);
    if (invId) {
      setSearchParams({ investigation_id: invId });
    } else {
      setSearchParams({});
    }
  };

  const handleReview = async (finding: FindingOut, disposition: AnalystDisposition) => {
    setSavingId(finding.id);
    try {
      const updated = await apiService.reviewFinding(finding.id, {
        analyst_disposition: disposition,
        analyst_notes: notesDraft[finding.id] ?? finding.analyst_notes ?? null,
      });
      setFindings((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to save finding disposition");
    } finally {
      setSavingId(null);
    }
  };

  const invById = useMemo(() => {
    const map = new Map<string, Investigation>();
    investigations.forEach((inv) => map.set(inv.id, inv));
    return map;
  }, [investigations]);

  const caseCounts = useMemo(() => {
    const counts = new Map<string, number>();
    findings.forEach((f) => counts.set(f.investigation_id, (counts.get(f.investigation_id) ?? 0) + 1));
    return counts;
  }, [findings]);

  const groupedByCase = useMemo(() => {
    const groups = new Map<string, FindingOut[]>();
    findings
      .filter((f) => !selectedInvId || f.investigation_id === selectedInvId)
      .forEach((f) => {
        const list = groups.get(f.investigation_id) ?? [];
        list.push(f);
        groups.set(f.investigation_id, list);
      });
    return Array.from(groups.entries());
  }, [findings, selectedInvId]);

  const filteredTotal = groupedByCase.reduce((acc, [, list]) => acc + list.length, 0);

  return (
    <div className="space-y-5">
      <PageHeader
        title="Findings by Investigation"
        description="Evidence-backed observations, behavioral hypotheses, and formally verifiable findings organized separately per investigation case"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={claimFilter}
              onChange={(e) => setClaimFilter(e.target.value as "" | ClaimType)}
              className="input-curvy"
            >
              <option value="">All Claim Types</option>
              <option value="FINDING">FINDING</option>
              <option value="HYPOTHESIS">HYPOTHESIS</option>
              <option value="OBSERVATION">OBSERVATION</option>
            </select>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as "" | FindingStatus)}
              className="input-curvy"
            >
              <option value="">All Statuses</option>
              <option value="SUPPORTED">SUPPORTED</option>
              <option value="HYPOTHESIS">HYPOTHESIS</option>
              <option value="REQUIRES_REVIEW">REQUIRES_REVIEW</option>
            </select>
          </div>
        }
      />

      {/* Per-case separation filter pills */}
      {investigations.length > 0 && (
        <div className="panel p-3.5 flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 text-xs text-slate-400 font-medium mr-1">
            <FolderKanban size={14} className="text-sky-300" /> Case Filter:
          </span>
          <button
            onClick={() => handleSelectInv("")}
            className={`px-3 py-1 rounded-full text-xs transition-all border ${
              !selectedInvId
                ? "bg-indigo-500/20 border-sky-400/45 text-sky-300 font-semibold"
                : "bg-base-950/60 border-slate-700/60 text-slate-400 hover:text-slate-100"
            }`}
          >
            All Cases ({findings.length})
          </button>
          {investigations.map((inv) => {
            const cnt = caseCounts.get(inv.id) ?? 0;
            const active = selectedInvId === inv.id;
            return (
              <button
                key={inv.id}
                onClick={() => handleSelectInv(active ? "" : inv.id)}
                className={`px-3 py-1 rounded-full text-xs font-mono transition-all border ${
                  active
                    ? "bg-indigo-500/20 border-sky-400/45 text-sky-300 font-semibold"
                    : "bg-base-950/60 border-slate-700/60 text-slate-400 hover:text-slate-100"
                }`}
              >
                {inv.case_id} ({cnt})
              </button>
            );
          })}
        </div>
      )}

      {loading ? (
        <LoadingState label="Loading findings by investigation" />
      ) : error ? (
        <ErrorState message={error} onRetry={load} />
      ) : filteredTotal === 0 ? (
        <EmptyState
          title="No findings match this case or filter"
          description="Open an investigation and run Investigation AI to generate evidence-backed findings."
        />
      ) : (
        <div className="space-y-5">
          {groupedByCase.map(([invId, caseFindings]) => {
            const inv = invById.get(invId);
            const isCollapsed = !!collapsedCases[invId];
            return (
              <section key={invId} className="panel overflow-hidden border border-slate-700/50">
                <div
                  onClick={() => setCollapsedCases((prev) => ({ ...prev, [invId]: !prev[invId] }))}
                  className="px-5 py-3.5 bg-base-950/65 border-b border-slate-700/50 flex flex-wrap items-center justify-between gap-3 cursor-pointer hover:bg-base-900/70 transition-colors"
                >
                  <div className="flex items-center gap-2.5">
                    {isCollapsed ? <ChevronRight size={15} className="text-slate-400" /> : <ChevronDown size={15} className="text-sky-300" />}
                    <span className="text-xs font-mono px-2.5 py-0.5 rounded-full bg-indigo-500/15 border border-indigo-400/30 text-sky-300">
                      {inv?.case_id ?? invId.slice(0, 8)}
                    </span>
                    <h2 className="text-sm font-semibold text-slate-100">
                      {inv?.case_name ?? "Investigation"}
                    </h2>
                    {inv?.host && (
                      <span className="text-[11px] font-mono text-slate-400">Host: {inv.host}</span>
                    )}
                  </div>
                  <div className="flex items-center gap-3 text-xs" onClick={(e) => e.stopPropagation()}>
                    <span className="font-mono text-slate-400">{caseFindings.length} finding(s)</span>
                    <Link
                      to={`/investigations/${invId}?tab=verification`}
                      className="text-sky-300 hover:underline font-medium"
                    >
                      Verify Case
                    </Link>
                    <Link
                      to={`/investigations/${invId}?tab=ai`}
                      className="text-slate-400 hover:text-sky-300 font-mono"
                    >
                      Open Case &rarr;
                    </Link>
                  </div>
                </div>

                {!isCollapsed && (
                  <div className="p-4 space-y-3">
                    {caseFindings.map((f) => (
                      <div key={f.id} className="bg-base-950/65 border border-slate-700/50 rounded-2xl p-4 space-y-2.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={f.severity} />
                          <span className="text-[10px] font-mono px-2.5 py-0.5 rounded-full border border-indigo-400/30 bg-indigo-500/10 text-sky-300">
                            {f.claim_type}
                          </span>
                          <span className="text-[10px] font-mono px-2.5 py-0.5 rounded-full border border-slate-700 text-slate-300">
                            {f.status}
                          </span>
                          {f.verification_status && <VerificationStatusBadge status={f.verification_status} />}
                          {typeof f.triage_risk_score === "number" && f.triage_risk_score > 0 && (
                            <span className="text-[10px] font-mono px-2.5 py-0.5 rounded-full border border-sky-400/30 bg-sky-500/10 text-sky-300">
                              Risk {f.triage_risk_score}/100
                            </span>
                          )}
                          {f.source_agents.length > 0 && (
                            <span className="ml-auto text-[11px] font-mono text-slate-400">
                              Agents: {f.source_agents.join(" + ")}
                            </span>
                          )}
                        </div>

                        <h3 className="text-sm font-semibold text-slate-100">{f.title}</h3>
                        <p className="text-xs text-slate-300 leading-relaxed">{f.description}</p>

                        {f.mitre_techniques.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Swords size={12} className="text-sky-300" />
                            {f.mitre_techniques.map((m) => (
                              <span key={m.technique_id} className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-base-900 border border-slate-700/60 text-slate-300">
                                {m.technique_id} &middot; {m.technique_name}
                              </span>
                            ))}
                          </div>
                        )}

                        <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-800 text-[11px]">
                          <span className="text-slate-500">Evidence ({f.evidence_ids.length}):</span>
                          {f.evidence_ids.slice(0, 12).map((eid) => (
                            <button
                              key={eid}
                              onClick={() => setSelectedEvent({ invId: f.investigation_id, evId: eid })}
                              className="inline-flex items-center gap-1 font-mono px-2 py-0.5 rounded-full bg-base-900 border border-slate-700 text-sky-300 hover:border-sky-400/60"
                            >
                              <ExternalLink size={10} /> {eid.slice(0, 8)}…
                            </button>
                          ))}
                        </div>

                        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-xs">
                          <div className="flex items-center gap-2 flex-1 min-w-[220px]">
                            <span className="text-[11px] font-mono text-slate-400">
                              Disposition: <strong className="text-sky-300">{f.analyst_disposition || "UNREVIEWED"}</strong>
                            </span>
                            <input
                              value={notesDraft[f.id] ?? f.analyst_notes ?? ""}
                              onChange={(e) => setNotesDraft((prev) => ({ ...prev, [f.id]: e.target.value }))}
                              placeholder="Analyst note / rationale..."
                              className="input-curvy flex-1 py-1"
                            />
                          </div>
                          <div className="flex gap-1.5">
                            <button
                              disabled={savingId === f.id}
                              onClick={() => handleReview(f, "APPROVED")}
                              className="px-3 py-1 rounded-full text-[11px] border border-sky-400/40 bg-sky-500/15 text-sky-300 hover:bg-sky-500/25 disabled:opacity-50"
                            >
                              Approve
                            </button>
                            <button
                              disabled={savingId === f.id}
                              onClick={() => handleReview(f, "NEEDS_MORE_EVIDENCE")}
                              className="px-3 py-1 rounded-full text-[11px] border border-amber-500/40 bg-amber-500/15 text-amber-300 hover:bg-amber-500/25 disabled:opacity-50"
                            >
                              Needs Evidence
                            </button>
                            <button
                              disabled={savingId === f.id}
                              onClick={() => handleReview(f, "REJECTED")}
                              className="px-3 py-1 rounded-full text-[11px] border border-rose-500/40 bg-rose-500/15 text-rose-300 hover:bg-rose-500/25 disabled:opacity-50"
                            >
                              Reject
                            </button>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            );
          })}
        </div>
      )}

      {selectedEvent && (
        <EventDetailPanel
          investigationId={selectedEvent.invId}
          eventId={selectedEvent.evId}
          onClose={() => setSelectedEvent(null)}
        />
      )}
    </div>
  );
}
