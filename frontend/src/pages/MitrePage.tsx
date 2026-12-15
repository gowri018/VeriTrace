import { ExternalLink, Swords } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import * as apiService from "../services/api";
import EmptyState from "../components/EmptyState";
import ErrorState from "../components/ErrorState";
import EventDetailPanel from "../components/EventDetailPanel";
import LoadingState from "../components/LoadingState";
import PageHeader from "../components/PageHeader";
import type { MitreTechniqueMappingOut } from "../types";

export default function MitrePage() {
  const [mappings, setMappings] = useState<MitreTechniqueMappingOut[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<{ invId: string; evId: string } | null>(null);
  const [savingKey, setSavingKey] = useState<string | null>(null);

  const handleMitreReview = async (m: MitreTechniqueMappingOut, analystStatus: "confirmed" | "rejected" | "candidate") => {
    const key = `${m.investigation_id}-${m.technique_id}`;
    setSavingKey(key);
    try {
      const updated = await apiService.reviewMitreMapping(m.investigation_id, {
        technique_id: m.technique_id,
        analyst_status: analystStatus,
      });
      setMappings((prev) =>
        prev.map((x) =>
          x.investigation_id === updated.investigation_id && x.technique_id === updated.technique_id ? updated : x
        )
      );
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to update MITRE status");
    } finally {
      setSavingKey(null);
    }
  };

  const load = useCallback(() => {
    setLoading(true);
    setError(null);
    apiService
      .listMitreMappings()
      .then(setMappings)
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  useEffect(load, [load]);

  return (
    <div className="space-y-4">
      <PageHeader
        title="MITRE ATT&CK"
        description="Evidence-supported ATT&CK technique mappings produced by the MITRE ATT&CK Agent"
      />

      {loading ? (
        <LoadingState label="Loading MITRE mappings" />
      ) : error ? (
        <ErrorState message={error} onRetry={load} />
      ) : mappings.length === 0 ? (
        <EmptyState
          title="No MITRE ATT&CK mappings yet"
          description="Run Investigation AI on an investigation to map observed forensic behaviors to MITRE ATT&CK techniques."
        />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {mappings.map((m) => (
            <div key={`${m.investigation_id}-${m.technique_id}`} className="panel p-4 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-mono text-accent-cyan">
                  <Swords size={13} /> {m.technique_id}
                </span>
                <div className="flex items-center gap-1.5">
                  <span
                    className={`text-[10px] font-mono px-2 py-0.5 rounded border uppercase ${
                      m.analyst_status === "confirmed"
                        ? "bg-sky-500/15 border-sky-400/40 text-sky-300"
                        : m.analyst_status === "rejected"
                        ? "bg-red-500/15 border-red-500/40 text-red-300"
                        : "bg-amber-500/15 border-amber-500/40 text-amber-300"
                    }`}
                  >
                    {m.analyst_status || "candidate"}
                  </span>
                  <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-base-900 border border-base-700 text-slate-300">
                    {m.tactic}
                  </span>
                </div>
              </div>
              <h3 className="text-sm font-semibold text-slate-100">{m.technique_name}</h3>
              <p className="text-xs text-slate-300">{m.reason}</p>
              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-base-700 text-[11px]">
                <div className="flex flex-wrap items-center gap-1.5">
                  {m.supporting_evidence_ids.map((eid) => (
                    <button
                      key={eid}
                      onClick={() => setSelectedEvent({ invId: m.investigation_id, evId: eid })}
                      className="inline-flex items-center gap-1 font-mono px-1.5 py-0.5 rounded bg-base-900 border border-base-700 text-accent-cyan hover:border-accent-blue"
                    >
                      <ExternalLink size={10} /> {eid.slice(0, 8)}…
                    </button>
                  ))}
                </div>
                <div className="flex items-center gap-2">
                  <button
                    disabled={savingKey === `${m.investigation_id}-${m.technique_id}`}
                    onClick={() => handleMitreReview(m, "confirmed")}
                    className="px-2 py-0.5 rounded border border-sky-400/40 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20 disabled:opacity-50"
                  >
                    Confirm
                  </button>
                  <button
                    disabled={savingKey === `${m.investigation_id}-${m.technique_id}`}
                    onClick={() => handleMitreReview(m, "rejected")}
                    className="px-2 py-0.5 rounded border border-red-500/40 bg-red-500/10 text-red-300 hover:bg-red-500/20 disabled:opacity-50"
                  >
                    Reject
                  </button>
                  <Link to={`/investigations/${m.investigation_id}?tab=ai`} className="text-slate-400 hover:text-accent-cyan font-mono">
                    conf {(m.confidence * 100).toFixed(0)}%
                  </Link>
                </div>
              </div>
            </div>
          ))}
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
