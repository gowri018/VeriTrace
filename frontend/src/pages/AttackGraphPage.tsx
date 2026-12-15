import { ExternalLink } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import * as apiService from "../services/api";
import AttackGraph from "../components/AttackGraph";
import EmptyState from "../components/EmptyState";
import ErrorState from "../components/ErrorState";
import EventDetailPanel from "../components/EventDetailPanel";
import LoadingState from "../components/LoadingState";
import PageHeader from "../components/PageHeader";
import type { Investigation, InvestigationGraph } from "../types";

export default function AttackGraphPage() {
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [graph, setGraph] = useState<InvestigationGraph | null>(null);
  const [graphLoading, setGraphLoading] = useState(false);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  const load = () => {
    setLoading(true);
    setError(null);
    apiService
      .listInvestigations()
      .then((rows) => {
        setInvestigations(rows);
        if (rows.length > 0 && !selectedId) {
          setSelectedId(rows[0].id);
        }
      })
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  };
  useEffect(load, []);

  useEffect(() => {
    if (!selectedId) {
      setGraph(null);
      return;
    }
    setGraphLoading(true);
    apiService
      .getInvestigationGraph(selectedId)
      .then(setGraph)
      .catch(() => setGraph(null))
      .finally(() => setGraphLoading(false));
  }, [selectedId]);

  if (loading) return <LoadingState label="Loading investigations" />;
  if (error) return <ErrorState message={error} onRetry={load} />;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Attack Graph"
        description="Interactive knowledge graph built from normalized forensic events and extracted relationships"
        actions={
          selectedId ? (
            <button
              onClick={() => navigate(`/investigations/${selectedId}?tab=graph`)}
              className="flex items-center gap-1.5 text-xs border border-base-700 rounded px-3 py-1.5 text-slate-300 hover:border-accent-cyan/50"
            >
              <ExternalLink size={12} /> Open Full Investigation
            </button>
          ) : undefined
        }
      />
      {investigations.length === 0 ? (
        <EmptyState title="No investigations yet" />
      ) : (
        <>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {investigations.map((inv) => {
              const active = inv.id === selectedId;
              return (
                <button
                  key={inv.id}
                  onClick={() => setSelectedId(inv.id)}
                  className={`panel panel-hover p-3.5 text-left ${active ? "border-accent-cyan" : ""}`}
                >
                  <p className="text-xs text-slate-500 font-mono">{inv.case_id}</p>
                  <p className="text-sm text-slate-200 mt-1">{inv.case_name}</p>
                  <p className="text-xs text-slate-500 mt-1.5">{inv.event_count} event(s)</p>
                </button>
              );
            })}
          </div>

          {graphLoading && <LoadingState label="Building attack graph" />}
          {!graphLoading && graph && selectedId && (
            <AttackGraph investigationId={selectedId} graph={graph} onOpenEvent={setSelectedEventId} />
          )}
        </>
      )}

      {selectedEventId && selectedId && (
        <EventDetailPanel
          investigationId={selectedId}
          eventId={selectedEventId}
          onClose={() => setSelectedEventId(null)}
        />
      )}
    </div>
  );
}
