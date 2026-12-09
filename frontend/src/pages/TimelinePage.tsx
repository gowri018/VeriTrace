import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import * as apiService from "../services/api";
import EmptyState from "../components/EmptyState";
import ErrorState from "../components/ErrorState";
import LoadingState from "../components/LoadingState";
import PageHeader from "../components/PageHeader";
import type { Investigation } from "../types";

// Global timeline entry point: pick an investigation to view its chronological
// event timeline (full filterable timeline lives on the investigation detail page).
export default function TimelinePage() {
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  const load = () => {
    setLoading(true);
    setError(null);
    apiService.listInvestigations().then(setInvestigations).catch((e) => setError(e.message)).finally(() => setLoading(false));
  };
  useEffect(load, []);

  if (loading) return <LoadingState label="Loading investigations" />;
  if (error) return <ErrorState message={error} onRetry={load} />;

  return (
    <div>
      <PageHeader title="Timeline" description="Select an investigation to view its chronological forensic timeline" />
      {investigations.length === 0 ? (
        <EmptyState title="No investigations yet" />
      ) : (
        <div className="grid grid-cols-3 gap-4">
          {investigations.map((inv) => (
            <button
              key={inv.id}
              onClick={() => navigate(`/investigations/${inv.id}?tab=timeline`)}
              className="panel panel-hover p-4 text-left"
            >
              <p className="text-xs text-slate-500 font-mono">{inv.case_id}</p>
              <p className="text-sm text-slate-200 mt-1">{inv.case_name}</p>
              <p className="text-xs text-slate-500 mt-2">{inv.event_count} event(s)</p>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
