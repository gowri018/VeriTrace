import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import * as apiService from "../services/api";
import EmptyState from "../components/EmptyState";
import ErrorState from "../components/ErrorState";
import LoadingState from "../components/LoadingState";
import PageHeader from "../components/PageHeader";
import type { Investigation } from "../types";

// Investigation-agnostic evidence overview. For per-case upload/browse,
// use the Evidence tab inside an investigation's detail page.
export default function EvidencePage() {
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError(null);
    apiService.listInvestigations().then(setInvestigations).catch((e) => setError(e.message)).finally(() => setLoading(false));
  };
  useEffect(load, []);

  if (loading) return <LoadingState label="Loading evidence overview" />;
  if (error) return <ErrorState message={error} onRetry={load} />;

  const totalEvidence = investigations.reduce((sum, i) => sum + i.evidence_count, 0);

  return (
    <div>
      <PageHeader title="Evidence" description={`${totalEvidence} evidence file(s) across ${investigations.length} investigation(s)`} />
      {investigations.length === 0 ? (
        <EmptyState title="No evidence uploaded yet" description="Open an investigation and use its Evidence tab to upload JSON, CSV, TXT or LOG files." />
      ) : (
        <div className="panel divide-y divide-base-800">
          {investigations.map((inv) => (
            <Link key={inv.id} to={`/investigations/${inv.id}?tab=evidence`} className="flex items-center justify-between px-4 py-3 hover:bg-base-800/50">
              <div>
                <p className="text-sm text-slate-200">{inv.case_name}</p>
                <p className="text-xs text-slate-500 font-mono">{inv.case_id}</p>
              </div>
              <span className="text-xs text-slate-400">{inv.evidence_count} file(s) &middot; {inv.event_count} event(s)</span>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}
