import { Plus } from "lucide-react";
import { useEffect, useState } from "react";
import * as apiService from "../services/api";
import EmptyState from "../components/EmptyState";
import ErrorState from "../components/ErrorState";
import InvestigationCard from "../components/InvestigationCard";
import LoadingState from "../components/LoadingState";
import PageHeader from "../components/PageHeader";
import type { Investigation } from "../types";

export default function InvestigationsPage() {
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [caseName, setCaseName] = useState("");
  const [host, setHost] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const load = () => {
    setLoading(true);
    setError(null);
    apiService.listInvestigations().then(setInvestigations).catch((e) => setError(e.message)).finally(() => setLoading(false));
  };
  useEffect(load, []);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    try {
      await apiService.createInvestigation({ case_name: caseName, host: host || undefined });
      setCaseName("");
      setHost("");
      setShowForm(false);
      load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Investigations"
        description="All active and historical forensic cases"
        actions={
          <button
            onClick={() => setShowForm((s) => !s)}
            className="flex items-center gap-1.5 text-xs bg-accent-blue/90 hover:bg-accent-blue text-white rounded px-3 py-1.5"
          >
            <Plus size={13} /> New Investigation
          </button>
        }
      />

      {showForm && (
        <form onSubmit={handleCreate} className="panel p-4 mb-6 flex items-end gap-3">
          <div className="flex-1 space-y-1">
            <label className="text-xs text-slate-500">Case Name</label>
            <input
              required
              value={caseName}
              onChange={(e) => setCaseName(e.target.value)}
              className="w-full bg-base-900 border border-base-700 rounded px-3 py-1.5 text-sm text-slate-200 focus:outline-none focus:border-accent-blue/50"
            />
          </div>
          <div className="flex-1 space-y-1">
            <label className="text-xs text-slate-500">Host (optional)</label>
            <input
              value={host}
              onChange={(e) => setHost(e.target.value)}
              className="w-full bg-base-900 border border-base-700 rounded px-3 py-1.5 text-sm text-slate-200 focus:outline-none focus:border-accent-blue/50"
            />
          </div>
          <button disabled={submitting} className="text-xs bg-accent-cyan/90 hover:bg-accent-cyan text-base-950 font-medium rounded px-4 py-1.5 disabled:opacity-60">
            Create
          </button>
        </form>
      )}

      {loading && <LoadingState label="Loading investigations" />}
      {error && !loading && <ErrorState message={error} onRetry={load} />}
      {!loading && !error && investigations.length === 0 && (
        <EmptyState title="No investigations yet" description="Create a new investigation or upload evidence to get started." />
      )}
      {!loading && !error && investigations.length > 0 && (
        <div className="grid grid-cols-3 gap-4">
          {investigations.map((inv) => (
            <InvestigationCard key={inv.id} investigation={inv} />
          ))}
        </div>
      )}
    </div>
  );
}
