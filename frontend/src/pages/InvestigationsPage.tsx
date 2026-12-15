import { Plus, UserCheck, X } from "lucide-react";
import { useEffect, useState } from "react";
import * as apiService from "../services/api";
import EmptyState from "../components/EmptyState";
import ErrorState from "../components/ErrorState";
import InvestigationCard from "../components/InvestigationCard";
import LoadingState from "../components/LoadingState";
import PageHeader from "../components/PageHeader";
import type { CurrentUser, Investigation } from "../types";

export default function InvestigationsPage() {
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [users, setUsers] = useState<CurrentUser[]>([]);
  const [currentUser, setCurrentUser] = useState<CurrentUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);

  const [caseName, setCaseName] = useState("");
  const [caseId, setCaseId] = useState("");
  const [host, setHost] = useState("");
  const [analyst, setAnalyst] = useState("");
  const [description, setDescription] = useState("");
  const [timezone, setTimezone] = useState("UTC");
  const [question, setQuestion] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError(null);
    apiService
      .listInvestigations()
      .then(setInvestigations)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
    apiService.listUsers().then(setUsers).catch(() => {});
    apiService
      .getCurrentUser()
      .then((me) => {
        setCurrentUser(me);
        setAnalyst((prev) => prev || me.full_name || me.email);
      })
      .catch(() => {});
  }, []);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setFormError(null);
    try {
      await apiService.createInvestigation({
        case_name: caseName.trim(),
        case_id: caseId.trim() || undefined,
        host: host.trim() || undefined,
        analyst: analyst.trim() || undefined,
        description: description.trim() || undefined,
        timezone: timezone.trim() || undefined,
        investigation_question: question.trim() || undefined,
      });
      setCaseName("");
      setCaseId("");
      setHost("");
      setDescription("");
      setQuestion("");
      setShowForm(false);
      load();
    } catch (err) {
      setFormError((err as Error).message);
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
            className="btn-primary flex items-center gap-1.5 text-xs"
          >
            {showForm ? <X size={13} /> : <Plus size={13} />}
            {showForm ? "Close Form" : "New Investigation"}
          </button>
        }
      />

      {showForm && (
        <form onSubmit={handleCreate} className="panel p-5 mb-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Create New Investigation</h2>
              <p className="text-xs text-slate-500 mt-0.5">Define case scope, target host, initial question, and assigned analyst.</p>
            </div>
            {currentUser && (
              <button
                type="button"
                onClick={() => setAnalyst(currentUser.full_name || currentUser.email)}
                className="flex items-center gap-1.5 text-xs text-sky-300 bg-sky-500/10 border border-sky-400/25 hover:bg-sky-500/20 rounded-xl px-3 py-1.5 transition-colors"
              >
                <UserCheck size={13} /> Assign to Me ({currentUser.full_name || currentUser.email})
              </button>
            )}
          </div>

          {formError && (
            <div className="text-xs text-status-critical bg-status-critical/10 border border-status-critical/25 rounded-xl px-3.5 py-2.5">
              {formError}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
            <div className="space-y-1.5">
              <label className="text-xs text-slate-400">Case Name <span className="text-status-critical">*</span></label>
              <input
                required
                placeholder="e.g. Ransomware Lateral Movement on WS-04"
                value={caseName}
                onChange={(e) => setCaseName(e.target.value)}
                className="input-curvy w-full text-sm"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-slate-400">Case ID (optional)</label>
              <input
                placeholder="Auto-generated if blank (e.g. CASE-2026-005)"
                value={caseId}
                onChange={(e) => setCaseId(e.target.value)}
                className="input-curvy w-full text-sm font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-slate-400">Target Host (optional)</label>
              <input
                placeholder="e.g. HOST-01"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                className="input-curvy w-full text-sm"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
            <div className="space-y-1.5">
              <label className="text-xs text-slate-400">Assigned Analyst</label>
              <select
                value={users.some((u) => (u.full_name || u.email) === analyst) ? analyst : analyst ? "__custom__" : ""}
                onChange={(e) => {
                  const val = e.target.value;
                  if (val !== "__custom__") setAnalyst(val);
                }}
                className="input-curvy w-full text-sm"
              >
                <option value="">Unassigned</option>
                {users.map((u) => {
                  const label = u.full_name || u.email;
                  return (
                    <option key={u.id} value={label}>
                      {u.full_name ? `${u.full_name} (${u.email})` : u.email} — {u.role}
                    </option>
                  );
                })}
                {analyst && !users.some((u) => (u.full_name || u.email) === analyst) && (
                  <option value="__custom__">{analyst}</option>
                )}
              </select>
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-slate-400">Timezone (optional)</label>
              <input
                placeholder="UTC"
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
                className="input-curvy w-full text-sm"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-slate-400">Investigation Question (optional)</label>
              <input
                placeholder="e.g. How did initial access occur?"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                className="input-curvy w-full text-sm"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="text-xs text-slate-400">Case Description</label>
            <textarea
              rows={3}
              placeholder="Describe the incident trigger, affected systems, scope, or initial analyst notes..."
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="input-curvy w-full text-sm resize-y"
            />
          </div>

          <div className="flex items-center justify-end gap-2.5 pt-1">
            <button
              type="button"
              onClick={() => setShowForm(false)}
              className="px-4 py-2 text-xs text-slate-400 hover:text-slate-200 border border-slate-700/60 rounded-xl transition-colors"
            >
              Cancel
            </button>
            <button disabled={submitting} className="btn-primary text-xs disabled:opacity-60">
              {submitting ? "Creating..." : "Create Investigation"}
            </button>
          </div>
        </form>
      )}

      {loading && <LoadingState label="Loading investigations" />}
      {error && !loading && <ErrorState message={error} onRetry={load} />}
      {!loading && !error && investigations.length === 0 && (
        <EmptyState title="No investigations yet" description="Create a new investigation or upload evidence to get started." />
      )}
      {!loading && !error && investigations.length > 0 && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {investigations.map((inv) => (
            <InvestigationCard key={inv.id} investigation={inv} />
          ))}
        </div>
      )}
    </div>
  );
}
