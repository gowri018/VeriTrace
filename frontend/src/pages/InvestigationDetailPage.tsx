import { UploadCloud } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import * as apiService from "../services/api";
import AttackGraph from "../components/AttackGraph";
import EmptyState from "../components/EmptyState";
import ErrorState from "../components/ErrorState";
import EventDetailPanel from "../components/EventDetailPanel";
import EvidenceTable from "../components/EvidenceTable";
import FilterBar from "../components/FilterBar";
import LoadingState from "../components/LoadingState";
import RetrievalPanel from "../components/RetrievalPanel";
import SearchBar from "../components/SearchBar";
import SeverityBadge from "../components/SeverityBadge";
import StatusBadge from "../components/StatusBadge";
import Timeline from "../components/Timeline";
import type {
  EvidenceFile, ForensicEvent, Investigation, InvestigationGraph, Severity,
} from "../types";

const TABS = ["summary", "evidence", "timeline", "graph", "retrieval"] as const;
type Tab = (typeof TABS)[number];

export default function InvestigationDetailPage() {
  const { id } = useParams<{ id: string }>();
  const [searchParams, setSearchParams] = useSearchParams();
  const tabParam = searchParams.get("tab") as Tab | null;
  const [tab, setTab] = useState<Tab>(tabParam && TABS.includes(tabParam) ? tabParam : "summary");

  const [investigation, setInvestigation] = useState<Investigation | null>(null);
  const [events, setEvents] = useState<ForensicEvent[]>([]);
  const [evidenceFiles, setEvidenceFiles] = useState<EvidenceFile[]>([]);
  const [graph, setGraph] = useState<InvestigationGraph | null>(null);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [severityFilter, setSeverityFilter] = useState("");
  const [hostFilter, setHostFilter] = useState("");
  const [searchTerm, setSearchTerm] = useState("");
  const [page, setPage] = useState(0);
  const [totalEvents, setTotalEvents] = useState(0);
  const PAGE_SIZE = 100;
  const [timelineLoading, setTimelineLoading] = useState(false);
  const [archiving, setArchiving] = useState(false);

  function changeTab(t: Tab) {
    setTab(t);
    setSearchParams({ tab: t });
  }

  // Investigation summary/evidence/graph load once per investigation id.
  const load = () => {
    if (!id) return;
    setLoading(true);
    setError(null);
    Promise.all([
      apiService.getInvestigation(id),
      apiService.listInvestigationEvidence(id),
      apiService.getInvestigationGraph(id),
    ])
      .then(([inv, files, g]) => {
        setInvestigation(inv);
        setEvidenceFiles(files);
        setGraph(g);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  };
  useEffect(load, [id]);

  // Events/timeline are filtered and paginated server-side (backend query
  // contract: app/api/investigations.py::list_events). Any filter change
  // resets to page 0 so results and the page window stay consistent.
  const loadEvents = () => {
    if (!id) return;
    setTimelineLoading(true);
    apiService
      .listInvestigationEvents(id, {
        severity: severityFilter ? [severityFilter] : undefined,
        host: hostFilter || undefined,
        q: searchTerm || undefined,
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
      })
      .then(({ events: ev, total }) => {
        setEvents(ev);
        setTotalEvents(total);
      })
      .catch((e) => setError(e.message))
      .finally(() => setTimelineLoading(false));
  };
  useEffect(loadEvents, [id, severityFilter, hostFilter, searchTerm, page]);
  useEffect(() => setPage(0), [severityFilter, hostFilter, searchTerm]);

  async function handleArchive() {
    if (!id) return;
    setArchiving(true);
    try {
      const updated = await apiService.archiveInvestigation(id);
      setInvestigation(updated);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setArchiving(false);
    }
  }

  const [isEditing, setIsEditing] = useState(false);
  const [editFields, setEditFields] = useState({ case_name: "", host: "", analyst: "", description: "" });
  const [savingEdit, setSavingEdit] = useState(false);
  const [editError, setEditError] = useState<string | null>(null);

  function startEdit() {
    if (!investigation) return;
    setEditFields({
      case_name: investigation.case_name,
      host: investigation.host ?? "",
      analyst: investigation.analyst ?? "",
      description: investigation.description ?? "",
    });
    setEditError(null);
    setIsEditing(true);
  }

  async function saveEdit() {
    if (!id) return;
    setSavingEdit(true);
    setEditError(null);
    try {
      const updated = await apiService.updateInvestigation(id, editFields);
      setInvestigation(updated);
      setIsEditing(false);
    } catch (err) {
      setEditError((err as Error).message);
    } finally {
      setSavingEdit(false);
    }
  }

  async function handleUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file || !id) return;
    setUploading(true);
    setUploadError(null);
    try {
      await apiService.uploadEvidence(id, file);
      load();
      loadEvents();
    } catch (err) {
      setUploadError((err as Error).message);
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  }

  if (loading) return <LoadingState label="Loading investigation" />;
  if (error) return <ErrorState message={error} onRetry={load} />;
  if (!investigation) return null;

  const hosts = Array.from(new Set(events.map((e) => e.host).filter(Boolean))) as string[];
  const isArchived = investigation.status === "Archived";

  return (
    <div>
      <div className="flex items-start justify-between mb-4">
        <div>
          <p className="text-xs text-slate-500 font-mono">{investigation.case_id}</p>
          <h1 className="text-lg font-semibold text-slate-100 mt-0.5">{investigation.case_name}</h1>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge status={investigation.status} />
          <SeverityBadge severity={investigation.risk_level} />
          {!isArchived && (
            <>
              <button
                onClick={startEdit}
                className="text-xs text-slate-400 hover:text-slate-200 border border-base-700 rounded px-2.5 py-1.5"
              >
                Edit
              </button>
              <button
                onClick={handleArchive}
                disabled={archiving}
                className="text-xs text-slate-400 hover:text-slate-200 border border-base-700 rounded px-2.5 py-1.5 disabled:opacity-50"
                title="Archiving is a distinct, auditable action and cannot be undone from the UI"
              >
                {archiving ? "Archiving..." : "Archive"}
              </button>
            </>
          )}
        </div>
      </div>

      <div className="flex gap-1 border-b border-base-700 mb-5">
        {TABS.map((t) => (
          <button
            key={t}
            onClick={() => changeTab(t)}
            className={`px-3 py-2 text-xs capitalize border-b-2 -mb-px transition-colors ${
              tab === t ? "border-accent-cyan text-accent-cyan" : "border-transparent text-slate-500 hover:text-slate-300"
            }`}
          >
            {t === "graph" ? "Attack Graph" : t}
          </button>
        ))}
        <button className="px-3 py-2 text-xs text-slate-700 cursor-not-allowed" title="Coming in Phase 2">Findings</button>
        <button className="px-3 py-2 text-xs text-slate-700 cursor-not-allowed" title="Coming in Phase 2">Verification</button>
      </div>

      {tab === "summary" && (
        <div className="grid grid-cols-3 gap-4">
          <div className="panel p-4 space-y-3 col-span-2">
            <div className="flex items-center justify-between">
              <p className="text-xs uppercase tracking-wide text-slate-500">Case Summary</p>
              {isEditing && (
                <div className="flex gap-2">
                  <button onClick={() => setIsEditing(false)} className="text-xs text-slate-500 hover:text-slate-300">Cancel</button>
                  <button
                    onClick={saveEdit}
                    disabled={savingEdit}
                    className="text-xs bg-accent-cyan/90 hover:bg-accent-cyan text-base-950 font-medium rounded px-3 py-1 disabled:opacity-60"
                  >
                    {savingEdit ? "Saving..." : "Save"}
                  </button>
                </div>
              )}
            </div>
            {editError && (
              <div className="text-xs text-status-critical bg-status-critical/10 border border-status-critical/25 rounded px-3 py-2">
                {editError}
              </div>
            )}
            {isEditing ? (
              <div className="space-y-3">
                <div className="space-y-1">
                  <label className="text-xs text-slate-500">Case Name</label>
                  <input
                    value={editFields.case_name}
                    onChange={(e) => setEditFields((f) => ({ ...f, case_name: e.target.value }))}
                    className="w-full bg-base-900 border border-base-700 rounded px-3 py-1.5 text-sm text-slate-200 focus:outline-none focus:border-accent-blue/50"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs text-slate-500">Description</label>
                  <textarea
                    value={editFields.description}
                    onChange={(e) => setEditFields((f) => ({ ...f, description: e.target.value }))}
                    rows={3}
                    className="w-full bg-base-900 border border-base-700 rounded px-3 py-1.5 text-sm text-slate-200 focus:outline-none focus:border-accent-blue/50"
                  />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <label className="text-xs text-slate-500">Host</label>
                    <input
                      value={editFields.host}
                      onChange={(e) => setEditFields((f) => ({ ...f, host: e.target.value }))}
                      className="w-full bg-base-900 border border-base-700 rounded px-3 py-1.5 text-sm text-slate-200 focus:outline-none focus:border-accent-blue/50"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-xs text-slate-500">Analyst</label>
                    <input
                      value={editFields.analyst}
                      onChange={(e) => setEditFields((f) => ({ ...f, analyst: e.target.value }))}
                      className="w-full bg-base-900 border border-base-700 rounded px-3 py-1.5 text-sm text-slate-200 focus:outline-none focus:border-accent-blue/50"
                    />
                  </div>
                </div>
              </div>
            ) : (
              <>
                <p className="text-sm text-slate-300">{investigation.description || "No description provided."}</p>
                <div className="grid grid-cols-2 gap-3 pt-2 text-xs">
                  <div><p className="text-slate-600">Host</p><p className="text-slate-300 mt-0.5">{investigation.host ?? "—"}</p></div>
                  <div><p className="text-slate-600">Analyst</p><p className="text-slate-300 mt-0.5">{investigation.analyst ?? "Unassigned"}</p></div>
                  <div><p className="text-slate-600">Created</p><p className="text-slate-300 mt-0.5">{new Date(investigation.created_at).toLocaleString()}</p></div>
                  <div><p className="text-slate-600">Last Activity</p><p className="text-slate-300 mt-0.5">{new Date(investigation.updated_at).toLocaleString()}</p></div>
                </div>
              </>
            )}
          </div>
          <div className="panel p-4 space-y-3">
            <p className="text-xs uppercase tracking-wide text-slate-500">At a Glance</p>
            <div className="flex justify-between text-sm"><span className="text-slate-500">Evidence Files</span><span className="text-slate-200">{evidenceFiles.length}</span></div>
            <div className="flex justify-between text-sm"><span className="text-slate-500">Events</span><span className="text-slate-200">{investigation.event_count}</span></div>
            <div className="flex justify-between text-sm"><span className="text-slate-500">Graph Entities</span><span className="text-slate-200">{graph?.nodes.length ?? 0}</span></div>
          </div>
        </div>
      )}

      {tab === "evidence" && (
        <div className="panel p-4">
          <div className="flex items-center justify-between mb-4">
            <p className="text-xs uppercase tracking-wide text-slate-500">Uploaded Evidence</p>
            <label className="flex items-center gap-1.5 text-xs bg-accent-blue/90 hover:bg-accent-blue text-white rounded px-3 py-1.5 cursor-pointer">
              <UploadCloud size={13} /> {uploading ? "Uploading..." : "Upload File"}
              <input ref={fileInputRef} type="file" accept=".json,.csv,.txt,.log" onChange={handleUpload} className="hidden" disabled={uploading} />
            </label>
          </div>
          {uploadError && (
            <div className="text-xs text-status-critical bg-status-critical/10 border border-status-critical/25 rounded px-3 py-2 mb-3">
              {uploadError}
            </div>
          )}
          {evidenceFiles.length === 0 ? (
            <EmptyState title="No evidence uploaded yet" description="Upload a JSON, CSV, TXT or LOG file to begin normalization and triage." />
          ) : (
            <EvidenceTable files={evidenceFiles} />
          )}
        </div>
      )}

      {tab === "timeline" && (
        <div>
          <div className="flex items-center gap-2 mb-4">
            <SearchBar value={searchTerm} onChange={setSearchTerm} placeholder="Search command, path, host, IP..." />
            <FilterBar
              filters={[
                {
                  label: "Severity",
                  value: severityFilter,
                  onChange: setSeverityFilter,
                  options: (["critical", "high", "medium", "low", "informational"] as Severity[]).map((s) => ({ value: s, label: s })),
                },
                { label: "Host", value: hostFilter, onChange: setHostFilter, options: hosts.map((h) => ({ value: h, label: h })) },
              ]}
            />
          </div>
          {timelineLoading ? (
            <LoadingState label="Loading events" />
          ) : events.length === 0 ? (
            <EmptyState
              title="No matching events"
              description={totalEvents === 0 && !severityFilter && !hostFilter && !searchTerm ? "No forensic events have been extracted for this investigation yet." : "No events match the current filters."}
            />
          ) : (
            <>
              <Timeline events={events} onSelect={(e) => setSelectedEventId(e.id)} />
              <div className="flex items-center justify-between mt-3 text-xs text-slate-500">
                <span>
                  Showing {page * PAGE_SIZE + 1}–{Math.min((page + 1) * PAGE_SIZE, totalEvents)} of {totalEvents}
                </span>
                <div className="flex gap-2">
                  <button
                    onClick={() => setPage((p) => Math.max(0, p - 1))}
                    disabled={page === 0}
                    className="border border-base-700 rounded px-2.5 py-1 disabled:opacity-40"
                  >
                    Previous
                  </button>
                  <button
                    onClick={() => setPage((p) => p + 1)}
                    disabled={(page + 1) * PAGE_SIZE >= totalEvents}
                    className="border border-base-700 rounded px-2.5 py-1 disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {tab === "retrieval" && id && <RetrievalPanel investigationId={id} onOpenEvent={setSelectedEventId} />}

      {tab === "graph" && graph && (
        <AttackGraph graph={graph} onSelectNode={() => { /* future: open entity side panel */ }} />
      )}

      {selectedEventId && id && (
        <EventDetailPanel investigationId={id} eventId={selectedEventId} onClose={() => setSelectedEventId(null)} />
      )}
    </div>
  );
}
