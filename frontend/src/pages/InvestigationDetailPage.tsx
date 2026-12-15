import { Search, UploadCloud } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import * as apiService from "../services/api";
import AttackGraph from "../components/AttackGraph";
import EmptyState from "../components/EmptyState";
import EntityExplorer from "../components/EntityExplorer";
import ErrorState from "../components/ErrorState";
import EventDetailPanel from "../components/EventDetailPanel";
import EvidenceTable from "../components/EvidenceTable";
import FilterBar from "../components/FilterBar";
import GraphRAGContextView from "../components/GraphRAGContextView";
import InvestigationAIPanel from "../components/InvestigationAIPanel";
import LoadingState from "../components/LoadingState";
import RetrievalPanel from "../components/RetrievalPanel";
import SearchBar from "../components/SearchBar";
import SeverityBadge from "../components/SeverityBadge";
import StatusBadge from "../components/StatusBadge";
import Timeline from "../components/Timeline";
import VerificationReportPanel from "../components/VerificationReportPanel";
import type {
  CurrentUser, EvidenceFile, ForensicEvent, Investigation, InvestigationGraph, Severity,
} from "../types";
import type { GraphRAGContext } from "../types/retrieval";

const TABS = ["summary", "evidence", "timeline", "graph", "entities", "retrieval", "ai", "verification"] as const;
type Tab = (typeof TABS)[number];
const TAB_LABELS: Record<Tab, string> = {
  summary: "Summary",
  evidence: "Evidence",
  timeline: "Timeline",
  graph: "Attack Graph",
  entities: "Entity Explorer",
  retrieval: "Retrieval",
  ai: "Investigation AI",
  verification: "Verification & Report",
};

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
  const [indexSyncing, setIndexSyncing] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [severityFilter, setSeverityFilter] = useState("");
  const [hostFilter, setHostFilter] = useState("");
  const [searchTerm, setSearchTerm] = useState("");
  const [page, setPage] = useState(0);
  const [totalEvents, setTotalEvents] = useState(0);
  const PAGE_SIZE = 100;
  const [timelineLoading, setTimelineLoading] = useState(false);
  const [archiving, setArchiving] = useState(false);

  const [askQuery, setAskQuery] = useState("");
  const [askLoading, setAskLoading] = useState(false);
  const [askError, setAskError] = useState<string | null>(null);
  const [graphragContext, setGraphragContext] = useState<GraphRAGContext | null>(null);
  const [users, setUsers] = useState<CurrentUser[]>([]);
  const [currentUser, setCurrentUser] = useState<CurrentUser | null>(null);
  const [assigningAnalyst, setAssigningAnalyst] = useState(false);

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
      apiService.listUsers().catch(() => [] as CurrentUser[]),
      apiService.getCurrentUser().catch(() => null),
    ])
      .then(([inv, files, g, userList, me]) => {
        setInvestigation(inv);
        setEvidenceFiles(files);
        setGraph(g);
        setUsers(userList);
        setCurrentUser(me);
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

  async function handleAssignAnalyst(analystName: string) {
    if (!id) return;
    setAssigningAnalyst(true);
    setEditError(null);
    try {
      const updated = await apiService.updateInvestigation(id, { analyst: analystName });
      setInvestigation(updated);
    } catch (err) {
      setEditError((err as Error).message);
    } finally {
      setAssigningAnalyst(false);
    }
  }

  async function handleAskSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!id || !askQuery.trim()) return;
    setAskLoading(true);
    setAskError(null);
    try {
      const ctx = await apiService.queryGraphRAGContext(id, { query: askQuery.trim(), top_k: 10, graph_max_depth: 3 });
      setGraphragContext(ctx);
    } catch (err) {
      setAskError((err as Error).message);
      setGraphragContext(null);
    } finally {
      setAskLoading(false);
    }
  }

  async function handleUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file || !id) return;
    setUploading(true);
    setUploadError(null);
    try {
      await apiService.uploadEvidence(id, file);
      // Clear uploading state immediately so the UI never appears stuck while embeddings build.
      setUploading(false);
      load();
      loadEvents();
      setIndexSyncing(true);
      apiService
        .buildVectorIndex(id)
        .catch(() => null)
        .finally(() => setIndexSyncing(false));
    } catch (err) {
      setUploadError((err as Error).message);
      setUploading(false);
    } finally {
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

      <form onSubmit={handleAskSubmit} className="panel p-3.5 mb-5 flex items-center gap-3 rounded-3xl">
        <div className="relative flex-1">
          <Search size={15} className="absolute left-4 top-1/2 -translate-y-1/2 text-sky-300/75" />
          <input
            value={askQuery}
            onChange={(e) => setAskQuery(e.target.value)}
            maxLength={2000}
            placeholder="Ask about this investigation..."
            className="input-curvy w-full rounded-full pl-10 pr-4 py-2 text-xs"
          />
        </div>
        {indexSyncing && (
          <span className="text-[11px] font-mono text-sky-300 px-3 py-1 rounded-full bg-sky-500/10 border border-sky-400/25">
            Syncing vectors…
          </span>
        )}
        <button
          type="submit"
          disabled={askLoading || !askQuery.trim()}
          className="btn-primary px-5 py-2"
        >
          {askLoading ? "Retrieving Context..." : "Retrieve GraphRAG Context"}
        </button>
      </form>

      {askError && (
        <div className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-2xl px-4 py-2.5 mb-4">
          {askError}
        </div>
      )}

      {graphragContext && (
        <GraphRAGContextView
          context={graphragContext}
          onOpenEvent={setSelectedEventId}
          onClose={() => setGraphragContext(null)}
        />
      )}

      <div className="inline-flex flex-wrap gap-1.5 p-1.5 rounded-2xl bg-base-900/75 border border-slate-700/50 mb-6">
        {TABS.map((t) => (
          <button
            key={t}
            onClick={() => changeTab(t)}
            className={`px-4 py-2 text-xs rounded-xl transition-all duration-200 ${
              tab === t
                ? "bg-gradient-to-r from-indigo-500/25 to-sky-500/20 text-sky-300 border border-sky-400/35 font-semibold shadow-sm"
                : "border border-transparent text-slate-400 hover:text-slate-100 hover:bg-base-800/60"
            }`}
          >
            {TAB_LABELS[t]}
          </button>
        ))}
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
                    <select
                      value={users.some((u) => (u.full_name || u.email) === editFields.analyst) ? editFields.analyst : editFields.analyst ? "__custom__" : ""}
                      onChange={(e) => {
                        const val = e.target.value;
                        if (val !== "__custom__") setEditFields((f) => ({ ...f, analyst: val }));
                      }}
                      className="input-curvy w-full text-sm"
                    >
                      <option value="">Unassigned</option>
                      {users.map((u) => {
                        const label = u.full_name || u.email;
                        return (
                          <option key={u.id} value={label}>
                            {u.full_name ? `${u.full_name} (${u.email})` : u.email}
                          </option>
                        );
                      })}
                      {editFields.analyst && !users.some((u) => (u.full_name || u.email) === editFields.analyst) && (
                        <option value="__custom__">{editFields.analyst}</option>
                      )}
                    </select>
                  </div>
                </div>
              </div>
            ) : (
              <>
                <p className="text-sm text-slate-300 leading-relaxed">{investigation.description || "No description provided."}</p>
                {investigation.investigation_question && (
                  <div className="p-3 rounded-xl bg-base-900/60 border border-slate-700/50 text-xs">
                    <span className="text-slate-500 uppercase tracking-wide text-[10px]">Investigation Question</span>
                    <p className="text-slate-200 mt-1">{investigation.investigation_question}</p>
                  </div>
                )}
                <div className="grid grid-cols-2 gap-4 pt-2 text-xs">
                  <div><p className="text-slate-500">Host</p><p className="text-slate-200 mt-0.5 font-medium">{investigation.host ?? "—"}</p></div>
                  <div>
                    <p className="text-slate-500 mb-1">Assigned Analyst</p>
                    <div className="flex items-center gap-2">
                      <select
                        disabled={assigningAnalyst}
                        value={
                          users.some((u) => (u.full_name || u.email) === (investigation.analyst ?? ""))
                            ? (investigation.analyst ?? "")
                            : investigation.analyst
                            ? "__custom__"
                            : ""
                        }
                        onChange={(e) => {
                          const val = e.target.value;
                          if (val !== "__custom__") handleAssignAnalyst(val);
                        }}
                        className="input-curvy text-xs py-1 px-2.5 flex-1"
                      >
                        <option value="">Unassigned</option>
                        {users.map((u) => {
                          const label = u.full_name || u.email;
                          return (
                            <option key={u.id} value={label}>
                              {u.full_name ? `${u.full_name} (${u.email})` : u.email}
                            </option>
                          );
                        })}
                        {investigation.analyst && !users.some((u) => (u.full_name || u.email) === investigation.analyst) && (
                          <option value="__custom__">{investigation.analyst}</option>
                        )}
                      </select>
                      {currentUser && investigation.analyst !== (currentUser.full_name || currentUser.email) && (
                        <button
                          type="button"
                          disabled={assigningAnalyst}
                          onClick={() => handleAssignAnalyst(currentUser.full_name || currentUser.email)}
                          className="text-[11px] px-2.5 py-1 rounded-xl border border-sky-400/30 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20 whitespace-nowrap transition-colors"
                        >
                          Assign to me
                        </button>
                      )}
                    </div>
                  </div>
                  <div><p className="text-slate-500">Created</p><p className="text-slate-300 mt-0.5">{new Date(investigation.created_at).toLocaleString()}</p></div>
                  <div><p className="text-slate-500">Last Activity</p><p className="text-slate-300 mt-0.5">{new Date(investigation.updated_at).toLocaleString()}</p></div>
                </div>
              </>
            )}
          </div>
          <div className="space-y-4">
            <div className="panel p-4 space-y-3">
              <p className="text-xs uppercase tracking-wide text-slate-500">At a Glance</p>
              <div className="flex justify-between text-sm"><span className="text-slate-500">Evidence Files</span><span className="text-slate-200">{evidenceFiles.length}</span></div>
              <div className="flex justify-between text-sm"><span className="text-slate-500">Events</span><span className="text-slate-200">{investigation.event_count}</span></div>
              <div className="flex justify-between text-sm"><span className="text-slate-500">Graph Entities</span><span className="text-slate-200">{graph?.nodes.length ?? 0}</span></div>
            </div>
            <div className="panel p-4 space-y-3">
              <p className="text-xs uppercase tracking-wide text-slate-500">Triage &amp; Verification Workflow</p>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <div className="p-2 rounded-xl bg-base-900/60 border border-slate-700/50">
                  <p className="text-slate-500">Confirmed</p>
                  <p className="text-sm font-semibold text-sky-300 mt-0.5">
                    {events.filter((e) => e.triage_verified === "CONFIRMED").length}
                  </p>
                </div>
                <div className="p-2 rounded-xl bg-base-900/60 border border-slate-700/50">
                  <p className="text-slate-500">Unreviewed</p>
                  <p className="text-sm font-semibold text-slate-200 mt-0.5">
                    {events.filter((e) => !e.triage_verified || e.triage_verified === "UNREVIEWED").length}
                  </p>
                </div>
              </div>
              <div className="flex flex-col gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => changeTab("timeline")}
                  className="w-full text-xs py-2 px-3 rounded-xl border border-indigo-400/30 bg-indigo-500/15 text-indigo-200 hover:bg-indigo-500/25 transition-colors text-center"
                >
                  Review Event Triage in Timeline
                </button>
                <button
                  type="button"
                  onClick={() => changeTab("verification")}
                  className="w-full text-xs py-2 px-3 rounded-xl border border-sky-400/30 bg-sky-500/15 text-sky-200 hover:bg-sky-500/25 transition-colors text-center"
                >
                  Open Formal Z3 Verification
                </button>
              </div>
            </div>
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

      {tab === "entities" && id && <EntityExplorer investigationId={id} onOpenEvent={setSelectedEventId} />}

      {tab === "retrieval" && id && <RetrievalPanel investigationId={id} onOpenEvent={setSelectedEventId} />}

      {tab === "graph" && graph && id && (
        <AttackGraph investigationId={id} graph={graph} onOpenEvent={setSelectedEventId} />
      )}

      {tab === "ai" && id && (
        <InvestigationAIPanel investigationId={id} defaultHost={investigation.host} onOpenEvent={setSelectedEventId} />
      )}

      {tab === "verification" && id && (
        <VerificationReportPanel
          investigationId={id}
          caseId={investigation.case_id}
          onOpenEvent={setSelectedEventId}
        />
      )}

      {selectedEventId && id && (
        <EventDetailPanel
          investigationId={id}
          eventId={selectedEventId}
          onClose={() => setSelectedEventId(null)}
          onTriageUpdated={(updated) => {
            setEvents((prev) => prev.map((ev) => (ev.id === updated.id ? updated : ev)));
          }}
        />
      )}
    </div>
  );
}
