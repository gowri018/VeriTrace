import { AlertTriangle, Search } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import * as apiService from "../services/api";
import { ApiError } from "../services/api";
import type { Severity } from "../types";
import type {
  RetrievalMode,
  RetrievalSearchRequest,
  RetrievalSearchResponse,
  VectorIndexStatus,
} from "../types/retrieval";
import EmptyState from "./EmptyState";
import IndexStatusBar, { type IndexAction } from "./IndexStatusBar";
import LoadingState from "./LoadingState";
import RetrievalResultCard, { type ResultView } from "./RetrievalResultCard";

const MODES: { value: RetrievalMode; label: string; help: string }[] = [
  { value: "hybrid", label: "Hybrid", help: "Semantic + graph, fused, deduplicated and ranked" },
  { value: "semantic", label: "Semantic", help: "Vector similarity only" },
  { value: "graph", label: "Graph", help: "Entity-graph traversal only" },
];
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "informational"];

const EMPTY_REASONS: Record<string, string> = {
  index_empty: "The vector index contains no documents.",
  no_documents_match_filters: "No indexed document matches the selected filters.",
  no_results_above_min_score: "Nothing reached the minimum similarity score.",
  no_query_entities_resolved: "The query does not mention any entity that exists in this investigation's graph.",
  investigation_graph_empty: "This investigation has no entity graph yet. Upload evidence first.",
  no_graph_results_after_traversal_and_filters: "The graph search found nothing that matches the filters.",
  no_graph_results: "The graph search found nothing.",
};

// "2026-02-01T10:00" (datetime-local, no zone) -> UTC ISO string. The backend treats naive times as UTC too.
function toIso(local: string): string | undefined {
  if (!local) return undefined;
  const withSeconds = local.length === 16 ? `${local}:00` : local;
  const d = new Date(`${withSeconds}Z`);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

function toViews(resp: RetrievalSearchResponse): ResultView[] {
  if (resp.mode === "hybrid") {
    return resp.hybrid_results.map((h) => ({
      key: h.result_id,
      rank: h.rank,
      scoreLabel: "hybrid",
      score: h.scores.hybrid_score,
      scoreParts: [
        { label: "semantic", value: h.scores.semantic_score },
        { label: "graph", value: h.scores.graph_score },
        { label: "metadata", value: h.scores.metadata_relevance },
      ],
      content: h.content,
      timestamp: h.event.timestamp,
      eventType: h.event.event_type,
      host: h.event.host,
      user: h.event.user,
      severity: h.event.severity,
      sources: h.retrieval_sources,
      reasons: h.reasons,
      path: h.graph?.path,
      sourceType: h.source_type,
      eventId: h.event.id,
      rawEventId: h.event.raw_event_id,
      sourceFile: h.event.source_file,
      evidence: { id: h.evidence.id, filename: h.evidence.original_filename, sha256: h.evidence.sha256 },
    }));
  }
  if (resp.mode === "semantic") {
    return resp.semantic_results.map((s) => ({
      key: s.provenance.vector_document_id,
      rank: s.rank,
      scoreLabel: "similarity",
      score: s.similarity_score,
      content: s.content,
      timestamp: s.timestamp,
      eventType: s.event_type,
      host: s.host,
      user: s.user,
      severity: s.severity,
      sourceType: s.source_type,
      eventId: s.event_id,
      rawEventId: s.provenance.raw_event_id,
      sourceFile: s.provenance.source_file,
      evidence: { id: s.evidence_id, filename: s.provenance.evidence_filename, sha256: s.provenance.evidence_sha256 },
    }));
  }
  return resp.graph_results.map((g, i) => ({
    key: g.result_id,
    rank: i + 1,
    scoreLabel: "graph",
    score: g.graph_score,
    content: g.content,
    timestamp: g.event.timestamp,
    eventType: g.event.event_type,
    host: g.event.host,
    user: g.event.user,
    severity: g.event.severity,
    path: g.path,
    sourceType: g.source_type,
    eventId: g.event.id,
    rawEventId: g.event.raw_event_id,
    sourceFile: g.event.source_file,
    graphLine: {
      entity: g.entity.name,
      relationship: g.relationship?.relationship_type ?? null,
      connected: g.connected_entity?.name ?? null,
    },
    evidence: { id: g.evidence.id, filename: g.evidence.original_filename, sha256: g.evidence.sha256 },
  }));
}

interface SearchError { kind: ErrorKind; message: string; hint?: string; code?: string }

type SourceType = "forensic_event" | "relationship";
const SOURCE_TYPES: { value: SourceType; label: string }[] = [
  { value: "forensic_event", label: "Events" },
  { value: "relationship", label: "Relationships" },
];

type ErrorKind = "unreachable" | "unauthorized" | "forbidden" | "not_found" | "invalid" | "no_index" | "index_problem" | "unavailable" | "server";
const ERROR_TITLES: Record<ErrorKind, string> = {
  unreachable: "Backend unavailable",
  unauthorized: "Session expired",
  forbidden: "Access denied",
  not_found: "Investigation not found",
  invalid: "Invalid query",
  no_index: "No indexed data",
  index_problem: "Vector index is not usable",
  unavailable: "Retrieval unavailable",
  server: "Search failed",
};
function classify(err: ApiError): ErrorKind {
  if (err.status === undefined) return "unreachable";
  if (err.status === 401) return "unauthorized";
  if (err.status === 403) return "forbidden";
  if (err.status === 422) return "invalid";
  if (err.code === "investigation_not_found") return "not_found";
  if (err.code === "vector_index_missing") return "no_index";
  if (err.code === "vector_index_incompatible" || err.code === "vector_index_inconsistent") return "index_problem";
  if (err.code === "retrieval_unavailable" || err.code === "embedding_unavailable") return "unavailable";
  return "server";
}

export default function RetrievalPanel({
  investigationId,
  onOpenEvent,
}: {
  investigationId: string;
  onOpenEvent?: (eventId: string) => void;
}) {
  // ---- index status ----
  const [status, setStatus] = useState<VectorIndexStatus | null>(null);
  const [indexBusy, setIndexBusy] = useState<IndexAction | null>(null);
  const [indexError, setIndexError] = useState<string | null>(null);

  const loadStatus = useCallback(() => {
    apiService
      .getVectorIndexStatus(investigationId)
      .then((s) => {
        setStatus(s);
        setIndexError(null);
      })
      .catch((e: Error) => setIndexError(e.message));
  }, [investigationId]);
  useEffect(loadStatus, [loadStatus]);

  function runIndexAction(action: IndexAction) {
    setIndexBusy(action);
    setIndexError(null);
    const call = action === "build" ? apiService.buildVectorIndex : apiService.rebuildVectorIndex;
    call(investigationId)
      .catch((e: Error) => setIndexError(e.message))
      .finally(() => {
        setIndexBusy(null);
        loadStatus();
      });
  }

  // ---- query form ----
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<RetrievalMode>("hybrid");
  const [topK, setTopK] = useState(10);
  const [minScore, setMinScore] = useState("");
  const [depth, setDepth] = useState("");
  const [severity, setSeverity] = useState<Severity[]>([]);
  const [eventType, setEventType] = useState("");
  const [host, setHost] = useState("");
  const [user, setUser] = useState("");
  const [sourceTypes, setSourceTypes] = useState<SourceType[]>([]);
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [showFilters, setShowFilters] = useState(false);

  // ---- results ----
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<SearchError | null>(null);
  const [response, setResponse] = useState<RetrievalSearchResponse | null>(null);
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const requestSeq = useRef(0); // ignore responses that arrive after a newer search was started

  function buildRequest(): RetrievalSearchRequest {
    const body: RetrievalSearchRequest = { query: query.trim(), mode, top_k: topK };
    if (minScore.trim() !== "" && mode !== "graph") body.min_score = Number(minScore);
    if (depth.trim() !== "" && mode !== "semantic") body.graph_max_depth = Number(depth);
    if (severity.length) body.severity = severity;
    if (eventType.trim()) body.event_type = eventType.trim();
    if (host.trim()) body.host = host.trim();
    if (user.trim()) body.user = user.trim();
    if (sourceTypes.length) body.source_type = sourceTypes;
    const s = toIso(start);
    const e = toIso(end);
    if (s) body.start_time = s;
    if (e) body.end_time = e;
    return body;
  }

  // Mirrors the backend's validation so an obviously invalid request is explained, not sent.
  function validate(): string | null {
    if (minScore.trim() !== "" && mode !== "graph") {
      const v = Number(minScore);
      if (!Number.isFinite(v) || v < 0 || v > 1) return "Minimum similarity must be between 0 and 1.";
    }
    if (depth.trim() !== "" && mode !== "semantic") {
      const v = Number(depth);
      if (!Number.isInteger(v) || v < 1 || v > 4) return "Graph depth must be a whole number from 1 to 4.";
    }
    const s = toIso(start);
    const e = toIso(end);
    if (start && !s) return "The start time is not valid.";
    if (end && !e) return "The end time is not valid.";
    if (s && e && s > e) return "The start time must not be after the end time.";
    return null;
  }

  function runSearch(ev?: React.FormEvent) {
    ev?.preventDefault();
    if (!query.trim()) return;
    const invalid = validate();
    if (invalid) {
      requestSeq.current++;
      setResponse(null);
      setLoading(false);
      setError({ kind: "invalid", message: invalid });
      return;
    }
    const seq = ++requestSeq.current;
    setLoading(true);
    setError(null);
    apiService
      .searchRetrieval(investigationId, buildRequest())
      .then((r) => {
        if (seq === requestSeq.current) setResponse(r);
      })
      .catch((e: unknown) => {
        if (seq !== requestSeq.current) return;
        setResponse(null);
        const err = e as ApiError;
        setError({ kind: classify(err), message: err.message, hint: err.hint, code: err.code });
        // A 404/409 index error means the status shown above may be out of date.
        if (err.code?.startsWith("vector_index") || err.code === "retrieval_unavailable") loadStatus();
      })
      .finally(() => {
        if (seq === requestSeq.current) setLoading(false);
      });
  }

  function download(evidenceId: string, filename: string) {
    setDownloading(true);
    setDownloadError(null);
    apiService
      .downloadEvidence(evidenceId, filename)
      .catch((e: Error) => setDownloadError(e.message))
      .finally(() => setDownloading(false));
  }

  function toggleSourceType(t: SourceType) {
    setSourceTypes((cur) => (cur.includes(t) ? cur.filter((x) => x !== t) : [...cur, t]));
  }

  function toggleSeverity(s: Severity) {
    setSeverity((cur) => (cur.includes(s) ? cur.filter((x) => x !== s) : [...cur, s]));
  }

  const views = response ? toViews(response) : [];
  const input =
    "bg-base-850 border border-base-700 text-xs text-slate-300 rounded px-2.5 py-1.5 focus:outline-none focus:border-accent-blue/50";
  const needsIndex = mode !== "graph";
  const indexUnusable = status && (status.state === "not_indexed" || status.state === "failed");

  return (
    <div>
      <IndexStatusBar
        status={status}
        busyAction={indexBusy}
        error={indexError}
        onAction={runIndexAction}
        onRefresh={loadStatus}
      />

      <form onSubmit={runSearch} className="panel p-4 space-y-3 mb-4">
        <div className="flex gap-2">
          <div className="relative flex-1">
            <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-600" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              maxLength={2000}
              placeholder="Describe what to look for, e.g. powershell launched by winword contacting 203.0.113.9"
              className={`${input} w-full pl-8`}
            />
          </div>
          <button
            type="submit"
            disabled={loading || !query.trim()}
            className="text-xs px-4 py-1.5 rounded bg-accent-blue/90 hover:bg-accent-blue text-white disabled:opacity-40"
          >
            {loading ? "Searching..." : "Search"}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex rounded border border-base-700 overflow-hidden" role="radiogroup" aria-label="Retrieval mode">
            {MODES.map((m) => (
              <button
                key={m.value}
                type="button"
                role="radio"
                aria-checked={mode === m.value}
                title={m.help}
                onClick={() => setMode(m.value)}
                className={`px-3 py-1.5 text-xs ${
                  mode === m.value ? "bg-accent-blue/15 text-accent-cyan" : "text-slate-500 hover:text-slate-300"
                }`}
              >
                {m.label}
              </button>
            ))}
          </div>
          <label className="flex items-center gap-1.5 text-xs text-slate-500">
            Results
            <input
              type="number"
              min={1}
              max={50}
              value={topK}
              onChange={(e) => setTopK(Math.max(1, Math.min(50, Number(e.target.value) || 1)))}
              className={`${input} w-16`}
            />
          </label>
          <button type="button" onClick={() => setShowFilters((v) => !v)} className="text-xs text-slate-500 hover:text-slate-300">
            {showFilters ? "Hide filters" : "Filters"}
          </button>
        </div>

        {showFilters && (
          <div className="space-y-3 pt-2 border-t border-base-700">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs text-slate-500 mr-1">Severity</span>
              {SEVERITIES.map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => toggleSeverity(s)}
                  className={`px-2 py-0.5 rounded text-xs border capitalize ${
                    severity.includes(s)
                      ? "border-accent-cyan text-accent-cyan bg-accent-cyan/10"
                      : "border-base-600 text-slate-500 hover:text-slate-300"
                  }`}
                >
                  {s}
                </button>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs text-slate-500 mr-1">Source type</span>
              {SOURCE_TYPES.map((t) => (
                <button
                  key={t.value}
                  type="button"
                  onClick={() => toggleSourceType(t.value)}
                  className={`px-2 py-0.5 rounded text-xs border ${
                    sourceTypes.includes(t.value)
                      ? "border-accent-cyan text-accent-cyan bg-accent-cyan/10"
                      : "border-base-600 text-slate-500 hover:text-slate-300"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>
            <div className="flex flex-wrap gap-2">
              <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="Host (exact, case-insensitive)" className={input} />
              <input value={user} onChange={(e) => setUser(e.target.value)} placeholder="User (exact, case-insensitive)" className={input} />
              <input value={eventType} onChange={(e) => setEventType(e.target.value)} placeholder="Event type (exact, case-insensitive)" className={input} />
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
              From <input type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} className={input} />
              To <input type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} className={input} />
              <span className="text-[11px] text-slate-600">UTC</span>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs text-slate-500">
              <label className={`flex items-center gap-1.5 ${mode === "graph" ? "opacity-40" : ""}`}>
                Min similarity
                <input
                  type="number" min={0} max={1} step={0.05} value={minScore} disabled={mode === "graph"}
                  onChange={(e) => setMinScore(e.target.value)} placeholder="server default" className={`${input} w-28`}
                />
              </label>
              <label className={`flex items-center gap-1.5 ${mode === "semantic" ? "opacity-40" : ""}`}>
                Graph depth
                <input
                  type="number" min={1} max={4} value={depth} disabled={mode === "semantic"}
                  onChange={(e) => setDepth(e.target.value)} placeholder="server default" className={`${input} w-28`}
                />
              </label>
            </div>
            <p className="text-[11px] text-slate-600">
              Filters are applied before ranking, to the event that evidences each result.
            </p>
          </div>
        )}

        {needsIndex && status?.state === "stale" && (
          <p className="text-[11px] text-status-suspicious">
            The vector index is out of date: semantic results may miss evidence added or changed since it was last synced.
          </p>
        )}
        {needsIndex && indexUnusable && (
          <p className="text-[11px] text-status-suspicious">
            {mode === "hybrid"
              ? "The vector index is not usable, so a hybrid search will fall back to graph-only results."
              : "The vector index is not usable, so semantic search will fail until it is built."}
          </p>
        )}
      </form>

      {loading && <LoadingState label="Searching" />}

      {error && !loading && (
        <div className="panel p-4 border-status-critical/30">
          <div className="flex items-start gap-2">
            <AlertTriangle size={15} className="text-status-critical mt-0.5 shrink-0" />
            <div className="space-y-1">
              <p className="text-xs uppercase tracking-wide text-status-critical">{ERROR_TITLES[error.kind]}</p>
              <p className="text-sm text-slate-300">{error.message}</p>
              {error.hint && <p className="text-xs text-slate-500">{error.hint}</p>}
              {error.code && <p className="text-[11px] text-slate-600 font-mono">{error.code}</p>}
              {(error.kind === "no_index" || error.kind === "index_problem") && (
                <button
                  onClick={() => runIndexAction(error.kind === "no_index" ? "build" : "rebuild")}
                  disabled={indexBusy !== null}
                  className="mt-1 text-xs px-3 py-1.5 rounded bg-accent-blue/90 hover:bg-accent-blue text-white disabled:opacity-40"
                >
                  {error.kind === "no_index" ? "Build index" : "Rebuild index"}
                </button>
              )}
              {error.kind === "unreachable" && (
                <button onClick={() => runSearch()} className="mt-1 text-xs px-3 py-1.5 rounded border border-base-600 text-slate-300">
                  Retry
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {response && !loading && (
        <div className="space-y-3">
          {response.degraded && (
            <div className="text-xs text-status-suspicious bg-status-suspicious/10 border border-status-suspicious/25 rounded px-3 py-2">
              <strong className="font-medium">Degraded result.</strong>{" "}
              {response.semantic_leg?.status === "unavailable" &&
                `The semantic search could not run${response.semantic_leg.message ? ` (${response.semantic_leg.message})` : ""}. `}
              {response.graph_leg?.status === "unavailable" &&
                `The graph search could not run (${EMPTY_REASONS[response.graph_leg.reason ?? ""] ?? response.graph_leg.reason ?? "unavailable"}). `}
              Results come from the remaining search only.
            </div>
          )}

          <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-500">
            <span>
              {response.result_count} result{response.result_count === 1 ? "" : "s"} &middot; {response.mode}
            </span>
            {response.graph_leg && response.graph_leg.seeds.length > 0 && (
              <span>
                matched entities:{" "}
                {response.graph_leg.seeds.map((s) => `${s.entity.name} (${s.entity.entity_type})`).join(", ")}
              </span>
            )}
            {response.graph_leg && response.graph_leg.unresolved_query_entities.length > 0 && (
              <span title="Looks like an IP, hash or domain but is not in this investigation's graph">
                not found in graph: {response.graph_leg.unresolved_query_entities.map((u) => u.text).join(", ")}
              </span>
            )}
            {response.graph_leg?.stats?.truncated && (
              <span className="text-status-suspicious">
                graph search truncated ({response.graph_leg.stats.truncation_reasons.join(", ")})
              </span>
            )}
          </div>

          {downloadError && (
            <div className="text-xs text-status-critical bg-status-critical/10 border border-status-critical/25 rounded px-3 py-2">
              {downloadError}
            </div>
          )}

          {views.length === 0 ? (
            <div className="panel">
              <EmptyState
                title={response.degraded ? "No results from the remaining search" : "No results"}
                description={
                  response.empty_reason
                    ? EMPTY_REASONS[response.empty_reason] ?? response.empty_reason
                    : "Nothing matched this query."
                }
              />
            </div>
          ) : (
            views.map((v) => <RetrievalResultCard key={v.key} r={v} onDownload={download} onOpenEvent={onOpenEvent} downloading={downloading} />)
          )}

          {response.retrieval_metadata && (
            <p className="text-[11px] text-slate-600 font-mono">
              {response.retrieval_metadata.hybrid.formula}
              <br />
              {response.retrieval_metadata.hybrid.note}
            </p>
          )}
        </div>
      )}

      {!response && !error && !loading && (
        <div className="panel">
          <EmptyState
            title="Search this investigation"
            description="Results are limited to this investigation's evidence. Scores are ranking signals, not probabilities."
          />
        </div>
      )}
    </div>
  );
}
