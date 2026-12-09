import { Database, Loader2, RefreshCw } from "lucide-react";
import type { IndexState, VectorIndexStatus } from "../types/retrieval";

const STYLES: Record<IndexState, string> = {
  ready: "bg-status-safe/10 text-status-safe border-status-safe/25",
  stale: "bg-status-suspicious/15 text-status-suspicious border-status-suspicious/30",
  failed: "bg-status-critical/15 text-status-critical border-status-critical/30",
  not_indexed: "bg-base-700/40 text-slate-400 border-base-600",
};
const LABELS: Record<IndexState, string> = {
  ready: "Ready",
  stale: "Out of date",
  failed: "Damaged",
  not_indexed: "Not indexed",
};

export type IndexAction = "build" | "rebuild";

// The state is whatever the server derived from the verified index. "Indexing" is shown only while this
// browser's own build/rebuild request is in flight - the server has no background job to report.
export default function IndexStatusBar({
  status,
  busyAction,
  error,
  onAction,
  onRefresh,
}: {
  status: VectorIndexStatus | null;
  busyAction: IndexAction | null;
  error: string | null;
  onAction: (a: IndexAction) => void;
  onRefresh: () => void;
}) {
  const busy = busyAction !== null;
  const state = status?.state;
  const pending = status
    ? [
        status.pending_add ? `${status.pending_add} new` : null,
        status.pending_update ? `${status.pending_update} changed` : null,
        status.pending_remove ? `${status.pending_remove} removed` : null,
      ].filter(Boolean)
    : [];

  return (
    <div className="panel p-3 mb-4">
      <div className="flex flex-wrap items-center gap-3">
        <Database size={14} className="text-slate-500" />
        <span className="text-xs uppercase tracking-wide text-slate-500">Vector index</span>
        {busy ? (
          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-xs font-medium border bg-accent-blue/10 text-accent-blue border-accent-blue/25">
            <Loader2 size={11} className="animate-spin" /> {busyAction === "rebuild" ? "Rebuilding" : "Indexing"}
          </span>
        ) : state ? (
          <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${STYLES[state]}`}>
            {LABELS[state]}
          </span>
        ) : (
          <span className="text-xs text-slate-600">Checking...</span>
        )}
        {status && status.exists && (
          <span className="text-[11px] text-slate-500">
            {status.document_count} documents
            {status.embedding_model ? <> &middot; <span className="font-mono">{status.embedding_model}</span></> : null}
            {pending.length > 0 ? <> &middot; {pending.join(", ")} not yet indexed</> : null}
          </span>
        )}
        <div className="ml-auto flex items-center gap-2">
          <button
            onClick={onRefresh}
            disabled={busy}
            title="Re-check index status"
            className="p-1.5 rounded border border-base-600 text-slate-400 hover:text-slate-200 disabled:opacity-40"
          >
            <RefreshCw size={12} />
          </button>
          {(state === "not_indexed" || state === "stale") && (
            <button
              onClick={() => onAction("build")}
              disabled={busy}
              className="text-xs px-3 py-1.5 rounded bg-accent-blue/90 hover:bg-accent-blue text-white disabled:opacity-40"
            >
              {state === "not_indexed" ? "Build index" : "Sync index"}
            </button>
          )}
          {(state === "stale" || state === "failed" || state === "ready") && (
            <button
              onClick={() => onAction("rebuild")}
              disabled={busy}
              className={`text-xs px-3 py-1.5 rounded border disabled:opacity-40 ${
                state === "failed"
                  ? "bg-accent-blue/90 hover:bg-accent-blue text-white border-transparent"
                  : "border-base-600 text-slate-300 hover:border-accent-blue/50"
              }`}
            >
              Rebuild
            </button>
          )}
        </div>
      </div>
      {status?.state_reason && !busy && <p className="text-[11px] text-slate-500 mt-2">{status.state_reason}</p>}
      {status && status.issues.length > 0 && !busy && (
        <ul className="mt-2 space-y-0.5">
          {status.issues.map((i) => (
            <li key={i.code} className="text-[11px] text-slate-600">
              <span className="font-mono text-slate-500">{i.code}</span> &mdash; {i.message}
            </li>
          ))}
        </ul>
      )}
      {error && (
        <div className="text-xs text-status-critical bg-status-critical/10 border border-status-critical/25 rounded px-3 py-2 mt-2">
          {error}
        </div>
      )}
    </div>
  );
}
