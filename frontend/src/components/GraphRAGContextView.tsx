import { AlertTriangle, Clock, Download, ExternalLink, FileCheck2, GitBranch, Network, ShieldAlert, X } from "lucide-react";
import { useState } from "react";
import * as apiService from "../services/api";
import type { GraphRAGContext } from "../types/retrieval";
import RetrievalResultCard, { type ResultView } from "./RetrievalResultCard";
import SeverityBadge from "./SeverityBadge";

function formatTs(v?: string | null): string {
  if (!v) return "—";
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? v : d.toISOString();
}

export default function GraphRAGContextView({
  context,
  onOpenEvent,
  onClose,
}: {
  context: GraphRAGContext;
  onOpenEvent?: (eventId: string) => void;
  onClose?: () => void;
}) {
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  function download(evidenceId: string, filename: string) {
    setDownloading(true);
    setDownloadError(null);
    apiService
      .downloadEvidence(evidenceId, filename)
      .catch((e: Error) => setDownloadError(e.message))
      .finally(() => setDownloading(false));
  }

  const evidenceViews: ResultView[] = context.evidence.map((h) => ({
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

  return (
    <div className="panel p-4 space-y-5 border-accent-cyan/30 mb-5">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-base-700 pb-3">
        <div>
          <p className="text-[11px] uppercase tracking-wider text-sky-300 font-semibold">
            Grounded GraphRAG Context (Hybrid Semantic + Graph Provenance)
          </p>
          <h3 className="text-sm font-semibold text-slate-100 mt-1">Query: &ldquo;{context.query}&rdquo;</h3>
        </div>
        {onClose && (
          <button onClick={onClose} className="text-slate-500 hover:text-slate-300" title="Close GraphRAG Context">
            <X size={16} />
          </button>
        )}
      </div>

      {context.retrieval_metadata.degraded && (
        <div className="text-xs text-status-suspicious bg-status-suspicious/10 border border-status-suspicious/25 rounded px-3 py-2 flex items-center gap-2">
          <AlertTriangle size={14} className="shrink-0" />
          <span>
            Degraded retrieval: {context.retrieval_metadata.semantic.status === "unavailable"
              ? `semantic leg unavailable (${context.retrieval_metadata.semantic.message ?? context.retrieval_metadata.semantic.reason})`
              : `graph leg unavailable (${context.retrieval_metadata.graph.reason})`}
            . Showing grounded context from the active leg.
          </span>
        </div>
      )}

      {downloadError && (
        <div className="text-xs text-status-critical bg-status-critical/10 border border-status-critical/25 rounded px-3 py-2">
          {downloadError}
        </div>
      )}

      {/* 1. Attack Paths */}
      <div className="space-y-2">
        <h4 className="text-xs uppercase tracking-wide text-slate-400 flex items-center gap-1.5">
          <GitBranch size={13} className="text-accent-cyan" /> Attack Paths ({context.attack_paths.length})
        </h4>
        {context.attack_paths.length === 0 ? (
          <p className="text-xs text-slate-500">No multi-hop attack chains found for this query.</p>
        ) : (
          <div className="space-y-2">
            {context.attack_paths.map((p) => (
              <div key={p.path_id} className="bg-base-900 border border-base-700 rounded p-3 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <SeverityBadge severity={p.max_severity} />
                  <span className="text-[11px] font-mono text-slate-500">
                    {p.steps.length} hops &middot; score {p.score.toFixed(2)}
                  </span>
                </div>
                <p className="text-xs font-mono text-slate-200 break-all">{p.summary}</p>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 2. Entities & Relationships */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="space-y-2">
          <h4 className="text-xs uppercase tracking-wide text-slate-400 flex items-center gap-1.5">
            <ShieldAlert size={13} className="text-accent-cyan" /> Relevant Entities ({context.entities.length})
          </h4>
          {context.entities.length === 0 ? (
            <p className="text-xs text-slate-500">No entities matched.</p>
          ) : (
            <div className="space-y-1.5 max-h-60 overflow-y-auto">
              {context.entities.map((e) => (
                <div key={e.id} className="bg-base-900 border border-base-700 rounded px-3 py-2 flex items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <span className="text-[10px] uppercase text-slate-500 mr-1.5">{e.entity_type}</span>
                    <span className="font-mono text-slate-200 break-all">{e.name}</span>
                    {e.roles.length > 0 && (
                      <span className="ml-2 text-[10px] text-slate-500 font-mono">({e.roles.join(", ")})</span>
                    )}
                  </div>
                  <SeverityBadge severity={e.max_severity} />
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-2">
          <h4 className="text-xs uppercase tracking-wide text-slate-400 flex items-center gap-1.5">
            <Network size={13} className="text-accent-cyan" /> Relevant Relationships ({context.relationships.length})
          </h4>
          {context.relationships.length === 0 ? (
            <p className="text-xs text-slate-500">No relationships matched.</p>
          ) : (
            <div className="space-y-1.5 max-h-60 overflow-y-auto">
              {context.relationships.map((r) => (
                <div key={r.id} className="bg-base-900 border border-base-700 rounded px-3 py-2 text-xs space-y-1">
                  <p className="font-mono text-slate-200 break-all">
                    {r.source_entity.name}{" "}
                    <span className="text-accent-cyan">-[{r.relationship_type}]-&gt;</span>{" "}
                    {r.target_entity.name}
                  </p>
                  <div className="flex items-center justify-between text-[11px] text-slate-500">
                    <span>{formatTs(r.timestamp)} &middot; conf {(r.confidence * 100).toFixed(0)}%</span>
                    {r.source_event_id && onOpenEvent && (
                      <button onClick={() => onOpenEvent(r.source_event_id as string)} className="text-accent-cyan hover:underline flex items-center gap-1">
                        <ExternalLink size={11} /> Event
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* 3. Timeline */}
      <div className="space-y-2">
        <h4 className="text-xs uppercase tracking-wide text-slate-400 flex items-center gap-1.5">
          <Clock size={13} className="text-accent-cyan" /> Grounded Timeline ({context.timeline.length})
        </h4>
        {context.timeline.length === 0 ? (
          <p className="text-xs text-slate-500">No timeline events matched.</p>
        ) : (
          <div className="space-y-1.5 max-h-64 overflow-y-auto">
            {context.timeline.map((ev) => (
              <div key={ev.id} className="bg-base-900 border border-base-700 rounded px-3 py-2 text-xs flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <SeverityBadge severity={ev.severity} />
                  <span className="font-mono text-[11px] text-slate-400">{formatTs(ev.timestamp)}</span>
                  <span className="font-mono text-slate-200">{ev.event_type || "event"}</span>
                  {ev.host && <span className="text-slate-400">host={ev.host}</span>}
                  {ev.process_name && <span className="font-mono text-slate-300">{ev.process_name}</span>}
                </div>
                {onOpenEvent && (
                  <button onClick={() => onOpenEvent(ev.id)} className="text-[11px] text-accent-cyan hover:underline flex items-center gap-1">
                    <ExternalLink size={11} /> Inspect
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 4. Retrieved Evidence */}
      <div className="space-y-2">
        <h4 className="text-xs uppercase tracking-wide text-slate-400">
          Retrieved Evidence ({evidenceViews.length})
        </h4>
        {evidenceViews.length === 0 ? (
          <p className="text-xs text-slate-500">No ranked evidence items returned for this query.</p>
        ) : (
          <div className="space-y-2">
            {evidenceViews.map((v) => (
              <RetrievalResultCard key={v.key} r={v} onDownload={download} onOpenEvent={onOpenEvent} downloading={downloading} />
            ))}
          </div>
        )}
      </div>

      {/* 5. Provenance & Source IDs */}
      <div className="space-y-2 border-t border-base-700 pt-3">
        <h4 className="text-xs uppercase tracking-wide text-slate-400 flex items-center gap-1.5">
          <FileCheck2 size={13} className="text-accent-cyan" /> Provenance &amp; Source IDs
        </h4>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] font-mono bg-base-900 border border-base-700 rounded p-3 text-slate-400">
          <div>event_ids: {(context.source_ids.event_ids ?? []).length}</div>
          <div>relationship_ids: {(context.source_ids.relationship_ids ?? []).length}</div>
          <div>entity_ids: {(context.source_ids.entity_ids ?? []).length}</div>
          <div>evidence_ids: {(context.source_ids.evidence_ids ?? []).length}</div>
        </div>
        {context.evidence_sources.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {context.evidence_sources.map((es) => (
              <button
                key={es.id}
                onClick={() => download(es.id, es.original_filename)}
                disabled={downloading}
                className="inline-flex items-center gap-1.5 text-[11px] px-2.5 py-1 rounded border border-base-700 text-slate-300 hover:border-accent-cyan/50"
                title={`SHA-256: ${es.sha256}`}
              >
                <Download size={11} /> {es.original_filename} ({es.sha256.slice(0, 10)}…)
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
