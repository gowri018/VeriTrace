import { Download, ExternalLink, GitBranch } from "lucide-react";
import SeverityBadge from "./SeverityBadge";
import type { PathStep } from "../types/retrieval";
import type { Severity } from "../types";

const SEVERITIES: readonly string[] = ["critical", "high", "medium", "low", "informational"];

// One shape for all three modes, built by RetrievalPanel from the response.
export interface ResultView {
  key: string;
  rank: number;
  scoreLabel: string; // "hybrid score" | "similarity" | "graph score"
  score: number;
  scoreParts?: { label: string; value: number }[];
  content: string;
  timestamp: string | null;
  eventType: string | null;
  host: string | null;
  user: string | null;
  severity: string | null;
  sources?: string[]; // which legs returned it (hybrid)
  reasons?: { kind: string; detail: string }[];
  path?: PathStep[];
  sourceType?: string; // forensic_event | relationship
  eventId: string | null; // the Phase 1 event that evidences this result
  rawEventId?: string | null;
  sourceFile?: string | null;
  graphLine?: { entity: string; relationship: string | null; connected: string | null };
  evidence: { id: string; filename: string; sha256: string };
}

function formatTime(value: string): string {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : d.toISOString();
}

function PathLine({ path }: { path: PathStep[] }) {
  if (path.length === 0) return null;
  return (
    <div className="flex flex-wrap items-center gap-1 text-[11px] text-slate-400">
      <GitBranch size={11} className="text-slate-600" />
      <span className="font-mono">{path[0].from_entity.name}</span>
      {path.map((s) => (
        <span key={s.relationship.id} className="flex items-center gap-1">
          <span className="text-slate-600">
            {s.direction === "forward" ? "—" : "←"}[{s.relationship.relationship_type}]{s.direction === "forward" ? "→" : "—"}
          </span>
          <span className="font-mono">{s.to_entity.name}</span>
        </span>
      ))}
    </div>
  );
}

export default function RetrievalResultCard({
  r,
  onDownload,
  onOpenEvent,
  downloading,
}: {
  r: ResultView;
  onDownload: (evidenceId: string, filename: string) => void;
  onOpenEvent?: (eventId: string) => void;
  downloading: boolean;
}) {
  return (
    <div className="panel p-4 space-y-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[11px] text-slate-600 font-mono">#{r.rank}</span>
        {r.severity && SEVERITIES.includes(r.severity) && <SeverityBadge severity={r.severity as Severity} />}
        {r.eventType && <span className="text-xs text-slate-300">{r.eventType}</span>}
        {r.host && <span className="text-[11px] text-slate-500">host {r.host}</span>}
        {r.user && <span className="text-[11px] text-slate-500">user {r.user}</span>}
        {r.sourceType && <span className="text-[10px] uppercase tracking-wide text-slate-600">{r.sourceType.replace("_", " ")}</span>}
        {r.timestamp && <span className="text-[11px] text-slate-600">{formatTime(r.timestamp)}</span>}
        <span className="ml-auto text-xs text-accent-cyan font-mono" title="A ranking signal, not a probability">
          {r.scoreLabel} {r.score.toFixed(3)}
        </span>
      </div>

      {r.sources && r.sources.length > 0 && (
        <div className="flex gap-1.5">
          {r.sources.map((s) => (
            <span key={s} className="text-[10px] uppercase tracking-wide border border-base-600 rounded px-1.5 py-0.5 text-slate-500">
              {s}
            </span>
          ))}
        </div>
      )}

      <pre className="text-xs text-slate-300 font-mono whitespace-pre-wrap break-words bg-base-900 border border-base-700 rounded p-2.5 max-h-40 overflow-auto">
        {r.content}
      </pre>

      {r.graphLine && (
        <p className="text-[11px] text-slate-400">
          entity <span className="font-mono">{r.graphLine.entity}</span>
          {r.graphLine.relationship && <> &middot; relationship <span className="font-mono">{r.graphLine.relationship}</span></>}
          {r.graphLine.connected && <> &middot; connected to <span className="font-mono">{r.graphLine.connected}</span></>}
        </p>
      )}
      {r.path && <PathLine path={r.path} />}

      {r.scoreParts && (
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-500 font-mono">
          {r.scoreParts.map((p) => (
            <span key={p.label}>
              {p.label} {p.value.toFixed(3)}
            </span>
          ))}
        </div>
      )}

      {r.reasons && r.reasons.length > 0 && (
        <ul className="text-[11px] text-slate-500 list-disc pl-4 space-y-0.5">
          {r.reasons.map((x, i) => (
            <li key={`${x.kind}-${i}`}>{x.detail}</li>
          ))}
        </ul>
      )}

      <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-base-700 text-[11px] text-slate-500">
        <span>Evidence</span>
        <span className="text-slate-300">{r.evidence.filename}</span>
        <span className="font-mono text-slate-600 break-all" title={r.evidence.sha256}>
          sha256 {r.evidence.sha256}
        </span>
        {r.sourceFile && <span className="font-mono text-slate-600" title="source file recorded on the event">{r.sourceFile}</span>}
        {r.rawEventId && <span className="font-mono text-slate-600">raw event {r.rawEventId}</span>}
        {r.eventId && onOpenEvent && (
          <button
            onClick={() => onOpenEvent(r.eventId as string)}
            className="ml-auto flex items-center gap-1 px-2 py-1 rounded border border-base-600 text-slate-300 hover:border-accent-blue/50"
          >
            <ExternalLink size={11} /> Event
          </button>
        )}
        <button
          onClick={() => onDownload(r.evidence.id, r.evidence.filename)}
          disabled={downloading}
          className={`${r.eventId && onOpenEvent ? "" : "ml-auto "}flex items-center gap-1 px-2 py-1 rounded border border-base-600 text-slate-300 hover:border-accent-blue/50 disabled:opacity-40`}
        >
          <Download size={11} /> Original
        </button>
      </div>
    </div>
  );
}
