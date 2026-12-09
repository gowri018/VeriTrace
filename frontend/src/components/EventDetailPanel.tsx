import { Code2, X } from "lucide-react";
import { useEffect, useState } from "react";
import * as apiService from "../services/api";
import type { ForensicEventDetail } from "../types";
import ErrorState from "./ErrorState";
import LoadingState from "./LoadingState";
import SeverityBadge from "./SeverityBadge";

interface Props {
  investigationId: string;
  eventId: string;
  onClose: () => void;
}

const FIELD_LABELS: [keyof ForensicEventDetail, string][] = [
  ["timestamp", "Timestamp"],
  ["event_type", "Event Type"],
  ["host", "Host"],
  ["user", "User"],
  ["process_name", "Process"],
  ["parent_process", "Parent Process"],
  ["command_line", "Command Line"],
  ["source_ip", "Source IP"],
  ["source_port", "Source Port"],
  ["destination_ip", "Destination IP"],
  ["destination_port", "Destination Port"],
  ["protocol", "Protocol"],
  ["file_path", "File Path"],
  ["event_id", "Event ID"],
  ["provider", "Provider"],
  ["log_source", "Log Source"],
];

export default function EventDetailPanel({ investigationId, eventId, onClose }: Props) {
  const [event, setEvent] = useState<ForensicEventDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showRaw, setShowRaw] = useState(false);

  const load = () => {
    setError(null);
    setEvent(null);
    apiService.getEventDetail(investigationId, eventId).then(setEvent).catch((e) => setError(e.message));
  };
  useEffect(load, [investigationId, eventId]);

  return (
    <div className="fixed inset-0 bg-black/50 z-40 flex justify-end" onClick={onClose}>
      <div className="w-full max-w-md h-full bg-base-900 border-l border-base-700 overflow-y-auto" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between p-4 border-b border-base-700 sticky top-0 bg-base-900">
          <p className="text-sm font-medium text-slate-100">Event Detail</p>
          <button onClick={onClose} className="text-slate-500 hover:text-slate-300"><X size={16} /></button>
        </div>

        {error && <ErrorState message={error} onRetry={load} />}
        {!error && !event && <LoadingState />}

        {event && (
          <div className="p-4 space-y-5">
            <div className="flex items-center justify-between">
              <SeverityBadge severity={event.severity} />
              <span className="text-xs text-slate-500">Risk score: {event.risk_score}</span>
            </div>

            <div>
              <p className="text-xs text-slate-500 mb-2 uppercase tracking-wide">Normalized Evidence</p>
              <dl className="space-y-2">
                {FIELD_LABELS.map(([key, label]) =>
                  event[key] ? (
                    <div key={String(key)} className="flex flex-col gap-0.5">
                      <dt className="text-[11px] text-slate-600">{label}</dt>
                      <dd className="text-xs text-slate-300 font-mono break-all">{String(event[key])}</dd>
                    </div>
                  ) : null
                )}
              </dl>
            </div>

            {(event.hashes && Object.keys(event.hashes).length > 0) && (
              <div>
                <p className="text-xs text-slate-500 mb-2 uppercase tracking-wide">Hashes</p>
                <dl className="space-y-2">
                  {Object.entries(event.hashes).map(([algo, value]) => (
                    <div key={algo} className="flex flex-col gap-0.5">
                      <dt className="text-[11px] text-slate-600">{algo.toUpperCase()}</dt>
                      <dd className="text-xs text-slate-300 font-mono break-all">{value}</dd>
                    </div>
                  ))}
                </dl>
              </div>
            )}

            {event.triage_reasons.length > 0 && (
              <div>
                <p className="text-xs text-slate-500 mb-2 uppercase tracking-wide">Rule-Based Initial Triage</p>
                <p className="text-[11px] text-slate-600 mb-2">
                  Initial forensic prioritization score, not statistically calibrated{event.rule_version ? ` — rule set ${event.rule_version}` : ""}.
                </p>
                <ul className="space-y-1.5">
                  {event.triage_reasons.map((r, i) => (
                    <li key={i} className="text-xs text-slate-400 flex gap-2">
                      <span className="text-status-suspicious">&bull;</span> {r}
                    </li>
                  ))}
                </ul>
                {event.matched_rules.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 mt-2">
                    {event.matched_rules.map((rule) => (
                      <span key={rule} className="text-[10px] font-mono text-slate-500 border border-base-700 rounded px-1.5 py-0.5">
                        {rule}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}

            <div>
              <p className="text-xs text-slate-500 mb-2 uppercase tracking-wide">Provenance</p>
              <dl className="space-y-2">
                <div className="flex flex-col gap-0.5">
                  <dt className="text-[11px] text-slate-600">Source File</dt>
                  <dd className="text-xs text-slate-300 font-mono break-all">{event.source_file ?? "—"}</dd>
                </div>
                {event.raw_event_id && (
                  <div className="flex flex-col gap-0.5">
                    <dt className="text-[11px] text-slate-600">Raw Record ID</dt>
                    <dd className="text-xs text-slate-300 font-mono break-all">{event.raw_event_id}</dd>
                  </div>
                )}
              </dl>
            </div>

            <div>
              <button
                onClick={() => setShowRaw((s) => !s)}
                className="flex items-center gap-1.5 text-xs text-slate-500 hover:text-accent-cyan"
              >
                <Code2 size={13} /> {showRaw ? "Hide" : "Show"} Raw Evidence
              </button>
              {showRaw && (
                <pre className="mt-2 bg-base-950 border border-base-700 rounded p-3 text-[11px] text-slate-400 overflow-x-auto max-h-64 overflow-y-auto">
                  {JSON.stringify(event.raw_event, null, 2)}
                </pre>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
