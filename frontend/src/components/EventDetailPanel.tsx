import { CheckCircle2, Code2, HelpCircle, ShieldOff, X } from "lucide-react";
import { useEffect, useState } from "react";
import * as apiService from "../services/api";
import type { ForensicEvent, ForensicEventDetail, TriageVerifiedStatus } from "../types";
import ErrorState from "./ErrorState";
import LoadingState from "./LoadingState";
import SeverityBadge from "./SeverityBadge";

interface Props {
  investigationId: string;
  eventId: string;
  onClose: () => void;
  onTriageUpdated?: (updated: ForensicEvent) => void;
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

export default function EventDetailPanel({ investigationId, eventId, onClose, onTriageUpdated }: Props) {
  const [event, setEvent] = useState<ForensicEventDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showRaw, setShowRaw] = useState(false);
  const [triageNote, setTriageNote] = useState("");
  const [savingTriage, setSavingTriage] = useState(false);
  const [triageError, setTriageError] = useState<string | null>(null);

  const load = () => {
    setError(null);
    setEvent(null);
    setTriageError(null);
    apiService
      .getEventDetail(investigationId, eventId)
      .then((ev) => {
        setEvent(ev);
        setTriageNote(ev.triage_verified_note ?? "");
      })
      .catch((e) => setError(e.message));
  };
  useEffect(load, [investigationId, eventId]);

  async function handleTriageVerify(status: TriageVerifiedStatus) {
    if (!event) return;
    setSavingTriage(true);
    setTriageError(null);
    try {
      const updated = await apiService.verifyEventTriage(investigationId, eventId, {
        triage_verified: status,
        triage_verified_note: triageNote.trim() || undefined,
      });
      setEvent({ ...event, ...updated });
      onTriageUpdated?.(updated);
    } catch (e) {
      setTriageError((e as Error).message);
    } finally {
      setSavingTriage(false);
    }
  }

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
                <p className="text-xs text-slate-400 mb-2 uppercase tracking-wide">Telemetry Risk Indicators</p>
                <p className="text-[11px] text-slate-500 mb-2">
                  Initial forensic prioritization heuristic, not statistically calibrated{event.rule_version ? ` — pattern set ${event.rule_version}` : ""}.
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

            <div className="p-3.5 rounded-2xl bg-base-800/60 border border-slate-700/60 space-y-3">
              <div className="flex items-center justify-between">
                <p className="text-xs text-slate-300 font-medium uppercase tracking-wide">Human Triage Verification</p>
                <span
                  className={`text-[10px] font-semibold px-2.5 py-0.5 rounded-full border ${
                    event.triage_verified === "CONFIRMED"
                      ? "bg-sky-500/15 text-sky-300 border-sky-400/35"
                      : event.triage_verified === "NEEDS_REVIEW"
                      ? "bg-amber-500/15 text-amber-300 border-amber-400/35"
                      : event.triage_verified === "FALSE_POSITIVE"
                      ? "bg-slate-700/50 text-slate-300 border-slate-600/60"
                      : "bg-base-900 text-slate-500 border-slate-700/50"
                  }`}
                >
                  {event.triage_verified ?? "UNREVIEWED"}
                </span>
              </div>
              {event.triage_verified_at && (
                <p className="text-[11px] text-slate-500">
                  Last reviewed {new Date(event.triage_verified_at).toLocaleString()}
                </p>
              )}
              {triageError && (
                <p className="text-xs text-status-critical bg-status-critical/10 border border-status-critical/25 rounded-lg px-2.5 py-1.5">
                  {triageError}
                </p>
              )}
              <input
                value={triageNote}
                onChange={(e) => setTriageNote(e.target.value)}
                placeholder="Verification rationale or analyst note (optional)..."
                className="input-curvy w-full text-xs"
              />
              <div className="grid grid-cols-3 gap-2">
                <button
                  type="button"
                  disabled={savingTriage}
                  onClick={() => handleTriageVerify("CONFIRMED")}
                  className="flex items-center justify-center gap-1 text-[11px] font-medium px-2 py-1.5 rounded-xl border border-sky-400/35 bg-sky-500/15 text-sky-300 hover:bg-sky-500/25 disabled:opacity-50 transition-colors"
                >
                  <CheckCircle2 size={12} /> Confirm
                </button>
                <button
                  type="button"
                  disabled={savingTriage}
                  onClick={() => handleTriageVerify("NEEDS_REVIEW")}
                  className="flex items-center justify-center gap-1 text-[11px] font-medium px-2 py-1.5 rounded-xl border border-amber-400/35 bg-amber-500/15 text-amber-300 hover:bg-amber-500/25 disabled:opacity-50 transition-colors"
                >
                  <HelpCircle size={12} /> Review
                </button>
                <button
                  type="button"
                  disabled={savingTriage}
                  onClick={() => handleTriageVerify("FALSE_POSITIVE")}
                  className="flex items-center justify-center gap-1 text-[11px] font-medium px-2 py-1.5 rounded-xl border border-slate-600/60 bg-slate-700/30 text-slate-300 hover:bg-slate-700/50 disabled:opacity-50 transition-colors"
                >
                  <ShieldOff size={12} /> False Pos.
                </button>
              </div>
            </div>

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
