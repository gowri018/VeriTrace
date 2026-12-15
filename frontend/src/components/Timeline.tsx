import type { ForensicEvent, TriageVerifiedStatus } from "../types";
import EmptyState from "./EmptyState";
import SeverityBadge from "./SeverityBadge";

const TRIAGE_LABELS: Record<Exclude<TriageVerifiedStatus, "UNREVIEWED">, { label: string; cls: string }> = {
  CONFIRMED: {
    label: "Triage Confirmed",
    cls: "bg-sky-500/15 text-sky-300 border-sky-400/35",
  },
  NEEDS_REVIEW: {
    label: "Needs Review",
    cls: "bg-amber-500/15 text-amber-300 border-amber-400/35",
  },
  FALSE_POSITIVE: {
    label: "False Positive",
    cls: "bg-slate-700/40 text-slate-400 border-slate-600/50",
  },
};

export default function Timeline({ events, onSelect }: { events: ForensicEvent[]; onSelect: (e: ForensicEvent) => void }) {
  if (events.length === 0) {
    return <EmptyState title="No events on this timeline yet" description="Upload evidence to populate the chronological view." />;
  }

  return (
    <div className="relative pl-6">
      <div className="absolute left-[7px] top-1 bottom-1 w-px bg-base-700" />
      <div className="space-y-4">
        {events.map((event) => {
          const tv = event.triage_verified && event.triage_verified !== "UNREVIEWED" ? TRIAGE_LABELS[event.triage_verified] : null;
          return (
            <button
              key={event.id}
              onClick={() => onSelect(event)}
              className="relative block w-full text-left panel panel-hover px-4 py-3"
            >
              <span className="absolute -left-6 top-4 w-2.5 h-2.5 rounded-full bg-base-600 border-2 border-base-900" />
              <div className="flex items-center justify-between gap-2 mb-1">
                <span className="text-xs font-mono text-slate-500">
                  {event.timestamp ? new Date(event.timestamp).toLocaleString() : "Unknown time"}
                </span>
                <div className="flex items-center gap-2">
                  {tv && (
                    <span className={`text-[10px] font-medium px-2 py-0.5 rounded-full border ${tv.cls}`}>
                      {tv.label}
                    </span>
                  )}
                  <SeverityBadge severity={event.severity} />
                </div>
              </div>
              <p className="text-sm text-slate-200">
                {event.event_type ?? "Unclassified event"}
                {event.process_name && <span className="text-slate-500"> &middot; {event.process_name}</span>}
              </p>
              <p className="text-xs text-slate-500 mt-0.5">
                {event.host ?? "unknown host"} {event.user && `\u00b7 ${event.user}`}
              </p>
            </button>
          );
        })}
      </div>
    </div>
  );
}
