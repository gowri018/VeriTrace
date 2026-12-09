import type { ForensicEvent } from "../types";
import EmptyState from "./EmptyState";
import SeverityBadge from "./SeverityBadge";

export default function Timeline({ events, onSelect }: { events: ForensicEvent[]; onSelect: (e: ForensicEvent) => void }) {
  if (events.length === 0) {
    return <EmptyState title="No events on this timeline yet" description="Upload evidence to populate the chronological view." />;
  }

  return (
    <div className="relative pl-6">
      <div className="absolute left-[7px] top-1 bottom-1 w-px bg-base-700" />
      <div className="space-y-4">
        {events.map((event) => (
          <button
            key={event.id}
            onClick={() => onSelect(event)}
            className="relative block w-full text-left panel panel-hover px-4 py-3"
          >
            <span className="absolute -left-6 top-4 w-2.5 h-2.5 rounded-full bg-base-600 border-2 border-base-900" />
            <div className="flex items-center justify-between mb-1">
              <span className="text-xs font-mono text-slate-500">
                {event.timestamp ? new Date(event.timestamp).toLocaleString() : "Unknown time"}
              </span>
              <SeverityBadge severity={event.severity} />
            </div>
            <p className="text-sm text-slate-200">
              {event.event_type ?? "Unclassified event"}
              {event.process_name && <span className="text-slate-500"> &middot; {event.process_name}</span>}
            </p>
            <p className="text-xs text-slate-500 mt-0.5">
              {event.host ?? "unknown host"} {event.user && `\u00b7 ${event.user}`}
            </p>
          </button>
        ))}
      </div>
    </div>
  );
}
