import type { InvestigationStatus } from "../types";

const STYLES: Record<InvestigationStatus, string> = {
  New: "bg-accent-blue/10 text-accent-blue border-accent-blue/25",
  Investigating: "bg-status-suspicious/15 text-status-suspicious border-status-suspicious/30",
  Contained: "bg-status-info/10 text-status-info border-status-info/25",
  Resolved: "bg-status-safe/10 text-status-safe border-status-safe/25",
  Archived: "bg-base-700/40 text-slate-500 border-base-600",
};

export default function StatusBadge({ status }: { status: InvestigationStatus }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${STYLES[status]}`}>
      {status}
    </span>
  );
}
