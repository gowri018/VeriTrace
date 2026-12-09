import type { Severity } from "../types";

const STYLES: Record<Severity, string> = {
  critical: "bg-status-critical/15 text-status-critical border-status-critical/30",
  high: "bg-status-suspicious/15 text-status-suspicious border-status-suspicious/30",
  medium: "bg-amber-400/10 text-amber-300 border-amber-400/25",
  low: "bg-status-safe/10 text-status-safe border-status-safe/25",
  informational: "bg-status-info/10 text-status-info border-status-info/25",
};

export default function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border capitalize ${STYLES[severity]}`}>
      {severity}
    </span>
  );
}
