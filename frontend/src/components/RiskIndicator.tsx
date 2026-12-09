import type { Severity } from "../types";

const COLORS: Record<Severity, string> = {
  critical: "bg-status-critical",
  high: "bg-status-suspicious",
  medium: "bg-amber-400",
  low: "bg-status-safe",
  informational: "bg-status-info",
};

export default function RiskIndicator({ score }: { score: number }) {
  const severity: Severity = score >= 70 ? "critical" : score >= 45 ? "high" : score >= 20 ? "medium" : score > 0 ? "low" : "informational";
  return (
    <div className="flex items-center gap-2 w-28">
      <div className="flex-1 h-1.5 bg-base-700 rounded-full overflow-hidden">
        <div className={`h-full ${COLORS[severity]}`} style={{ width: `${score}%` }} />
      </div>
      <span className="text-xs text-slate-500 w-7 text-right">{score}</span>
    </div>
  );
}
