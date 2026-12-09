import type { LucideIcon } from "lucide-react";

interface Props {
  label: string;
  value: number | string;
  icon: LucideIcon;
  accent?: "cyan" | "amber" | "red" | "default";
}

const ACCENTS: Record<string, string> = {
  cyan: "text-accent-cyan",
  amber: "text-status-suspicious",
  red: "text-status-critical",
  default: "text-slate-300",
};

export default function MetricCard({ label, value, icon: Icon, accent = "default" }: Props) {
  return (
    <div className="panel panel-hover p-4 flex items-start justify-between">
      <div>
        <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
        <p className="text-2xl font-semibold mt-1 text-slate-100">{value}</p>
      </div>
      <Icon size={20} className={ACCENTS[accent]} />
    </div>
  );
}
