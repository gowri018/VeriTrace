import type { LucideIcon } from "lucide-react";

interface Props {
  label: string;
  value: number | string;
  icon: LucideIcon;
  accent?: "cyan" | "amber" | "red" | "default";
}

const ACCENTS: Record<string, { icon: string; ring: string }> = {
  cyan: { icon: "text-sky-300", ring: "bg-sky-500/15 border-sky-400/30" },
  amber: { icon: "text-amber-300", ring: "bg-amber-500/15 border-amber-400/30" },
  red: { icon: "text-rose-300", ring: "bg-rose-500/15 border-rose-400/30" },
  default: { icon: "text-indigo-300", ring: "bg-indigo-500/10 border-indigo-400/25" },
};

export default function MetricCard({ label, value, icon: Icon, accent = "default" }: Props) {
  const st = ACCENTS[accent] ?? ACCENTS.default;
  return (
    <div className="panel panel-hover p-4 flex items-center justify-between gap-3">
      <div>
        <p className="text-[11px] uppercase tracking-wider text-slate-400 font-medium">{label}</p>
        <p className="text-2xl font-bold mt-1 text-slate-50 tabular-nums tracking-tight">{value}</p>
      </div>
      <div className={`w-10 h-10 rounded-2xl border flex items-center justify-center shrink-0 ${st.ring}`}>
        <Icon size={18} className={st.icon} />
      </div>
    </div>
  );
}
