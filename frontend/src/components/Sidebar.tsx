import {
  Activity,
  AlertOctagon,
  Bot,
  Clock,
  FileSearch,
  FlaskConical,
  FolderSearch,
  LayoutDashboard,
  Network,
  Settings2,
  ShieldCheck,
  Swords,
} from "lucide-react";
import { NavLink } from "react-router-dom";

const NAV = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/investigations", label: "Investigations", icon: FolderSearch },
  { to: "/evidence", label: "Evidence", icon: FileSearch },
  { to: "/timeline", label: "Timeline", icon: Clock },
  { to: "/attack-graph", label: "Attack Graph", icon: Network },
  { to: "/findings", label: "Findings", icon: AlertOctagon },
  { to: "/mitre", label: "MITRE ATT&CK", icon: Swords },
  { to: "/agents", label: "Agents", icon: Bot },
  { to: "/verification", label: "Verification", icon: ShieldCheck },
  { to: "/evaluation", label: "Evaluation", icon: FlaskConical },
  { to: "/audit", label: "Audit & System", icon: Settings2 },
];

export default function Sidebar() {
  return (
    <aside className="w-64 shrink-0 m-3 mr-0 rounded-3xl panel flex flex-col overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-700/45 flex items-start gap-3">
        <div className="w-9 h-9 rounded-2xl bg-gradient-to-br from-indigo-500/25 to-sky-400/20 border border-sky-400/35 flex items-center justify-center shrink-0 mt-0.5 shadow-indigoGlow">
          <Activity size={18} className="text-sky-300" />
        </div>
        <div className="min-w-0">
          <span className="font-bold text-base text-slate-50 tracking-tight block leading-none">
            TRACE
          </span>
          <span className="text-[10px] text-slate-400 leading-snug mt-1 block">
            Agentic Graph Security Framework
          </span>
        </div>
      </div>

      <nav className="flex-1 py-4 px-3 space-y-1 overflow-y-auto">
        {NAV.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            className={({ isActive }) =>
              `flex items-center gap-3 px-3.5 py-2.5 rounded-full text-[13px] transition-all duration-200 ${
                isActive
                  ? "bg-gradient-to-r from-indigo-500/25 to-sky-500/15 text-sky-300 border border-sky-400/35 font-semibold shadow-sm"
                  : "text-slate-400 hover:bg-base-800/70 hover:text-slate-100 border border-transparent"
              }`
            }
          >
            <item.icon size={15} />
            <span>{item.label}</span>
          </NavLink>
        ))}
      </nav>

      <div className="mx-3 mb-3 px-4 py-3 rounded-2xl bg-base-950/60 border border-slate-700/45 text-[11px] text-slate-400 flex items-center justify-between">
        <div>
          <span className="font-medium text-slate-200 block">TRACE Engine</span>
          <span className="text-[10px] text-slate-500">GraphRAG &middot; 5 Agents &middot; Z3</span>
        </div>
        <span className="relative flex h-2.5 w-2.5" title="Operational">
          <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-sky-400 opacity-50" />
          <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-sky-400" />
        </span>
      </div>
    </aside>
  );
}
