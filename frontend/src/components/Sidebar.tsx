import {
  Activity, AlertOctagon, Bot, FileSearch, FolderSearch, LayoutDashboard,
  Network, Settings, ShieldCheck, Swords, Clock,
} from "lucide-react";
import { NavLink } from "react-router-dom";

const NAV = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/investigations", label: "Investigations", icon: FolderSearch },
  { to: "/evidence", label: "Evidence", icon: FileSearch },
  { to: "/timeline", label: "Timeline", icon: Clock },
  { to: "/attack-graph", label: "Attack Graph", icon: Network },
  { to: "/findings", label: "Findings", icon: AlertOctagon, phase2: true },
  { to: "/verification", label: "Verification", icon: ShieldCheck, phase2: true },
  { to: "/mitre", label: "MITRE ATT&CK", icon: Swords, phase2: true },
  { to: "/agents", label: "Agents", icon: Bot, phase2: true },
  { to: "/settings", label: "System Settings", icon: Settings, phase2: true },
];

export default function Sidebar() {
  return (
    <aside className="w-56 shrink-0 bg-base-900 border-r border-base-700 flex flex-col">
      <div className="h-14 flex items-center gap-2 px-4 border-b border-base-700">
        <Activity size={18} className="text-accent-cyan" />
        <span className="font-semibold text-slate-100 tracking-tight">VeriTrace</span>
      </div>
      <nav className="flex-1 py-3 px-2 space-y-0.5 overflow-y-auto">
        {NAV.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            className={({ isActive }) =>
              `flex items-center justify-between gap-2 px-3 py-2 rounded text-sm transition-colors ${
                isActive ? "bg-accent-blue/10 text-accent-cyan" : "text-slate-400 hover:bg-base-800 hover:text-slate-200"
              }`
            }
          >
            <span className="flex items-center gap-2.5">
              <item.icon size={15} />
              {item.label}
            </span>
            {item.phase2 && <span className="text-[10px] text-slate-600 border border-base-600 rounded px-1">P2</span>}
          </NavLink>
        ))}
      </nav>
      <div className="p-3 border-t border-base-700 text-[10px] text-slate-600">
        VeriTrace Phase 1 &middot; Research Build
      </div>
    </aside>
  );
}
