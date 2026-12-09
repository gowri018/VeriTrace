import { LogOut, ShieldAlert, User } from "lucide-react";
import { useAuth } from "../contexts/AuthContext";

export default function Topbar() {
  const { user, logout } = useAuth();
  return (
    <header className="h-14 shrink-0 border-b border-base-700 bg-base-900/80 backdrop-blur flex items-center justify-between px-5">
      <div className="flex items-center gap-2 text-xs text-slate-500">
        <ShieldAlert size={14} className="text-status-suspicious" />
        Rule-Based Initial Triage active
      </div>
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2 text-sm text-slate-300">
          <User size={15} className="text-slate-500" />
          {user?.full_name ?? "Analyst"}
        </div>
        <button onClick={logout} className="text-slate-500 hover:text-status-critical transition-colors" title="Sign out">
          <LogOut size={16} />
        </button>
      </div>
    </header>
  );
}
