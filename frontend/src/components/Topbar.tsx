import { LogOut, ShieldCheck, User } from "lucide-react";
import { useAuth } from "../contexts/AuthContext";

export default function Topbar() {
  const { user, logout } = useAuth();
  return (
    <header className="h-14 shrink-0 mx-6 mt-3 px-5 rounded-2xl panel flex items-center justify-between gap-4">
      <div className="flex items-center gap-2.5 text-xs min-w-0">
        <span className="inline-flex items-center gap-2 px-3.5 py-1 rounded-full bg-indigo-500/10 border border-indigo-400/25 text-sky-200 font-medium truncate">
          <ShieldCheck size={13} className="text-sky-300 shrink-0" />
          <span className="truncate">An Agentic Graph-Based Framework for Unified Security Investigation</span>
        </span>
      </div>
      <div className="flex items-center gap-2.5 shrink-0">
        <div className="flex items-center gap-2 text-slate-100 bg-base-950/75 border border-slate-700/50 rounded-full px-3.5 py-1.5">
          <div className="w-5 h-5 rounded-full bg-indigo-500/20 flex items-center justify-center">
            <User size={12} className="text-sky-300" />
          </div>
          <span className="text-xs font-medium">{user?.full_name ?? "Analyst"}</span>
        </div>
        <button
          onClick={logout}
          className="text-slate-400 hover:text-rose-300 transition-all p-2 rounded-full border border-transparent hover:border-rose-500/30 hover:bg-rose-500/10"
          title="Sign out"
        >
          <LogOut size={15} />
        </button>
      </div>
    </header>
  );
}
