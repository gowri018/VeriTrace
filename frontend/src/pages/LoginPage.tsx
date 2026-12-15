import { Activity, Loader2 } from "lucide-react";
import { useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { useAuth } from "../contexts/AuthContext";

export default function LoginPage() {
  const { login, isAuthenticated } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  if (isAuthenticated) return <Navigate to="/" replace />;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await login(email, password, false);
      navigate("/");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-base-950 px-4">
      <div className="w-full max-w-md">
        <div className="flex items-center gap-3 justify-center mb-8">
          <div className="w-11 h-11 rounded-2xl bg-gradient-to-br from-indigo-500/25 to-sky-400/20 border border-sky-400/35 flex items-center justify-center shadow-indigoGlow">
            <Activity size={22} className="text-sky-300" />
          </div>
          <div>
            <span className="text-2xl font-bold text-slate-50 tracking-tight block leading-none">TRACE</span>
            <span className="text-[11px] text-slate-400 mt-1 block">
              An Agentic Graph-Based Framework for Unified Security Investigation
            </span>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="panel p-8 rounded-3xl space-y-5">
          <div>
            <h1 className="text-base font-semibold text-slate-50">Analyst Sign In</h1>
            <p className="text-xs text-slate-400 mt-1">Evidence-grounded multi-agent investigation console</p>
          </div>

          {error && (
            <div className="text-xs text-red-300 bg-red-500/10 border border-red-500/30 rounded-2xl px-4 py-2.5">
              {error}
            </div>
          )}

          <div className="space-y-1.5">
            <label className="text-xs text-slate-300 font-medium">Email</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="input-curvy w-full py-2.5 text-sm"
              placeholder="you@organization.com"
              autoComplete="username"
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-xs text-slate-300 font-medium">Password</label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="input-curvy w-full py-2.5 text-sm"
              placeholder="••••••••"
              autoComplete="current-password"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="btn-primary w-full py-2.5 text-sm mt-2"
          >
            {loading && <Loader2 size={14} className="animate-spin" />}
            Sign In
          </button>
        </form>
      </div>
    </div>
  );
}
