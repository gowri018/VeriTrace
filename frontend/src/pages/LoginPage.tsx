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
      <div className="w-full max-w-sm">
        <div className="flex items-center gap-2 justify-center mb-8">
          <Activity size={22} className="text-accent-cyan" />
          <span className="text-lg font-semibold text-slate-100 tracking-tight">VeriTrace</span>
        </div>

        <form onSubmit={handleSubmit} className="panel p-6 space-y-4">
          <div>
            <h1 className="text-sm font-medium text-slate-200">Analyst Sign In</h1>
            <p className="text-xs text-slate-500 mt-0.5">Digital forensic investigation console</p>
          </div>

          {error && (
            <div className="text-xs text-status-critical bg-status-critical/10 border border-status-critical/25 rounded px-3 py-2">
              {error}
            </div>
          )}

          <div className="space-y-1">
            <label className="text-xs text-slate-400">Email</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full bg-base-900 border border-base-700 rounded px-3 py-2 text-sm text-slate-200 focus:outline-none focus:border-accent-blue/50"
              placeholder="you@organization.com"
              autoComplete="username"
            />
          </div>

          <div className="space-y-1">
            <label className="text-xs text-slate-400">Password</label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full bg-base-900 border border-base-700 rounded px-3 py-2 text-sm text-slate-200 focus:outline-none focus:border-accent-blue/50"
              placeholder="••••••••"
              autoComplete="current-password"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full bg-accent-blue/90 hover:bg-accent-blue text-white text-sm font-medium rounded py-2 flex items-center justify-center gap-2 transition-colors disabled:opacity-60"
          >
            {loading && <Loader2 size={14} className="animate-spin" />}
            Sign In
          </button>
        </form>
      </div>
    </div>
  );
}
