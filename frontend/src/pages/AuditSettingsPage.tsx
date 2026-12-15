import { Shield, Settings2 } from "lucide-react";
import { useEffect, useState } from "react";
import * as apiService from "../services/api";
import ErrorState from "../components/ErrorState";
import LoadingState from "../components/LoadingState";
import PageHeader from "../components/PageHeader";
import type { AuditLogOut, SystemCapabilitiesOut } from "../types";

export default function AuditSettingsPage() {
  const [caps, setCaps] = useState<SystemCapabilitiesOut | null>(null);
  const [logs, setLogs] = useState<AuditLogOut[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError(null);
    Promise.all([apiService.getSystemCapabilities(), apiService.listAuditLogs()])
      .then(([c, l]) => {
        setCaps(c);
        setLogs(l);
      })
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  if (loading) return <LoadingState label="Loading system capabilities and audit trail" />;
  if (error) return <ErrorState message={error} onRetry={load} />;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Audit & System Configuration"
        description="Supported forensic formats, active backends, integrity guarantees, and persistent audit events"
      />

      {caps && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="panel p-4 space-y-3">
            <p className="text-xs uppercase tracking-wide text-slate-400 flex items-center gap-1.5">
              <Settings2 className="w-4 h-4 text-accent-cyan" /> Active Runtime Configuration
            </p>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="bg-base-950/60 border border-base-800 rounded p-2">
                <span className="text-slate-500 block">Environment</span>
                <span className="font-mono text-slate-200">{caps.environment}</span>
              </div>
              <div className="bg-base-950/60 border border-base-800 rounded p-2">
                <span className="text-slate-500 block">Parser Version</span>
                <span className="font-mono text-sky-300">{caps.parser_version}</span>
              </div>
              <div className="bg-base-950/60 border border-base-800 rounded p-2">
                <span className="text-slate-500 block">Graph Store</span>
                <span className="font-mono text-slate-200">{caps.graph_backend}</span>
              </div>
              <div className="bg-base-950/60 border border-base-800 rounded p-2">
                <span className="text-slate-500 block">Embedding Model</span>
                <span className="font-mono text-slate-200 truncate block">{caps.embedding_model}</span>
              </div>
              <div className="bg-base-950/60 border border-base-800 rounded p-2">
                <span className="text-slate-500 block">LLM Provider / Mode</span>
                <span className="font-mono text-slate-200">{caps.llm_provider} ({caps.llm_mode})</span>
              </div>
              <div className="bg-base-950/60 border border-base-800 rounded p-2">
                <span className="text-slate-500 block">Formal Verifier</span>
                <span className="font-mono text-sky-300">{caps.verifier_engine}</span>
              </div>
            </div>
            <p className="text-[11px] text-slate-400 bg-base-950/40 border border-base-800 rounded p-2.5">
              {caps.integrity_notice}
            </p>
          </div>

          <div className="panel p-4 space-y-2.5">
            <p className="text-xs uppercase tracking-wide text-slate-400">
              Evidence Parser Support Matrix
            </p>
            <div className="divide-y divide-base-800 text-xs">
              {caps.parsers.map((p) => (
                <div key={p.extension} className="py-2 flex items-start justify-between gap-3">
                  <div>
                    <p className="font-mono text-slate-100">{p.extension} — {p.format}</p>
                    <p className="text-[11px] text-slate-400">{p.notes}</p>
                  </div>
                  <span
                    className={`shrink-0 px-2 py-0.5 rounded border text-[10px] font-mono uppercase ${
                      p.support_level === "supported"
                        ? "bg-sky-500/15 text-sky-300 border-sky-400/40"
                        : p.support_level === "partially_supported"
                        ? "bg-amber-500/15 text-amber-300 border-amber-500/40"
                        : "bg-red-500/15 text-red-300 border-red-500/40"
                    }`}
                  >
                    {p.support_level}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      <div className="panel p-4 space-y-3">
        <p className="text-xs uppercase tracking-wide text-slate-400 flex items-center gap-1.5">
          <Shield className="w-4 h-4 text-accent-cyan" /> Persistent Audit Trail ({logs.length})
        </p>
        {logs.length === 0 ? (
          <p className="text-xs text-slate-500 py-4 text-center">No audit events recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-base-700 text-slate-400">
                  <th className="py-2 px-2.5">Timestamp</th>
                  <th className="py-2 px-2.5">Action</th>
                  <th className="py-2 px-2.5">Outcome</th>
                  <th className="py-2 px-2.5">Actor</th>
                  <th className="py-2 px-2.5">Target</th>
                  <th className="py-2 px-2.5">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-base-800/80">
                {logs.map((l) => (
                  <tr key={l.id}>
                    <td className="py-2 px-2.5 font-mono text-slate-400">
                      {new Date(l.created_at).toLocaleString()}
                    </td>
                    <td className="py-2 px-2.5 font-mono text-sky-300">{l.action}</td>
                    <td className="py-2 px-2.5 font-mono">{l.outcome}</td>
                    <td className="py-2 px-2.5 text-slate-300">{l.actor_email || "system"}</td>
                    <td className="py-2 px-2.5 font-mono text-slate-400">
                      {l.target_type}:{l.target_id ? l.target_id.slice(0, 8) : "—"}
                    </td>
                    <td className="py-2 px-2.5 font-mono text-[11px] text-slate-400 max-w-xs truncate">
                      {JSON.stringify(l.details)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
