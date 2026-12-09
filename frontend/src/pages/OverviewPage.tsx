import { AlertOctagon, FileStack, FolderOpen, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Link } from "react-router-dom";
import * as apiService from "../services/api";
import DataTable, { type Column } from "../components/DataTable";
import ErrorState from "../components/ErrorState";
import LoadingState from "../components/LoadingState";
import MetricCard from "../components/MetricCard";
import PageHeader from "../components/PageHeader";
import SeverityBadge from "../components/SeverityBadge";
import StatusBadge from "../components/StatusBadge";
import type { DashboardSummary, Investigation } from "../types";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#f87171", high: "#f59e0b", medium: "#fbbf24", low: "#4ade80", informational: "#64748b",
};

export default function OverviewPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = () => {
    setLoading(true);
    setError(null);
    Promise.all([apiService.getDashboardSummary(), apiService.listInvestigations()])
      .then(([s, inv]) => {
        setSummary(s);
        setInvestigations(inv);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  };
  useEffect(load, []);

  if (loading) return <LoadingState label="Loading dashboard" />;
  if (error) return <ErrorState message={error} onRetry={load} />;
  if (!summary) return null;

  const severityData = Object.entries(summary.severity_distribution)
    .filter(([, v]) => v > 0)
    .map(([name, value]) => ({ name, value }));

  const recentColumns: Column<Investigation>[] = [
    { header: "Case ID", render: (i) => <span className="font-mono text-xs">{i.case_id}</span> },
    { header: "Host", render: (i) => i.host ?? "—" },
    { header: "Status", render: (i) => <StatusBadge status={i.status} /> },
    { header: "Severity", render: (i) => <SeverityBadge severity={i.risk_level} /> },
    { header: "Last Activity", render: (i) => new Date(i.updated_at).toLocaleDateString() },
    { header: "Analyst", render: (i) => i.analyst ?? "Unassigned" },
  ];

  return (
    <div>
      <PageHeader title="Overview" description="Cross-investigation forensic activity summary" />

      <div className="grid grid-cols-4 gap-4 mb-6">
        <MetricCard label="Active Investigations" value={summary.active_investigations} icon={FolderOpen} accent="cyan" />
        <MetricCard label="Evidence Items" value={summary.evidence_items} icon={FileStack} />
        <MetricCard label="Suspicious Events" value={summary.suspicious_events} icon={ShieldAlert} accent="amber" />
        <MetricCard label="Critical Findings" value={summary.critical_findings} icon={AlertOctagon} accent="red" />
      </div>

      <div className="grid grid-cols-3 gap-4 mb-6">
        <div className="col-span-2 panel p-4">
          <p className="text-xs uppercase tracking-wide text-slate-500 mb-3">Investigation Activity</p>
          {summary.activity.length === 0 ? (
            <p className="text-xs text-slate-600 py-10 text-center">No timestamped events yet</p>
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={summary.activity}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1b2430" />
                <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ background: "#0e131b", border: "1px solid #1b2430", fontSize: 12 }} />
                <Bar dataKey="event_count" fill="#3b82f6" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="panel p-4">
          <p className="text-xs uppercase tracking-wide text-slate-500 mb-3">Threat Severity Distribution</p>
          {severityData.length === 0 ? (
            <p className="text-xs text-slate-600 py-10 text-center">No events yet</p>
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <PieChart>
                <Pie data={severityData} dataKey="value" nameKey="name" innerRadius={45} outerRadius={75}>
                  {severityData.map((entry) => (
                    <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ background: "#0e131b", border: "1px solid #1b2430", fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      <div className="panel p-4">
        <div className="flex items-center justify-between mb-3">
          <p className="text-xs uppercase tracking-wide text-slate-500">Recent Investigations</p>
          <Link to="/investigations" className="text-xs text-accent-cyan hover:underline">View all</Link>
        </div>
        {investigations.length === 0 ? (
          <p className="text-xs text-slate-600 py-10 text-center">No investigations yet</p>
        ) : (
          <DataTable columns={recentColumns} rows={investigations.slice(0, 6)} />
        )}
      </div>
    </div>
  );
}
