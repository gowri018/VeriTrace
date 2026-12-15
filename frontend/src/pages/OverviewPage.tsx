import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  FileStack,
  FolderOpen,
  HelpCircle,
  ShieldAlert,
  XCircle,
} from "lucide-react";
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
import type { DashboardSummary, Investigation, VerificationSummaryOut } from "../types";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#fb7185", high: "#fbbf24", medium: "#818cf8", low: "#38bdf8", informational: "#64748b",
};

export default function OverviewPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [verification, setVerification] = useState<VerificationSummaryOut | null>(null);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = () => {
    setLoading(true);
    setError(null);
    Promise.all([
      apiService.getDashboardSummary(),
      apiService.listInvestigations(),
      apiService.getVerificationSummary().catch(() => null),
    ])
      .then(([s, inv, ver]) => {
        setSummary(s);
        setInvestigations(inv);
        setVerification(ver);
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

      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3 mb-6">
        <MetricCard label="Active Cases" value={summary.active_investigations} icon={FolderOpen} accent="cyan" />
        <MetricCard label="Evidence Items" value={summary.evidence_items} icon={FileStack} />
        <MetricCard label="Parse Failures" value={summary.failed_evidence_files ?? 0} icon={AlertTriangle} accent="red" />
        <MetricCard label="Suspicious Events" value={summary.suspicious_events} icon={ShieldAlert} accent="amber" />
        <MetricCard label="Unresolved Findings" value={summary.unresolved_findings ?? 0} icon={HelpCircle} accent="amber" />
        <MetricCard label="Critical Events" value={summary.critical_findings} icon={AlertOctagon} accent="red" />
      </div>

      {verification && (
        <div className="panel p-4 mb-6 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="text-xs uppercase tracking-wide text-slate-400">
                Verification &amp; Forensic Triage Overview
              </p>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Evidence Coverage: <span className="font-mono text-sky-300">{verification.evidence_coverage_pct}%</span>
                {" · "}
                Max Forensic Triage Risk Score:{" "}
                <span className="font-mono text-sky-300">{verification.max_triage_risk_score}/100</span>
                {" · "}
                Total Z3 Claims Checked: <span className="font-mono text-slate-200">{verification.total_claims}</span>
              </p>
            </div>
            <div className="flex flex-wrap gap-2 text-xs">
              <Link to="/timeline" className="text-sky-300 hover:underline">Attack Timeline</Link>
              <Link to="/attack-graph" className="text-sky-300 hover:underline">Attack Graph</Link>
              <Link to="/mitre" className="text-sky-300 hover:underline">MITRE Mapping</Link>
              <Link to="/agents" className="text-sky-300 hover:underline">Agent Trace</Link>
              <Link to="/verification" className="text-indigo-300 font-medium hover:underline">Verification Results &rarr;</Link>
            </div>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            <div className="rounded-2xl border border-sky-400/35 bg-sky-500/10 p-4 flex items-center justify-between transition-all hover:bg-sky-500/15">
              <div>
                <p className="text-[11px] font-semibold text-sky-300 uppercase tracking-wider">VERIFIED</p>
                <p className="text-xl font-bold font-mono text-slate-50 mt-0.5 tabular-nums">{verification.verified_findings}</p>
              </div>
              <CheckCircle2 className="w-6 h-6 text-sky-300" />
            </div>
            <div className="rounded-2xl border border-amber-500/35 bg-amber-500/10 p-4 flex items-center justify-between transition-all hover:bg-amber-500/15">
              <div>
                <p className="text-[11px] font-semibold text-amber-300 uppercase tracking-wider">WARNING</p>
                <p className="text-xl font-bold font-mono text-slate-50 mt-0.5 tabular-nums">{verification.warning_findings}</p>
              </div>
              <AlertTriangle className="w-6 h-6 text-amber-400" />
            </div>
            <div className="rounded-2xl border border-slate-600/45 bg-slate-700/20 p-4 flex items-center justify-between transition-all hover:bg-slate-700/30">
              <div>
                <p className="text-[11px] font-semibold text-slate-300 uppercase tracking-wider">UNVERIFIED</p>
                <p className="text-xl font-bold font-mono text-slate-50 mt-0.5 tabular-nums">{verification.unverified_findings}</p>
              </div>
              <HelpCircle className="w-6 h-6 text-slate-400" />
            </div>
            <div className="rounded-2xl border border-red-500/35 bg-red-500/10 p-4 flex items-center justify-between transition-all hover:bg-red-500/15">
              <div>
                <p className="text-[11px] font-semibold text-red-300 uppercase tracking-wider">CONTRADICTED</p>
                <p className="text-xl font-bold font-mono text-slate-50 mt-0.5 tabular-nums">{verification.contradicted_findings}</p>
              </div>
              <XCircle className="w-6 h-6 text-red-400" />
            </div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-3 gap-4 mb-6">
        <div className="col-span-2 panel p-4">
          <p className="text-xs uppercase tracking-wide text-slate-500 mb-3">Investigation Activity</p>
          {summary.activity.length === 0 ? (
            <p className="text-xs text-slate-600 py-10 text-center">No timestamped events yet</p>
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={summary.activity}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ background: "#0f1523", border: "1px solid #26334d", borderRadius: 12, fontSize: 12 }} />
                <Bar dataKey="event_count" fill="#60a5fa" radius={[6, 6, 0, 0]} />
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
                <Tooltip contentStyle={{ background: "#0f1523", border: "1px solid #26334d", borderRadius: 12, fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          )}
          <div className="flex flex-wrap gap-3 mt-2 text-[10px] text-slate-400">
            <span className="inline-flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-[#fb7185]" />Critical</span>
            <span className="inline-flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-[#fbbf24]" />High</span>
            <span className="inline-flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-[#818cf8]" />Medium</span>
            <span className="inline-flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-[#38bdf8]" />Low</span>
          </div>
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
