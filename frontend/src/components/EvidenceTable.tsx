import { AlertTriangle, CheckCircle2, Clock, Download, XCircle } from "lucide-react";
import { useState } from "react";
import type { EvidenceFile } from "../types";
import { downloadEvidence } from "../services/api";
import DataTable, { type Column } from "./DataTable";

const STATUS_ICON = {
  parsed: <CheckCircle2 size={13} className="text-status-safe" />,
  pending: <Clock size={13} className="text-status-info" />,
  failed: <XCircle size={13} className="text-status-critical" />,
};

export default function EvidenceTable({ files }: { files: EvidenceFile[] }) {
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  async function handleDownload(f: EvidenceFile) {
    setDownloadError(null);
    setDownloadingId(f.id);
    try {
      await downloadEvidence(f.id, f.original_filename);
    } catch (err) {
      setDownloadError((err as Error).message || `Could not download ${f.original_filename}.`);
    } finally {
      setDownloadingId(null);
    }
  }

  const columns: Column<EvidenceFile>[] = [
    { header: "File", render: (f) => <span className="font-mono text-xs">{f.original_filename}</span> },
    {
      header: "Type",
      render: (f) => (
        <span title={f.content_type ?? undefined}>{f.file_type.toUpperCase()}</span>
      ),
    },
    { header: "Size", render: (f) => `${(f.size_bytes / 1024).toFixed(1)} KB` },
    {
      header: "SHA-256",
      render: (f) => (
        <span className="font-mono text-[11px] text-slate-500" title={f.sha256}>
          {f.sha256.slice(0, 12)}&hellip;
        </span>
      ),
    },
    {
      header: "Status",
      render: (f) => (
        <span className="flex items-center gap-1.5 text-xs" title={f.parse_status === "failed" ? f.parse_error ?? undefined : undefined}>
          {STATUS_ICON[f.parse_status]} {f.parse_status}
        </span>
      ),
    },
    {
      header: "Records",
      render: (f) => (
        <span className="text-xs">
          <span className="text-status-safe">{f.events_parsed_count} accepted</span>
          {f.records_rejected > 0 && (
            <span className="text-status-critical"> &middot; {f.records_rejected} rejected</span>
          )}
        </span>
      ),
    },
    {
      header: "Warnings",
      render: (f) =>
        f.parse_warnings.length === 0 && f.parse_rejections.length === 0 ? (
          <span className="text-xs text-slate-600">&mdash;</span>
        ) : (
          <span
            className="flex items-center gap-1 text-xs text-status-suspicious cursor-help"
            title={[...f.parse_warnings, ...f.parse_rejections.map((r) => `${r.location}: ${r.reason}`)].join("\n")}
          >
            <AlertTriangle size={12} /> {f.parse_warnings.length + f.parse_rejections.length}
          </span>
        ),
    },
    { header: "Uploaded", render: (f) => new Date(f.uploaded_at).toLocaleString() },
    {
      header: "",
      render: (f) => (
        <button
          onClick={() => handleDownload(f)}
          disabled={downloadingId === f.id}
          title="Download original artifact"
          className="text-slate-500 hover:text-slate-200 disabled:opacity-50"
        >
          <Download size={13} />
        </button>
      ),
    },
  ];
  return (
    <div>
      {downloadError && (
        <div className="text-xs text-status-critical bg-status-critical/10 border border-status-critical/25 rounded px-3 py-2 mb-3">
          {downloadError}
        </div>
      )}
      <DataTable columns={columns} rows={files} />
    </div>
  );
}
