import { FileStack, User2 } from "lucide-react";
import { Link } from "react-router-dom";
import type { Investigation } from "../types";
import SeverityBadge from "./SeverityBadge";
import StatusBadge from "./StatusBadge";

export default function InvestigationCard({ investigation }: { investigation: Investigation }) {
  return (
    <Link
      to={`/investigations/${investigation.id}`}
      className="panel panel-hover p-4 flex flex-col gap-3 block"
    >
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs text-slate-500 font-mono">{investigation.case_id}</p>
          <p className="text-sm font-medium text-slate-100 mt-0.5">{investigation.case_name}</p>
        </div>
        <SeverityBadge severity={investigation.risk_level} />
      </div>
      <div className="flex items-center gap-4 text-xs text-slate-500">
        <span className="flex items-center gap-1"><User2 size={12} /> {investigation.analyst ?? "Unassigned"}</span>
        <span className="flex items-center gap-1"><FileStack size={12} /> {investigation.evidence_count} evidence</span>
      </div>
      <div className="flex items-center justify-between pt-2 border-t border-base-700">
        <StatusBadge status={investigation.status} />
        <span className="text-[11px] text-slate-600">{investigation.host ?? "no host"}</span>
      </div>
    </Link>
  );
}
