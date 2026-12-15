import { AlertTriangle, CheckCircle2, HelpCircle, XCircle } from "lucide-react";
import type { VerificationStatus } from "../types";

export function uiBadgeLabel(status?: string | null): "VERIFIED" | "WARNING" | "UNVERIFIED" | "CONTRADICTED" {
  if (status === "SUPPORTED") return "VERIFIED";
  if (status === "PARTIALLY_SUPPORTED") return "WARNING";
  if (status === "CONTRADICTED") return "CONTRADICTED";
  return "UNVERIFIED";
}

export default function VerificationStatusBadge({
  status,
  showRawStatus = false,
}: {
  status?: VerificationStatus | string | null;
  showRawStatus?: boolean;
}) {
  const badge = uiBadgeLabel(status);

  const styles: Record<string, { cls: string; Icon: typeof CheckCircle2 }> = {
    VERIFIED: {
      cls: "bg-sky-500/15 text-sky-300 border-sky-400/40",
      Icon: CheckCircle2,
    },
    WARNING: {
      cls: "bg-amber-500/15 text-amber-300 border-amber-500/40",
      Icon: AlertTriangle,
    },
    UNVERIFIED: {
      cls: "bg-slate-700/40 text-slate-300 border-slate-600/50",
      Icon: HelpCircle,
    },
    CONTRADICTED: {
      cls: "bg-red-500/15 text-red-300 border-red-500/40",
      Icon: XCircle,
    },
  };

  const { cls, Icon } = styles[badge];
  return (
    <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[11px] font-medium ${cls}`}>
      <Icon className="w-3 h-3" />
      <span>{badge}</span>
      {showRawStatus && status && <span className="opacity-70 font-mono">({status})</span>}
    </span>
  );
}
