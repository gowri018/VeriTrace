import { File, Fingerprint, Globe, Link2, Monitor, Terminal, User } from "lucide-react";
import { Handle, Position } from "reactflow";
import type { EntityType, Severity } from "../types";

const ICONS: Record<EntityType, React.ElementType> = {
  user: User,
  host: Monitor,
  process: Terminal,
  file: File,
  ip: Globe,
  domain: Link2,
  hash: Fingerprint,
  session: Link2,
};

const SEVERITY_BORDER: Record<Severity, string> = {
  critical: "border-status-critical",
  high: "border-status-suspicious",
  medium: "border-amber-400",
  low: "border-status-safe",
  informational: "border-base-600",
};

export default function GraphNode({ data }: { data: { label: string; type: EntityType; severity: Severity; eventCount: number } }) {
  const Icon = ICONS[data.type] ?? User;
  return (
    <div className={`px-3 py-2 rounded-md bg-base-850 border-2 ${SEVERITY_BORDER[data.severity]} min-w-[140px] shadow-sm`}>
      <Handle type="target" position={Position.Top} className="!bg-base-600 !border-0" />
      <div className="flex items-center gap-2">
        <Icon size={13} className="text-accent-cyan shrink-0" />
        <div className="min-w-0">
          <p className="text-[11px] uppercase text-slate-500 tracking-wide">{data.type}</p>
          <p className="text-xs text-slate-200 truncate max-w-[140px]" title={data.label}>{data.label}</p>
        </div>
      </div>
      <Handle type="source" position={Position.Bottom} className="!bg-base-600 !border-0" />
    </div>
  );
}
