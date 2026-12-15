import { File, Fingerprint, Globe, Link2, Monitor, ShieldAlert, Terminal, User, Zap } from "lucide-react";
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
  event: Zap,
};

const TYPE_STYLE: Record<
  EntityType,
  {
    label: string;
    bg: string;
    accentText: string;
    ringColor: string;
    glyphClass: string;
    clipPath?: string;
  }
> = {
  user: {
    label: "User",
    bg: "from-indigo-500/25 to-slate-900/95",
    accentText: "text-indigo-300",
    ringColor: "#818cf8",
    glyphClass: "rounded-full w-11 h-11",
  },
  host: {
    label: "Host",
    bg: "from-sky-500/25 to-slate-900/95",
    accentText: "text-sky-300",
    ringColor: "#38bdf8",
    glyphClass: "w-12 h-11",
    clipPath: "polygon(25% 0%, 75% 0%, 100% 50%, 75% 100%, 25% 100%, 0% 50%)",
  },
  process: {
    label: "Process",
    bg: "from-violet-500/25 to-slate-900/95",
    accentText: "text-violet-300",
    ringColor: "#a78bfa",
    glyphClass: "rounded-2xl w-12 h-10",
  },
  file: {
    label: "File",
    bg: "from-amber-500/25 to-slate-900/95",
    accentText: "text-amber-300",
    ringColor: "#fbbf24",
    glyphClass: "w-10 h-11",
    clipPath: "polygon(0 0, 72% 0, 100% 26%, 100% 100%, 0 100%)",
  },
  ip: {
    label: "IP",
    bg: "from-rose-500/25 to-slate-900/95",
    accentText: "text-rose-300",
    ringColor: "#fb7185",
    glyphClass: "w-11 h-11 rotate-45 rounded-lg",
  },
  domain: {
    label: "Domain",
    bg: "from-fuchsia-500/25 to-slate-900/95",
    accentText: "text-fuchsia-300",
    ringColor: "#e879f9",
    glyphClass: "w-11 h-11",
    clipPath: "polygon(30% 0%, 70% 0%, 100% 30%, 100% 70%, 70% 100%, 30% 100%, 0% 70%, 0% 30%)",
  },
  event: {
    label: "Event",
    bg: "from-cyan-500/25 to-slate-900/95",
    accentText: "text-cyan-300",
    ringColor: "#22d3ee",
    glyphClass: "rounded-full w-11 h-11",
  },
  session: {
    label: "Session",
    bg: "from-blue-500/25 to-slate-900/95",
    accentText: "text-blue-300",
    ringColor: "#60a5fa",
    glyphClass: "rounded-full w-11 h-11",
  },
  hash: {
    label: "Hash",
    bg: "from-slate-500/25 to-slate-900/95",
    accentText: "text-slate-300",
    ringColor: "#94a3b8",
    glyphClass: "rounded-xl w-11 h-10",
  },
};

const SEVERITY_OUTLINE: Record<Severity, string> = {
  critical: "#fb7185",
  high: "#fbbf24",
  medium: "#818cf8",
  low: "#38bdf8",
  informational: "#475569",
};

export default function GraphNode({
  data,
  selected,
}: {
  data: { label: string; type: EntityType; severity: Severity; eventCount: number; riskScore?: number };
  selected?: boolean;
}) {
  const Icon = ICONS[data.type] ?? User;
  const st = TYPE_STYLE[data.type] ?? TYPE_STYLE.event;
  const ring = selected ? "#7dd3fc" : SEVERITY_OUTLINE[data.severity] ?? st.ringColor;
  const isIp = data.type === "ip";

  return (
    <div className="group relative flex flex-col items-center select-none transition-transform duration-150 hover:scale-105">
      <Handle type="target" position={Position.Left} className="!w-2 !h-2 !bg-sky-300/80 !border-0 !top-[22px]" />

      {/* Sculptural geometric node emblem */}
      <div
        className={`relative flex items-center justify-center p-[2px] ${st.glyphClass}`}
        style={{
          backgroundColor: ring,
          clipPath: st.clipPath,
          filter: selected
            ? "drop-shadow(0 0 14px rgba(125, 211, 252, 0.55))"
            : data.severity === "critical"
            ? "drop-shadow(0 0 10px rgba(251, 113, 133, 0.35))"
            : "drop-shadow(0 6px 14px rgba(2, 6, 23, 0.6))",
        }}
      >
        <div
          className={`w-full h-full flex items-center justify-center bg-gradient-to-br ${st.bg} ${
            st.glyphClass.includes("rounded-") ? st.glyphClass.split(" ").find((c) => c.startsWith("rounded-")) : ""
          }`}
          style={st.clipPath ? { clipPath: st.clipPath } : undefined}
        >
          <Icon size={17} className={`${st.accentText} ${isIp ? "-rotate-45" : ""}`} />
        </div>
      </div>

      {/* Floating pill label below node */}
      <div
        className={`mt-1.5 px-2.5 py-1 rounded-full bg-base-950/90 border backdrop-blur-md text-center max-w-[165px] shadow-md ${
          selected ? "border-sky-300" : "border-slate-700/70"
        }`}
      >
        <p className="text-[11px] font-medium text-slate-100 truncate leading-tight" title={data.label}>
          {data.label}
        </p>
        <div className="flex items-center justify-center gap-1.5 text-[9px] font-mono leading-tight mt-0.5">
          <span className={st.accentText}>{st.label}</span>
          {(data.riskScore ?? 0) > 0 && (
            <span className="inline-flex items-center gap-0.5 text-amber-300">
              <ShieldAlert size={8} />
              {data.riskScore}
            </span>
          )}
        </div>
      </div>

      <Handle type="source" position={Position.Right} className="!w-2 !h-2 !bg-sky-300/80 !border-0 !top-[22px]" />
    </div>
  );
}
