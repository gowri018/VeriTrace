import { Construction } from "lucide-react";

export default function PlaceholderPage({ title, phase }: { title: string; phase: string }) {
  return (
    <div>
      <div className="flex items-center gap-2 mb-6">
        <h1 className="text-lg font-semibold text-slate-100">{title}</h1>
        <span className="text-[10px] text-slate-500 border border-base-600 rounded px-1.5 py-0.5">{phase}</span>
      </div>
      <div className="panel flex flex-col items-center justify-center gap-3 py-24 text-center">
        <Construction size={24} className="text-slate-600" />
        <p className="text-sm text-slate-400">Coming in {phase}</p>
        <p className="text-xs text-slate-600 max-w-md">
          This module is a planned integration point (see the README roadmap) and is not implemented
          in this Phase 1 build. The interfaces it will use already exist in the backend under
          <code className="mx-1 text-slate-500">app/agents</code>,
          <code className="mx-1 text-slate-500">app/verification</code> and
          <code className="mx-1 text-slate-500">app/services/retrieval</code>.
        </p>
      </div>
    </div>
  );
}
