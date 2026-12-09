import { AlertTriangle, RotateCw } from "lucide-react";

export default function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-16 text-center">
      <AlertTriangle size={22} className="text-status-critical" />
      <p className="text-sm text-slate-400 max-w-sm">{message}</p>
      {onRetry && (
        <button
          onClick={onRetry}
          className="flex items-center gap-1.5 text-xs px-3 py-1.5 rounded border border-base-600 text-slate-300 hover:border-accent-blue/50 hover:text-accent-blue transition-colors"
        >
          <RotateCw size={13} /> Retry
        </button>
      )}
    </div>
  );
}
