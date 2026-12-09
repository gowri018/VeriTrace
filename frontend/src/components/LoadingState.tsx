import { Loader2 } from "lucide-react";

export default function LoadingState({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 text-slate-500 py-16 text-sm">
      <Loader2 size={16} className="animate-spin" />
      {label}...
    </div>
  );
}
