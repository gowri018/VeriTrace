import type { LucideIcon } from "lucide-react";
import { Inbox } from "lucide-react";

export default function EmptyState({
  icon: Icon = Inbox,
  title,
  description,
}: {
  icon?: LucideIcon;
  title: string;
  description?: string;
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-16 text-center">
      <Icon size={22} className="text-slate-600" />
      <p className="text-sm text-slate-400">{title}</p>
      {description && <p className="text-xs text-slate-600 max-w-sm">{description}</p>}
    </div>
  );
}
