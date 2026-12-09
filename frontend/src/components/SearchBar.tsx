import { Search } from "lucide-react";

export default function SearchBar({ value, onChange, placeholder = "Search..." }: { value: string; onChange: (v: string) => void; placeholder?: string }) {
  return (
    <div className="relative">
      <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-600" />
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="bg-base-850 border border-base-700 text-xs text-slate-300 rounded pl-8 pr-3 py-1.5 w-56 focus:outline-none focus:border-accent-blue/50"
      />
    </div>
  );
}
