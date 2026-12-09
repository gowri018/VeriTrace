interface FilterOption { value: string; label: string; }

export default function FilterBar({
  filters,
}: {
  filters: {
    label: string;
    value: string;
    options: FilterOption[];
    onChange: (v: string) => void;
  }[];
}) {
  return (
    <div className="flex flex-wrap gap-2 mb-4">
      {filters.map((f) => (
        <select
          key={f.label}
          value={f.value}
          onChange={(e) => f.onChange(e.target.value)}
          className="bg-base-850 border border-base-700 text-xs text-slate-300 rounded px-2.5 py-1.5 focus:outline-none focus:border-accent-blue/50"
        >
          <option value="">{f.label}: All</option>
          {f.options.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      ))}
    </div>
  );
}
