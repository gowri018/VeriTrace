export interface Column<T> {
  header: string;
  render: (row: T) => React.ReactNode;
  className?: string;
}

export default function DataTable<T extends { id: string }>({ columns, rows, onRowClick }: {
  columns: Column<T>[];
  rows: T[];
  onRowClick?: (row: T) => void;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left text-xs text-slate-500 border-b border-base-700">
            {columns.map((c) => (
              <th key={c.header} className="py-2 px-3 font-medium">{c.header}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr
              key={row.id}
              onClick={() => onRowClick?.(row)}
              className={`border-b border-base-800 ${onRowClick ? "cursor-pointer hover:bg-base-800/60" : ""}`}
            >
              {columns.map((c) => (
                <td key={c.header} className={`py-2.5 px-3 text-slate-300 ${c.className ?? ""}`}>{c.render(row)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
