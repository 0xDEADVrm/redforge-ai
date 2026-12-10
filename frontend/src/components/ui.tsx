import { ReactNode, useState } from "react";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const SEV_CLS: Record<string, string> = {
  critical: "bg-red-950 text-red-300 ring-red-700",
  high: "bg-red-900/40 text-red-300 ring-red-800",
  medium: "bg-orange-900/30 text-orange-300 ring-orange-800",
  low: "bg-yellow-900/20 text-yellow-300 ring-yellow-800",
  info: "bg-ink-700 text-zinc-300 ring-ink-600",
};
export const SEV_HEX: Record<string, string> = {
  critical: "#b91c1c", high: "#ef4444", medium: "#f97316", low: "#eab308", info: "#71717a",
};
const STATUS_CLS: Record<string, string> = {
  running: "text-sky-300 bg-sky-950 ring-sky-800",
  succeeded: "text-emerald-300 bg-emerald-950 ring-emerald-800",
  completed: "text-emerald-300 bg-emerald-950 ring-emerald-800",
  validated: "text-emerald-300 bg-emerald-950 ring-emerald-800",
  approved: "text-emerald-300 bg-emerald-950 ring-emerald-800",
  covered: "text-emerald-300 bg-emerald-950 ring-emerald-800",
  partial: "text-amber-300 bg-amber-950 ring-amber-800",
  awaiting_approval: "text-amber-200 bg-amber-900/50 ring-amber-600 animate-pulse",
  pending: "text-zinc-300 bg-ink-700 ring-ink-600",
  planned: "text-zinc-300 bg-ink-700 ring-ink-600",
  draft: "text-zinc-300 bg-ink-700 ring-ink-600",
  failed: "text-red-300 bg-red-950 ring-red-800",
  rejected: "text-red-300 bg-red-950 ring-red-800",
  gap: "text-red-300 bg-red-950 ring-red-800",
  revoked: "text-red-300 bg-red-950 ring-red-800",
  skipped: "text-zinc-500 bg-ink-800 ring-ink-700",
  cancelled: "text-zinc-500 bg-ink-800 ring-ink-700",
  not_reproduced: "text-zinc-400 bg-ink-800 ring-ink-700",
};

export function Badge({ children, cls = "" }: { children: ReactNode; cls?: string }) {
  return <span className={`inline-flex items-center rounded px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-inset ${cls}`}>{children}</span>;
}
export const Sev = ({ s }: { s: string }) => <Badge cls={`uppercase ${SEV_CLS[s] ?? SEV_CLS.info}`}>{s}</Badge>;
export const Status = ({ s }: { s: string }) => <Badge cls={STATUS_CLS[s] ?? STATUS_CLS.pending}>{s.replace(/_/g, " ")}</Badge>;

export function Panel({ title, actions, children, className = "", pad = true }: {
  title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; pad?: boolean;
}) {
  return (
    <section className={`rounded-lg border border-ink-700 bg-ink-900 ${className}`}>
      {title && (
        <header className="flex items-center justify-between border-b border-ink-700 px-4 py-2.5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">{title}</h3>
          <div className="flex items-center gap-2">{actions}</div>
        </header>
      )}
      <div className={pad ? "p-4" : ""}>{children}</div>
    </section>
  );
}

export function Stat({ label, value, sub, accent }: { label: string; value: ReactNode; sub?: ReactNode; accent?: boolean }) {
  return (
    <div className={`rounded-lg border bg-ink-900 px-4 py-3 ${accent ? "border-forge-700" : "border-ink-700"}`}>
      <div className="text-[11px] uppercase tracking-wider text-zinc-500">{label}</div>
      <div className={`mt-1 text-2xl font-semibold tabular-nums ${accent ? "text-forge-400" : "text-zinc-100"}`}>{value}</div>
      {sub && <div className="mt-0.5 text-xs text-zinc-500">{sub}</div>}
    </div>
  );
}

export function Button({ children, onClick, variant = "default", disabled, type = "button", small }: {
  children: ReactNode; onClick?: () => void; variant?: "default" | "primary" | "danger" | "ghost";
  disabled?: boolean; type?: "button" | "submit"; small?: boolean;
}) {
  const v = {
    default: "bg-ink-700 hover:bg-ink-600 text-zinc-100",
    primary: "bg-forge-600 hover:bg-forge-500 text-white",
    danger: "bg-red-950 hover:bg-red-900 text-red-200 ring-1 ring-red-800",
    ghost: "hover:bg-ink-800 text-zinc-300",
  }[variant];
  return (
    <button type={type} disabled={disabled} onClick={onClick}
      className={`${v} ${small ? "px-2 py-1 text-xs" : "px-3 py-1.5 text-sm"} rounded font-medium transition disabled:cursor-not-allowed disabled:opacity-40`}>
      {children}
    </button>
  );
}

export const inputCls = "w-full rounded border border-ink-600 bg-ink-950 px-2.5 py-1.5 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-forge-600 focus:outline-none";

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-zinc-400">{label}</span>
      {children}
      {hint && <span className="mt-0.5 block text-[11px] text-zinc-600">{hint}</span>}
    </label>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="px-4 py-10 text-center text-sm text-zinc-500">{children}</div>;
}

export function ErrorBox({ error }: { error?: string | null }) {
  if (!error) return null;
  return <div className="rounded border border-red-900 bg-red-950/60 px-3 py-2 text-sm text-red-300">{error}</div>;
}

export interface Col<T> { key: string; label: ReactNode; render?: (row: T) => ReactNode; className?: string; sort?: (row: T) => any }

export function Table<T extends Record<string, any>>({ rows, cols, onRow, empty = "No data", rowKey = "id", dense }: {
  rows: T[] | null | undefined; cols: Col<T>[]; onRow?: (r: T) => void; empty?: ReactNode; rowKey?: string; dense?: boolean;
}) {
  const [sort, setSort] = useState<{ key: string; dir: 1 | -1 } | null>(null);
  if (!rows) return <Empty>Loading…</Empty>;
  if (!rows.length) return <Empty>{empty}</Empty>;
  let data = rows;
  if (sort) {
    const col = cols.find((c) => c.key === sort.key);
    const get = col?.sort ?? ((r: T) => r[sort.key]);
    data = [...rows].sort((a, b) => (get(a) > get(b) ? 1 : get(a) < get(b) ? -1 : 0) * sort.dir);
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-ink-700 text-[11px] uppercase tracking-wider text-zinc-500">
            {cols.map((c) => (
              <th key={c.key} className={`cursor-pointer select-none whitespace-nowrap px-3 py-2 font-medium ${c.className ?? ""}`}
                onClick={() => setSort((s) => ({ key: c.key, dir: s?.key === c.key && s.dir === 1 ? -1 : 1 }))}>
                {c.label}{sort?.key === c.key ? (sort.dir === 1 ? " ▲" : " ▼") : ""}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {data.map((r, i) => (
            <tr key={r[rowKey] ?? i} onClick={onRow && (() => onRow(r))}
              className={`border-b border-ink-800 ${onRow ? "cursor-pointer hover:bg-ink-850" : ""}`}>
              {cols.map((c) => (
                <td key={c.key} className={`px-3 ${dense ? "py-1" : "py-2"} align-top text-zinc-300 ${c.className ?? ""}`}>
                  {c.render ? c.render(r) : String(r[c.key] ?? "—")}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Tabs({ tabs, active, onChange }: { tabs: { id: string; label: ReactNode }[]; active: string; onChange: (id: string) => void }) {
  return (
    <div className="flex gap-1 border-b border-ink-700">
      {tabs.map((t) => (
        <button key={t.id} onClick={() => onChange(t.id)}
          className={`-mb-px border-b-2 px-3 py-2 text-sm ${active === t.id ? "border-forge-500 text-zinc-100" : "border-transparent text-zinc-500 hover:text-zinc-300"}`}>
          {t.label}
        </button>
      ))}
    </div>
  );
}

export function Drawer({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/60" onClick={onClose}>
      <div className="h-full w-full max-w-2xl overflow-y-auto border-l border-ink-700 bg-ink-900 shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <div className="sticky top-0 flex items-start justify-between gap-4 border-b border-ink-700 bg-ink-900 px-5 py-3">
          <div className="text-sm font-semibold text-zinc-100">{title}</div>
          <button onClick={onClose} className="text-zinc-500 hover:text-zinc-200">✕</button>
        </div>
        <div className="space-y-4 p-5">{children}</div>
      </div>
    </div>
  );
}

export function KV({ rows }: { rows: [ReactNode, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[140px_1fr] gap-x-3 gap-y-1.5 text-sm">
      {rows.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-zinc-500">{k}</dt>
          <dd className="break-words text-zinc-200">{v ?? "—"}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Bar({ data, colors }: { data: { label: string; value: number }[]; colors?: Record<string, string> }) {
  const max = Math.max(1, ...data.map((d) => d.value));
  return (
    <div className="space-y-1.5">
      {data.map((d) => (
        <div key={d.label} className="flex items-center gap-2 text-xs">
          <div className="w-36 truncate text-zinc-400" title={d.label}>{d.label}</div>
          <div className="h-2.5 flex-1 rounded-sm bg-ink-800">
            <div className="h-full rounded-sm" style={{ width: `${(d.value / max) * 100}%`, background: colors?.[d.label] ?? "#dc2626" }} />
          </div>
          <div className="w-10 text-right tabular-nums text-zinc-300">{d.value}</div>
        </div>
      ))}
    </div>
  );
}

export const Mono = ({ children }: { children: ReactNode }) => <span className="font-mono text-xs text-zinc-300">{children}</span>;
