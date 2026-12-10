import { useEffect, useState } from "react";
import { api, useApi } from "../api";
import { Badge, Button, ErrorBox } from "./ui";

export type Cap = { key: string; label: string; description: string; group: string; action_class: string; default: boolean; tools: string[] };
type Eff = Record<string, { enabled: boolean; setting: boolean; default: boolean; explicit: boolean; action_class: string; label: string;
  description: string; group: string; blocked_by_class: boolean }>;

const CLASS_LABEL: Record<string, string> = { passive: "passive", active_recon: "active recon", active_validation: "validation · approval" };

function classAllowed(cls: string, recon: boolean, validation: boolean) {
  return cls === "passive" || cls === "analysis" || (cls === "active_recon" && recon) || (cls === "active_validation" && validation);
}

/** Capability switches for a new engagement. Returns only values that differ from defaults. */
export function CapabilityPicker({ value, onChange, recon, validation }: {
  value: Record<string, boolean>; onChange: (v: Record<string, boolean>) => void; recon: boolean; validation: boolean;
}) {
  const { data: reg } = useApi<Cap[]>("/api/capabilities");
  // Drop "on" switches whose action class is no longer authorized (e.g. active recon was unticked).
  useEffect(() => {
    if (!reg) return;
    const stale = reg.filter((c) => value[c.key] === true && !classAllowed(c.action_class, recon, validation));
    if (stale.length) onChange(Object.fromEntries(Object.entries(value).filter(([k]) => !stale.some((c) => c.key === k))));
  }, [reg, recon, validation, value, onChange]);
  if (!reg) return null;
  const groups = [...new Set(reg.map((c) => c.group))];
  const set = (c: Cap, on: boolean) => {
    const next = { ...value };
    if (on === c.default) delete next[c.key]; else next[c.key] = on;
    onChange(next);
  };
  return (
    <div>
      <div className="mb-1 text-xs font-medium text-zinc-400">Capabilities <span className="font-normal text-zinc-600">(fine-grained switches inside the authorized classes; the approver signs off on these)</span></div>
      <div className="grid gap-3 md:grid-cols-2">
        {groups.map((g) => (
          <div key={g} className="rounded border border-ink-700 p-2">
            <div className="mb-1 text-[11px] uppercase tracking-wider text-zinc-500">{g}</div>
            {reg.filter((c) => c.group === g).map((c) => {
              const allowed = classAllowed(c.action_class, recon, validation);
              const on = value[c.key] ?? c.default;
              return (
                <label key={c.key} className={`flex items-start gap-2 py-1 text-xs ${allowed ? "" : "opacity-40"}`} title={c.description}>
                  <input type="checkbox" className="mt-0.5" checked={allowed && on} disabled={!allowed} onChange={(e) => set(c, e.target.checked)} />
                  <span><span className="text-zinc-200">{c.label}</span>{!c.default && <Badge cls="ml-1 bg-forge-900/50 text-forge-300 ring-forge-800">opt-in</Badge>}
                    <span className="block text-zinc-500">{c.description}</span></span>
                </label>
              );
            })}
          </div>
        ))}
      </div>
    </div>
  );
}

/** Effective capabilities of an engagement, with switch-off (narrowing) allowed at any time. */
export function CapabilityPanel({ engagement, canEdit, onChanged }: { engagement: any; canEdit: boolean; onChanged: () => void }) {
  const eff: Eff = engagement.capabilities_effective ?? {};
  const [err, setErr] = useState<string | null>(null);
  const live = engagement.status === "draft" || engagement.status === "approved";
  const toggle = async (key: string, on: boolean) => {
    const reason = window.prompt(`${on ? "Enable" : "Disable"} "${eff[key].label}". Reason (recorded in the audit log):`);
    if (!reason || reason.trim().length < 3) return;
    try {
      setErr(null);
      await api(`/api/engagements/${engagement.id}/capabilities`, { method: "PUT", json: { capabilities: { [key]: on }, reason } });
      onChanged();
    } catch (x: any) { setErr(x.message); }
  };
  return (
    <div className="space-y-1">
      <ErrorBox error={err} />
      <div className="text-[11px] uppercase tracking-wider text-zinc-500">Capabilities</div>
      {Object.entries(eff).map(([k, c]) => (
        <div key={k} className="flex items-center gap-2 text-xs">
          <span className={`h-2 w-2 shrink-0 rounded-full ${c.enabled ? "bg-emerald-500" : "bg-zinc-700"}`} />
          <span className={c.enabled ? "text-zinc-200" : "text-zinc-500"} title={c.description}>{c.label}</span>
          <span className="text-zinc-600">{CLASS_LABEL[c.action_class] ?? c.action_class}</span>
          {c.blocked_by_class && <span className="text-zinc-600">(class not authorized)</span>}
          {canEdit && live && c.enabled && <Button small variant="ghost" onClick={() => toggle(k, false)}>Disable</Button>}
          {canEdit && engagement.status === "draft" && !c.setting && <Button small variant="ghost" onClick={() => toggle(k, true)}>Enable</Button>}
        </div>
      ))}
      {engagement.status === "approved" && <p className="pt-1 text-[11px] text-zinc-600">Approved: capabilities can be switched off now; enabling more needs a new draft engagement and approval.</p>}
    </div>
  );
}
