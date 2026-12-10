import { useState } from "react";
import { fmt, useApi, useLiveReload } from "../api";
import { PageTitle, useApp } from "../App";
import { Badge, Drawer, Empty, KV, Panel } from "../components/ui";

const GROUPS: [string, string][] = [["command", "Command"], ["recon", "Reconnaissance & Intelligence"], ["vuln", "Vulnerability Intelligence"],
  ["adversary", "Adversary Simulation & Validation"], ["defense", "Defensive Intelligence & Reporting"]];
const CLASS_CLS: Record<string, string> = {
  analysis: "bg-ink-700 text-zinc-300 ring-ink-600", passive: "bg-sky-950 text-sky-300 ring-sky-800",
  active_recon: "bg-amber-950 text-amber-300 ring-amber-800", active_validation: "bg-red-950 text-red-300 ring-red-800",
};

export default function Agents() {
  const { data, reload } = useApi<any[]>("/api/agents");
  const { missionId } = useApp();
  const [sel, setSel] = useState<any>(null);
  const msgs = useApi<any[]>(sel && missionId ? `/api/missions/${missionId}/messages?agent=${sel.name}&limit=100` : null);
  useLiveReload(reload, ["task"]);
  if (!data) return <Empty>Loading…</Empty>;
  return (
    <>
      <PageTitle title="17-Agent Management Center" sub="Each agent has its own tools, permissions, model route and measurable output" />
      <div className="space-y-5">
        {GROUPS.map(([g, label]) => (
          <div key={g}>
            <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-zinc-500">{label}</div>
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
              {data.filter((a) => a.group === g).map((a) => (
                <button key={a.name} onClick={() => setSel(a)} className={`rounded-lg border bg-ink-900 p-3 text-left transition hover:border-forge-700 ${a.state === "running" ? "border-sky-700" : "border-ink-700"}`}>
                  <div className="flex items-start justify-between gap-2">
                    <div className="text-sm font-medium text-zinc-100">{a.title}</div>
                    <span className={`mt-1 h-2 w-2 shrink-0 rounded-full ${a.state === "running" ? "animate-pulse bg-sky-400" : "bg-zinc-600"}`} />
                  </div>
                  <div className="mt-1 line-clamp-2 text-xs text-zinc-500">{a.description}</div>
                  <div className="mt-2 flex flex-wrap gap-1">
                    {a.tools.length === 0 && <Badge cls={CLASS_CLS.analysis}>analysis only</Badge>}
                    {a.tools.map((t: any) => (
                      <Badge key={t.name} cls={t.available ? CLASS_CLS[t.action_class] : "bg-ink-850 text-zinc-600 ring-ink-700 line-through"}>{t.name}</Badge>
                    ))}
                  </div>
                  <div className="mt-2 grid grid-cols-3 gap-1 text-[11px] text-zinc-500">
                    <div><div className="tabular-nums text-zinc-200">{a.metrics.tasks_total}</div>tasks</div>
                    <div><div className="tabular-nums text-zinc-200">{a.metrics.success_rate == null ? "—" : `${Math.round(a.metrics.success_rate * 100)}%`}</div>success</div>
                    <div><div className="tabular-nums text-zinc-200">{a.metrics.findings}</div>findings</div>
                  </div>
                </button>
              ))}
            </div>
          </div>
        ))}
      </div>
      <div className="mt-4 flex gap-4 text-[11px] text-zinc-500">
        {Object.entries(CLASS_CLS).map(([k, c]) => <span key={k}><Badge cls={c}>{k}</Badge></span>)}
        <span><Badge cls="bg-ink-850 text-zinc-600 ring-ink-700 line-through">tool</Badge> integration unavailable</span>
      </div>
      <Drawer open={!!sel} onClose={() => setSel(null)} title={sel?.title}>
        {sel && <>
          <p className="text-sm text-zinc-400">{sel.description}</p>
          <KV rows={[["Agent id", sel.name], ["Phase", sel.phase], ["Model", `${sel.model.provider} / ${sel.model.model}${sel.model.enabled ? "" : " (disabled)"}`],
            ["Avg duration", fmt.ms(sel.metrics.avg_duration_ms)], ["Last run", fmt.date(sel.metrics.last_run)],
            ["Validated findings", sel.metrics.validated], ["Not reproduced / FP", sel.metrics.rejected_or_unreproduced],
            ["Task outcomes", Object.entries(sel.metrics.by_status).map(([k, v]) => `${k}: ${v}`).join(" · ") || "—"]]} />
          <Panel title="Actions">
            {Object.entries(sel.actions).map(([k, v]: any) => <div key={k} className="text-sm"><b className="text-zinc-200">{k}</b>{v.requires_approval && <Badge cls="ml-2 bg-amber-950 text-amber-300 ring-amber-800">human approval</Badge>} <span className="text-zinc-500">— {v.description}</span></div>)}
          </Panel>
          <Panel title="Tool permissions">
            {sel.tools.length ? sel.tools.map((t: any) => (
              <div key={t.name} className="mb-1 text-xs"><Badge cls={CLASS_CLS[t.action_class]}>{t.action_class}</Badge> <b>{t.name}</b> <span className={t.available ? "text-emerald-400" : "text-zinc-500"}>{t.available ? "available" : t.availability_reason}</span></div>
            )) : <span className="text-xs text-zinc-500">No external tools — operates on shared memory only.</span>}
          </Panel>
          <Panel title="Recent messages (current mission)" pad={false}>
            {!missionId ? <Empty>Select a mission</Empty> : (
              <div className="max-h-80 overflow-y-auto font-mono text-[11px]">
                {msgs.data?.map((m) => <div key={m.id} className="border-b border-ink-800 px-3 py-1"><span className="text-zinc-500">[{m.msg_type}]</span> {m.subject}</div>)}
                {msgs.data?.length === 0 && <Empty>No messages</Empty>}
              </div>
            )}
          </Panel>
        </>}
      </Drawer>
    </>
  );
}
