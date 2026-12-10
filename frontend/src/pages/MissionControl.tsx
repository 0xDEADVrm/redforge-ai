import { FormEvent, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, fmt, LiveEvent, useApi, useEvents } from "../api";
import { PageTitle, useApp } from "../App";
import Analyst from "../components/Analyst";
import { CapabilityPanel, CapabilityPicker } from "../components/Capabilities";
import { Badge, Button, Drawer, Empty, ErrorBox, Field, inputCls, KV, Mono, Panel, Status, Table, Tabs } from "../components/ui";

const SCOPE_KINDS = ["domain", "wildcard_domain", "ip", "cidr", "url", "aws_account", "azure_subscription", "gcp_project", "ad_domain", "email_domain"];

function EngagementForm({ onDone }: { onDone: () => void }) {
  const day = (d: number) => new Date(Date.now() + d * 864e5).toISOString().slice(0, 16);
  const [f, setF] = useState({ name: "", client: "", authorization_ref: "", authorized_contact: "", starts_at: day(0), ends_at: day(14),
    allow_active_recon: false, allow_active_validation: false, rate_limit_rps: 5, notes: "" });
  const [scope, setScope] = useState([{ kind: "domain", value: "", excluded: false, criticality: 3 }]);
  const [caps, setCaps] = useState<Record<string, boolean>>({});
  const [err, setErr] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api("/api/engagements", { method: "POST", json: { ...f, starts_at: new Date(f.starts_at).toISOString(), ends_at: new Date(f.ends_at).toISOString(),
        scope: scope.filter((s) => s.value.trim()), capabilities: caps } });
      onDone();
    } catch (x: any) { setErr(x.message); }
  };
  const set = (k: string, v: any) => setF({ ...f, [k]: v });
  return (
    <form onSubmit={submit} className="space-y-3">
      <ErrorBox error={err} />
      <div className="grid grid-cols-2 gap-3">
        <Field label="Engagement name"><input className={inputCls} value={f.name} onChange={(e) => set("name", e.target.value)} required /></Field>
        <Field label="Client"><input className={inputCls} value={f.client} onChange={(e) => set("client", e.target.value)} required /></Field>
        <Field label="Authorization reference" hint="Contract / SOW / rules-of-engagement identifier"><input className={inputCls} value={f.authorization_ref} onChange={(e) => set("authorization_ref", e.target.value)} required /></Field>
        <Field label="Authorized client contact"><input className={inputCls} value={f.authorized_contact} onChange={(e) => set("authorized_contact", e.target.value)} required /></Field>
        <Field label="Window start"><input type="datetime-local" className={inputCls} value={f.starts_at} onChange={(e) => set("starts_at", e.target.value)} /></Field>
        <Field label="Window end"><input type="datetime-local" className={inputCls} value={f.ends_at} onChange={(e) => set("ends_at", e.target.value)} /></Field>
        <Field label="Rate limit (req/s)"><input type="number" step="0.5" min="0.5" max="100" className={inputCls} value={f.rate_limit_rps} onChange={(e) => set("rate_limit_rps", +e.target.value)} /></Field>
      </div>
      <div className="flex gap-6 text-sm">
        <label className="flex items-center gap-2"><input type="checkbox" checked={f.allow_active_recon} onChange={(e) => set("allow_active_recon", e.target.checked)} /> Allow active reconnaissance</label>
        <label className="flex items-center gap-2"><input type="checkbox" checked={f.allow_active_validation} disabled={!f.allow_active_recon} onChange={(e) => set("allow_active_validation", e.target.checked)} /> Allow active validation (per-task human approval)</label>
      </div>
      <div>
        <div className="mb-1 text-xs font-medium text-zinc-400">Scope allowlist</div>
        {scope.map((s, i) => (
          <div key={i} className="mb-1.5 grid grid-cols-[170px_1fr_90px_100px_30px] gap-2">
            <select value={s.kind} onChange={(e) => setScope(scope.map((x, j) => (j === i ? { ...x, kind: e.target.value } : x)))}>
              {SCOPE_KINDS.map((k) => <option key={k}>{k}</option>)}
            </select>
            <input className={inputCls} placeholder="value" value={s.value} onChange={(e) => setScope(scope.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)))} />
            <select value={s.criticality} onChange={(e) => setScope(scope.map((x, j) => (j === i ? { ...x, criticality: +e.target.value } : x)))}>
              {[1, 2, 3, 4, 5].map((c) => <option key={c} value={c}>crit {c}</option>)}
            </select>
            <label className="flex items-center gap-1 text-xs"><input type="checkbox" checked={s.excluded} onChange={(e) => setScope(scope.map((x, j) => (j === i ? { ...x, excluded: e.target.checked } : x)))} /> exclude</label>
            <button type="button" className="text-zinc-500 hover:text-red-400" onClick={() => setScope(scope.filter((_, j) => j !== i))}>✕</button>
          </div>
        ))}
        <Button small onClick={() => setScope([...scope, { kind: "domain", value: "", excluded: false, criticality: 3 }])}>+ scope entry</Button>
      </div>
      <CapabilityPicker value={caps} onChange={setCaps} recon={f.allow_active_recon} validation={f.allow_active_validation} />
      <Field label="Notes / rules of engagement"><textarea className={inputCls} rows={2} value={f.notes} onChange={(e) => set("notes", e.target.value)} /></Field>
      <Button type="submit" variant="primary">Create draft engagement</Button>
      <p className="text-[11px] text-zinc-600">A different user with the approver role must approve the engagement before any mission can run.</p>
    </form>
  );
}

function Engagements() {
  const { can, me } = useApp();
  const { data, reload, error } = useApi<any[]>("/api/engagements");
  const [creating, setCreating] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const decide = async (id: string, approve: boolean) => {
    try { await api(`/api/engagements/${id}/decision`, { method: "POST", json: { approve } }); reload(); } catch (x: any) { setErr(x.message); }
  };
  return (
    <div className="space-y-4">
      <ErrorBox error={err || error} />
      {can("engagement.create") && <Button variant="primary" onClick={() => setCreating(true)}>New engagement</Button>}
      <Drawer open={creating} onClose={() => setCreating(false)} title="New authorized engagement">
        <EngagementForm onDone={() => { setCreating(false); reload(); }} />
      </Drawer>
      {data?.map((e) => (
        <Panel key={e.id} title={<span>{e.client} · {e.name}</span>} actions={
          <>
            <Status s={e.status} />
            {e.status === "draft" && can("engagement.approve") && e.created_by !== me.username && (
              <><Button small variant="primary" onClick={() => decide(e.id, true)}>Approve</Button><Button small variant="danger" onClick={() => decide(e.id, false)}>Reject</Button></>
            )}
          </>
        }>
          <div className="grid gap-4 md:grid-cols-2">
            <KV rows={[
              ["Authorization", e.authorization_ref], ["Contact", e.authorized_contact],
              ["Window", `${fmt.date(e.starts_at)} → ${fmt.date(e.ends_at)}`],
              ["Active recon", e.allow_active_recon ? "authorized" : "no"], ["Active validation", e.allow_active_validation ? "authorized (per-task approval)" : "no"],
              ["Rate limit", `${e.rate_limit_rps} req/s`], ["Created / approved", `${e.created_by} / ${e.approved_by ?? "—"}`],
            ]} />
            <div className="space-y-3"><div className="space-y-1">
              {e.scope.map((s: any) => (
                <div key={s.id} className="flex items-center gap-2 text-xs">
                  <Badge cls={s.excluded ? "bg-red-950 text-red-300 ring-red-800" : "bg-ink-700 text-zinc-300 ring-ink-600"}>{s.excluded ? "EXCLUDE" : s.kind}</Badge>
                  <Mono>{s.value}</Mono><span className="text-zinc-600">crit {s.criticality}</span>
                </div>
              ))}
            </div>
            <CapabilityPanel engagement={e} canEdit={can("engagement.create")} onChanged={reload} /></div>
          </div>
        </Panel>
      ))}
    </div>
  );
}

function Approvals() {
  const { can } = useApp();
  const { data, reload } = useApi<any[]>("/api/approvals");
  const [err, setErr] = useState<string | null>(null);
  const [comment, setComment] = useState("");
  useEvents((e) => e.type === "approval" && reload());
  const decide = async (id: string, approve: boolean) => {
    try { await api(`/api/approvals/${id}/decision`, { method: "POST", json: { approve, comment } }); setComment(""); reload(); } catch (x: any) { setErr(x.message); }
  };
  return (
    <div className="space-y-3">
      <ErrorBox error={err} />
      <p className="text-xs text-zinc-500">Active validation never runs without a human decision. Approval is bound to the exact targets listed; the mission creator cannot approve their own validation (two-person rule).</p>
      {data?.length === 0 && <Empty>No approval requests</Empty>}
      {data?.map((a) => (
        <Panel key={a.id} title={a.action} actions={<Status s={a.status} />}>
          <KV rows={[["Requested by", a.requested_by], ["Class", a.action_class], ["Justification", a.justification], ["Requested", fmt.date(a.created_at)],
            ["Decision", a.decided_by ? `${a.decided_by} · ${fmt.date(a.decided_at)} · ${a.comment || ""}` : "—"]]} />
          <div className="mt-3 rounded bg-ink-950 p-2">
            <div className="mb-1 text-[11px] uppercase text-zinc-500">Exact targets ({a.targets.length})</div>
            {a.targets.map((t: string) => <div key={t}><Mono>{t}</Mono></div>)}
          </div>
          {a.status === "pending" && can("approval.decide") && (
            <div className="mt-3 flex gap-2">
              <input className={inputCls} placeholder="Decision comment (recorded in audit log)" value={comment} onChange={(e) => setComment(e.target.value)} />
              <Button variant="primary" onClick={() => decide(a.id, true)}>Approve</Button>
              <Button variant="danger" onClick={() => decide(a.id, false)}>Reject</Button>
            </div>
          )}
        </Panel>
      ))}
    </div>
  );
}

const MSG_COLORS: Record<string, string> = {
  finding: "text-orange-300", observation: "text-sky-300", task_request: "text-fuchsia-300", approval_required: "text-amber-300",
  conflict: "text-red-300", integration_unavailable: "text-zinc-500", capability_restricted: "text-amber-300", analysis: "text-emerald-300", task_status: "text-zinc-300", task_assigned: "text-zinc-500",
};

function MissionDetail({ id }: { id: string }) {
  const { can } = useApp();
  const mission = useApi<any>(`/api/missions/${id}`);
  const tasks = useApi<any[]>(`/api/missions/${id}/tasks`);
  const msgs = useApi<any[]>(`/api/missions/${id}/messages?limit=300`);
  const [feed, setFeed] = useState<any[]>([]);
  const [sel, setSel] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  useEvents((e: LiveEvent) => {
    if (e.mission_id !== id) return;
    if (e.type === "message") setFeed((f) => [e.data, ...f].slice(0, 400));
    if (e.type === "task" || e.type === "mission") { tasks.reload(); mission.reload(); }
  }, id);
  const all = useMemo(() => {
    const seen = new Set<string>();
    return [...feed, ...(msgs.data ?? [])].filter((m) => !seen.has(m.id) && seen.add(m.id))
      .filter((m) => !filter || m.msg_type === filter || m.type === filter);
  }, [feed, msgs.data, filter]);
  const act = async (path: string) => { try { await api(path, { method: "POST" }); mission.reload(); tasks.reload(); } catch (x: any) { setErr(x.message); } };
  const m = mission.data;
  if (!m) return <Empty>Loading…</Empty>;
  const phases = Object.entries((tasks.data ?? []).reduce((acc: any, t: any) => ((acc[t.phase] ??= []).push(t), acc), {})).sort((a, b) => +a[0] - +b[0]);
  return (
    <div className="space-y-4">
      <ErrorBox error={err} />
      <Panel title={<span>{m.client} · {m.name}</span>} actions={
        <>
          <Status s={m.status} />
          {can("mission.control") && m.status === "planned" && <Button small variant="primary" onClick={() => act(`/api/missions/${id}/start`)}>Start mission</Button>}
          {can("mission.control") && ["running", "awaiting_approval"].includes(m.status) && <>
            <Button small onClick={() => act(`/api/missions/${id}/resume`)}>Resume</Button>
            <Button small variant="danger" onClick={() => act(`/api/missions/${id}/cancel`)}>Cancel</Button></>}
        </>
      }>
        <KV rows={[["Objective", m.objective || "—"], ["Started", fmt.date(m.started_at)], ["Finished", fmt.date(m.finished_at)], ["Error", m.error],
          ["Tasks", Object.entries(m.task_counts).map(([k, v]) => `${k}: ${v}`).join(" · ")]]} />
      </Panel>
      <div className="grid gap-4 xl:grid-cols-[1.3fr_1fr]">
        <Panel title="Execution DAG (by phase)">
          {!phases.length && <Empty>Not planned yet — start the mission to build the plan.</Empty>}
          <div className="flex gap-3 overflow-x-auto pb-2">
            {phases.map(([phase, ts]: any) => (
              <div key={phase} className="min-w-[170px] space-y-2">
                <div className="text-[10px] uppercase tracking-wider text-zinc-600">phase {phase}</div>
                {ts.map((t: any) => (
                  <button key={t.id} onClick={() => setSel(t)} className={`block w-full rounded border p-2 text-left text-xs transition hover:border-forge-600 ${t.status === "running" ? "border-sky-700 bg-sky-950/30" : t.status === "awaiting_approval" ? "border-amber-600 bg-amber-950/30" : "border-ink-700 bg-ink-850"}`}>
                    <div className="font-medium text-zinc-200">{t.agent}</div>
                    <div className="text-zinc-500">{t.action}{t.requires_approval ? " 🔒" : ""}</div>
                    <div className="mt-1 flex items-center justify-between"><Status s={t.status} /><span className="text-zinc-600">{fmt.ms(t.duration_ms)}</span></div>
                  </button>
                ))}
              </div>
            ))}
          </div>
        </Panel>
        <Panel title="Inter-agent message stream" actions={
          <select value={filter} onChange={(e) => setFilter(e.target.value)} className="!py-0.5 text-xs">
            <option value="">all types</option>{Object.keys(MSG_COLORS).map((k) => <option key={k}>{k}</option>)}
          </select>} pad={false}>
          <div className="h-[420px] overflow-y-auto font-mono text-[11px]">
            {all.map((x) => (
              <div key={x.id} className="border-b border-ink-800 px-3 py-1.5">
                <span className="text-zinc-600">{new Date(x.created_at).toLocaleTimeString()}</span>{" "}
                <span className="text-zinc-400">{x.sender}</span><span className="text-zinc-600"> → {x.recipient} </span>
                <span className={MSG_COLORS[x.msg_type ?? x.type] ?? "text-zinc-300"}>[{x.msg_type ?? x.type}]</span>{" "}
                <span className="text-zinc-200">{x.subject}</span>
                {(x.msg_type ?? x.type) === "analysis" && x.payload?.text && <div className="mt-1 whitespace-pre-wrap font-sans text-zinc-400">{x.payload.text.slice(0, 800)}</div>}
                {(x.msg_type ?? x.type) === "integration_unavailable" && <div className="text-zinc-600">{x.payload?.reason}</div>}
                {(x.msg_type ?? x.type) === "capability_restricted" && <div className="text-amber-400/70">{x.payload?.reason}</div>}
              </div>
            ))}
            {!all.length && <Empty>No messages yet</Empty>}
          </div>
        </Panel>
      </div>
      <Drawer open={!!sel} onClose={() => setSel(null)} title={sel ? `${sel.agent}.${sel.action}` : ""}>
        {sel && <>
          <KV rows={[["Status", <Status s={sel.status} />], ["Rationale", sel.rationale], ["Created by", sel.created_by], ["Attempts", `${sel.attempts}/${sel.max_attempts}`],
            ["Started", fmt.date(sel.started_at)], ["Duration", fmt.ms(sel.duration_ms)], ["Error", sel.error], ["Approval", sel.approval_id]]} />
          {sel.result?.restricted?.length > 0 && <Panel title="Restricted by engagement capability">{sel.result.restricted.map((u: any, i: number) => <div key={i} className="text-xs"><b>{u.tool}</b>: <span className="text-zinc-500">{u.reason}</span></div>)}</Panel>}
          {sel.result?.unavailable?.length > 0 && <Panel title="Integrations unavailable">{sel.result.unavailable.map((u: any, i: number) => <div key={i} className="text-xs"><b>{u.integration}</b>: <span className="text-zinc-500">{u.reason}</span></div>)}</Panel>}
          {sel.result?.llm_unavailable && <div className="text-xs text-zinc-500">LLM analysis unavailable: {sel.result.llm_unavailable}</div>}
          <Panel title="Result"><pre className="overflow-x-auto whitespace-pre-wrap text-xs text-zinc-300">{JSON.stringify(sel.result, null, 2)}</pre></Panel>
          {can("mission.control") && ["failed", "partial"].includes(sel.status) && <Button onClick={() => { act(`/api/missions/${id}/tasks/${sel.id}/retry`); setSel(null); }}>Retry task</Button>}
        </>}
      </Drawer>
    </div>
  );
}

function NewMission({ onDone }: { onDone: (id: string) => void }) {
  const eng = useApi<any[]>("/api/engagements");
  const [f, setF] = useState({ engagement_id: "", name: "", objective: "", options: "{}" });
  const [err, setErr] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const m = await api("/api/missions", { method: "POST", json: { ...f, options: JSON.parse(f.options || "{}") } });
      onDone(m.id);
    } catch (x: any) { setErr(x.message); }
  };
  return (
    <form onSubmit={submit} className="space-y-3">
      <ErrorBox error={err} />
      <Field label="Approved engagement">
        <select className="w-full" value={f.engagement_id} onChange={(e) => setF({ ...f, engagement_id: e.target.value })} required>
          <option value="">—</option>{eng.data?.filter((e) => e.status === "approved").map((e) => <option key={e.id} value={e.id}>{e.client} · {e.name}</option>)}
        </select>
      </Field>
      <Field label="Mission name"><input className={inputCls} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required /></Field>
      <Field label="Objective"><textarea className={inputCls} rows={2} value={f.objective} onChange={(e) => setF({ ...f, objective: e.target.value })} /></Field>
      <Field label="Options (JSON)" hint='e.g. {"network_recon":{"top_ports":200},"ad":{"domains":{"corp.local":{"server":"dc01.corp.local","bind_user":"CORP\\\\auditor"}}},"agents":["osint","web_recon"]}'>
        <textarea className={`${inputCls} font-mono text-xs`} rows={4} value={f.options} onChange={(e) => setF({ ...f, options: e.target.value })} />
      </Field>
      <Button type="submit" variant="primary">Create mission</Button>
    </form>
  );
}

export default function MissionControl() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") ?? "mission";
  const { missionId, setMissionId, can, missions } = useApp();
  const [creating, setCreating] = useState(false);
  return (
    <>
      <PageTitle title="Red Team Mission Control" sub="Authorize engagements, run missions, approve checkpoints, watch agents collaborate live"
        actions={can("mission.create") && <Button variant="primary" onClick={() => setCreating(true)}>New mission</Button>} />
      <Tabs active={tab} onChange={(t) => setParams({ tab: t })} tabs={[
        { id: "mission", label: "Current mission" }, { id: "analyst", label: "Ask analyst" }, { id: "all", label: "All missions" }, { id: "engagements", label: "Engagements" }, { id: "approvals", label: "Approvals" }]} />
      <div className="mt-4">
        {tab === "mission" && (missionId ? <MissionDetail id={missionId} /> : <Empty>Select or create a mission.</Empty>)}
        {tab === "analyst" && (missionId ? <Analyst missionId={missionId} /> : <Empty>Select a mission to ask about.</Empty>)}
        {tab === "all" && <Panel pad={false}><Table rows={missions} onRow={(m: any) => { setMissionId(m.id); setParams({ tab: "mission" }); }} cols={[
          { key: "client", label: "Client" }, { key: "name", label: "Mission" }, { key: "status", label: "Status", render: (m) => <Status s={m.status} /> },
          { key: "finding_counts", label: "Findings", render: (m) => Object.values(m.finding_counts).reduce((a: number, b: any) => a + b, 0) as number },
          { key: "created_at", label: "Created", render: (m) => fmt.date(m.created_at) }]} /></Panel>}
        {tab === "engagements" && <Engagements />}
        {tab === "approvals" && <Approvals />}
      </div>
      <Drawer open={creating} onClose={() => setCreating(false)} title="New mission">
        <NewMission onDone={(id) => { setCreating(false); setMissionId(id); setParams({ tab: "mission" }); }} />
      </Drawer>
    </>
  );
}
