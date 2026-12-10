import { FormEvent, useState } from "react";
import { api, fmt, useApi } from "../api";
import { PageTitle, useApp } from "../App";
import { Badge, Button, Empty, ErrorBox, Field, inputCls, Mono, Panel, Table, Tabs } from "../components/ui";

const CLASS_CLS: Record<string, string> = {
  analysis: "bg-ink-700 text-zinc-300 ring-ink-600", passive: "bg-sky-950 text-sky-300 ring-sky-800",
  active_recon: "bg-amber-950 text-amber-300 ring-amber-800", active_validation: "bg-red-950 text-red-300 ring-red-800",
};

function Users() {
  const { data, reload, error } = useApi<any[]>("/api/users");
  const [f, setF] = useState({ username: "", password: "", role: "viewer" });
  const [err, setErr] = useState<string | null>(null);
  const create = async (e: FormEvent) => {
    e.preventDefault();
    try { await api("/api/users", { method: "POST", json: f }); setF({ username: "", password: "", role: "viewer" }); reload(); } catch (x: any) { setErr(x.message); }
  };
  const patch = async (id: string, body: any) => { try { await api(`/api/users/${id}`, { method: "PATCH", json: body }); reload(); } catch (x: any) { setErr(x.message); } };
  return (
    <div className="space-y-4">
      <ErrorBox error={err || error} />
      <Panel title="Create user">
        <form onSubmit={create} className="grid grid-cols-[1fr_1fr_160px_auto] items-end gap-3">
          <Field label="Username"><input className={inputCls} value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} required /></Field>
          <Field label="Password (12+ chars)"><input type="password" className={inputCls} value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} required minLength={12} /></Field>
          <Field label="Role"><select className="w-full" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{["viewer", "analyst", "operator", "approver", "admin"].map((r) => <option key={r}>{r}</option>)}</select></Field>
          <Button type="submit" variant="primary">Create</Button>
        </form>
      </Panel>
      <Panel pad={false}>
        <Table rows={data} cols={[{ key: "username", label: "User" },
          { key: "role", label: "Role", render: (u) => <select value={u.role} onChange={(e) => patch(u.id, { role: e.target.value })} className="!py-0.5 text-xs">{["viewer", "analyst", "operator", "approver", "admin"].map((r) => <option key={r}>{r}</option>)}</select> },
          { key: "is_active", label: "Active", render: (u) => <Button small variant={u.is_active ? "ghost" : "danger"} onClick={() => patch(u.id, { is_active: !u.is_active })}>{u.is_active ? "active — disable" : "disabled — enable"}</Button> },
          { key: "created_at", label: "Created", render: (u) => fmt.date(u.created_at) }]} />
      </Panel>
    </div>
  );
}

function Audit() {
  const [action, setAction] = useState("");
  const { data } = useApi<any[]>(`/api/audit?limit=500${action ? `&action=${encodeURIComponent(action)}` : ""}`);
  const verify = useApi<any>("/api/audit/verify");
  return (
    <div className="space-y-4">
      <Panel title="Hash-chain integrity" actions={<Button small onClick={verify.reload}>Re-verify</Button>}>
        {verify.data ? (verify.data.valid
          ? <div className="text-sm text-emerald-400">✓ Chain valid — {verify.data.records_checked} records. Head <Mono>{verify.data.head?.slice(0, 24)}…</Mono></div>
          : <div className="text-sm text-red-400">✗ Chain BROKEN at sequence {verify.data.broken_at_seq}. The audit log has been tampered with.</div>) : "…"}
        <p className="mt-1 text-[11px] text-zinc-600">Each record hashes its content with the previous record's hash. The database also rejects UPDATE and DELETE on the audit table.</p>
      </Panel>
      <Panel title="Audit log" pad={false} actions={<input className={`${inputCls} !w-56 !py-0.5`} placeholder="action prefix (e.g. tool., approval.)" value={action} onChange={(e) => setAction(e.target.value)} />}>
        <div className="max-h-[620px] overflow-y-auto">
          <Table rows={data} rowKey="seq" dense cols={[{ key: "seq", label: "#" }, { key: "ts", label: "Time", render: (r) => <Mono>{fmt.date(r.ts)}</Mono> },
            { key: "actor", label: "Actor" }, { key: "action", label: "Action", render: (r) => <span className={r.action.includes("denied") || r.action.includes("blocked") || r.action.includes("failed") ? "text-red-400" : ""}>{r.action}</span> },
            { key: "object", label: "Object", render: (r) => <Mono>{r.object_type}:{r.object_id?.slice(0, 10)}</Mono> },
            { key: "details", label: "Details", render: (r) => <span className="font-mono text-[10px] text-zinc-500">{JSON.stringify(r.details).slice(0, 180)}</span> }]} />
        </div>
      </Panel>
    </div>
  );
}

function Tools() {
  const { data } = useApi<any[]>("/api/tools");
  return (
    <Panel pad={false} title="Security tool integrations">
      <Table rows={data} rowKey="name" cols={[{ key: "name", label: "Tool" }, { key: "action_class", label: "Class", render: (t) => <Badge cls={CLASS_CLS[t.action_class]}>{t.action_class}</Badge> },
        { key: "target_kind", label: "Target" }, { key: "available", label: "Status", render: (t) => t.available ? <span className="text-emerald-400">available</span> : <span className="text-zinc-500">unavailable</span> },
        { key: "availability_reason", label: "Detail", render: (t) => <span className="text-xs text-zinc-500">{t.availability_reason}</span> }, { key: "description", label: "Description", render: (t) => <span className="text-xs">{t.description}</span> }]} />
    </Panel>
  );
}

export default function Settings() {
  const { can } = useApp();
  const tabs = [{ id: "tools", label: "Tool integrations" }, ...(can("audit.read") ? [{ id: "audit", label: "Audit log" }] : []), ...(can("users.manage") ? [{ id: "users", label: "Users & RBAC" }] : [])];
  const [tab, setTab] = useState("tools");
  return (
    <>
      <PageTitle title="System Settings and Audit Logs" />
      <Tabs tabs={tabs} active={tab} onChange={setTab} />
      <div className="mt-4">
        {tab === "tools" && <Tools />}
        {tab === "audit" && (can("audit.read") ? <Audit /> : <Empty>No permission</Empty>)}
        {tab === "users" && <Users />}
      </div>
    </>
  );
}
