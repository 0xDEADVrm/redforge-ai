import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, auth, fmt, useApi, useLiveReload } from "../api";
import { NeedMission, PageTitle, useApp } from "../App";
import { Badge, Button, Drawer, ErrorBox, inputCls, KV, Mono, Panel, Sev, SEVERITIES, Status, Table } from "../components/ui";

const STATUSES = ["detected", "validated", "not_reproduced", "false_positive", "accepted_risk", "remediated"];

export function FindingDrawer({ id, onClose, onChange }: { id: string | null; onClose: () => void; onChange?: () => void }) {
  const { can } = useApp();
  const { data: f, reload } = useApi<any>(id ? `/api/findings/${id}` : null);
  const [status, setStatus] = useState("");
  const [comment, setComment] = useState("");
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => setStatus(f?.status ?? ""), [f]);
  const save = async () => {
    try { await api(`/api/findings/${id}`, { method: "PATCH", json: { status, comment } }); setComment(""); reload(); onChange?.(); } catch (x: any) { setErr(x.message); }
  };
  return (
    <Drawer open={!!id} onClose={onClose} title={f ? <span className="flex items-center gap-2"><Sev s={f.severity} />{f.title}</span> : "…"}>
      {f && <>
        <ErrorBox error={err} />
        <KV rows={[["Target", <Mono>{f.target}</Mono>], ["Status", <Status s={f.status} />], ["Confidence", `${Math.round(f.confidence * 100)}%`],
          ["Source", `${f.source_agent} / ${f.tool}`], ["Corroborated by", (f.corroborated_by ?? []).join(", ") || "—"], ["Category", f.category],
          ["CVE", f.cve_ids.join(", ") || "—"], ["CVSS / EPSS", `${f.cvss ?? "—"} / ${f.epss != null ? f.epss.toFixed(3) : "—"}`],
          ["CISA KEV", f.kev ? <Badge cls="bg-red-950 text-red-300 ring-red-700">KNOWN EXPLOITED</Badge> : "no"],
          ["CWE", f.cwe_ids.join(", ") || "—"], ["ATT&CK", f.attack_techniques.join(", ") || "—"], ["Detected", fmt.date(f.created_at)]]} />
        {f.risk_score != null && (
          <Panel title={`Risk ${f.risk_score} · ${f.risk_rationale.priority}`}>
            <div className="grid grid-cols-3 gap-2 text-xs">
              {Object.entries(f.risk_rationale).filter(([k]) => !["priority", "formula"].includes(k)).map(([k, v]) => (
                <div key={k}><div className="text-zinc-500">{k.replace(/_/g, " ")}</div><div className="tabular-nums text-zinc-200">{String(v)}</div></div>))}
            </div>
            <div className="mt-2 text-[11px] text-zinc-600">{f.risk_rationale.formula}</div>
          </Panel>
        )}
        <Panel title="Description"><div className="whitespace-pre-wrap text-sm text-zinc-300">{f.description}</div></Panel>
        <Panel title="Remediation"><div className="whitespace-pre-wrap text-sm text-zinc-300">{f.remediation}</div></Panel>
        {f.validation?.result && <Panel title="Validation"><KV rows={[["Result", f.validation.result], ["Checked", fmt.date(f.validation.checked_at)], ["Approval", f.validation.approval_id],
          ["Observed", <pre className="whitespace-pre-wrap text-xs">{JSON.stringify(f.validation.observed, null, 1)}</pre>]]} /></Panel>}
        <Panel title={`Evidence (${f.evidence.length})`}>
          {f.evidence.map((e: any) => (
            <div key={e.id} className="mb-2 rounded bg-ink-950 p-2 text-xs">
              <div className="flex justify-between"><b>{e.tool}</b><span className="text-zinc-500">{fmt.date(e.created_at)}</span></div>
              <div className="text-zinc-500">{e.description}</div>
              <div><Mono>sha256 {e.sha256}</Mono></div>
              {e.command && <div className="mt-1"><Mono>$ {e.command}</Mono></div>}
              {can("evidence.read_raw") && <a className="text-forge-400 hover:underline" target="_blank" href={`/api/evidence/${e.id}/raw?token=${auth.token}`}>view raw output →</a>}
            </div>
          ))}
        </Panel>
        {f.references?.length > 0 && <Panel title="References">{f.references.map((r: string) => <div key={r} className="break-all text-xs text-zinc-400">{r}</div>)}</Panel>}
        {can("finding.triage") && (
          <Panel title="Triage">
            <div className="flex gap-2">
              <select value={status} onChange={(e) => setStatus(e.target.value)}>{STATUSES.map((s) => <option key={s}>{s}</option>)}</select>
              <input className={inputCls} placeholder="Comment (audited)" value={comment} onChange={(e) => setComment(e.target.value)} />
              <Button variant="primary" onClick={save}>Save</Button>
            </div>
            {(f.validation?.triage ?? []).map((t: any, i: number) => <div key={i} className="mt-1 text-[11px] text-zinc-500">{t.by} · {fmt.date(t.at)}: {t.from.status} → {t.to.status} {t.comment}</div>)}
          </Panel>
        )}
      </>}
    </Drawer>
  );
}

function Body({ mid }: { mid: string }) {
  const [params, setParams] = useSearchParams();
  const [sev, setSev] = useState("");
  const [status, setStatus] = useState("");
  const [cat, setCat] = useState("");
  const [q, setQ] = useState("");
  const qs = new URLSearchParams({ mission_id: mid, ...(sev && { severity: sev }), ...(status && { status }), ...(cat && { category: cat }), ...(q && { q }) });
  const { data, reload } = useApi<any[]>(`/api/findings?${qs}`);
  useLiveReload(reload, ["finding"], mid);
  const cats = [...new Set((data ?? []).map((f) => f.category))];
  return (
    <>
      <Panel pad={false} title={`${data?.length ?? 0} findings`} actions={<>
        <input className={`${inputCls} !w-48 !py-0.5`} placeholder="search title/target" value={q} onChange={(e) => setQ(e.target.value)} />
        <select value={sev} onChange={(e) => setSev(e.target.value)} className="!py-0.5 text-xs"><option value="">all severities</option>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
        <select value={status} onChange={(e) => setStatus(e.target.value)} className="!py-0.5 text-xs"><option value="">all statuses</option>{STATUSES.map((s) => <option key={s}>{s}</option>)}</select>
        <select value={cat} onChange={(e) => setCat(e.target.value)} className="!py-0.5 text-xs"><option value="">all categories</option>{cats.map((s) => <option key={s}>{s}</option>)}</select></>}>
        <Table rows={data} onRow={(f) => setParams({ f: f.id })} cols={[
          { key: "risk_score", label: "Risk", render: (f) => <span className="font-semibold tabular-nums text-forge-400">{f.risk_score ?? "—"}</span>, sort: (f) => f.risk_score ?? -1 },
          { key: "severity", label: "Sev", render: (f) => <Sev s={f.severity} />, sort: (f) => SEVERITIES.length - SEVERITIES.indexOf(f.severity) },
          { key: "title", label: "Finding", render: (f) => <div><div className="text-zinc-200">{f.title}</div><Mono>{f.target}</Mono></div> },
          { key: "category", label: "Category" },
          { key: "intel", label: "Intel", render: (f) => <span className="space-x-1">{f.kev && <Badge cls="bg-red-950 text-red-300 ring-red-700">KEV</Badge>}{f.epss != null && <Badge cls="bg-ink-700 ring-ink-600">EPSS {f.epss.toFixed(2)}</Badge>}{f.cve_ids.slice(0, 2).map((c: string) => <Badge key={c} cls="bg-ink-700 ring-ink-600">{c}</Badge>)}</span> },
          { key: "confidence", label: "Conf", render: (f) => `${Math.round(f.confidence * 100)}%` },
          { key: "status", label: "Status", render: (f) => <Status s={f.status} /> },
          { key: "source_agent", label: "Agent" }]} />
      </Panel>
      <FindingDrawer id={params.get("f")} onClose={() => setParams({})} onChange={reload} />
    </>
  );
}

export default function Vulns() {
  const { missionId } = useApp();
  return <><PageTitle title="Vulnerability Intelligence" sub="Evidence-backed findings with CVE/KEV/EPSS correlation, validation status and triage" /><NeedMission>{missionId && <Body mid={missionId} />}</NeedMission></>;
}
