import { useState } from "react";
import { api, auth, fmt, useApi } from "../api";
import { NeedMission, PageTitle, useApp } from "../App";
import { Button, ErrorBox, inputCls, KV, Mono, Panel, Table } from "../components/ui";

function Body({ mid }: { mid: string }) {
  const { can } = useApp();
  const reports = useApi<string[]>(`/api/missions/${mid}/reports`);
  const conflicts = useApi<any[]>(`/api/missions/${mid}/conflicts`);
  const tasks = useApi<any[]>(`/api/missions/${mid}/tasks`);
  const [err, setErr] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [evId, setEvId] = useState("");
  const [ev, setEv] = useState<any>(null);
  const gen = async () => {
    try {
      const r = await api(`/api/missions/${mid}/report`, { method: "POST" });
      setInfo(r.pdf ? "HTML and PDF generated." : `HTML generated. PDF unavailable: ${r.pdf_unavailable_reason}.`);
      reports.reload();
    } catch (x: any) { setErr(x.message); }
  };
  const lookup = async () => { try { setEv(await api(`/api/evidence/${evId.trim()}`)); setErr(null); } catch (x: any) { setErr(x.message); setEv(null); } };
  const unavailable = new Map<string, string>();
  (tasks.data ?? []).forEach((t) => (t.result?.unavailable ?? []).forEach((u: any) => unavailable.set(u.integration, u.reason)));
  return (
    <div className="space-y-4">
      <ErrorBox error={err} />
      {info && <div className="rounded border border-ink-600 bg-ink-850 px-3 py-2 text-sm text-zinc-300">{info}</div>}
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Assessment reports" actions={can("report.generate") && <Button small variant="primary" onClick={gen}>Regenerate now</Button>} pad={false}>
          <Table rows={(reports.data ?? []).map((n) => ({ id: n }))} empty="No reports — the Reporting agent produces one at the end of each mission" cols={[
            { key: "id", label: "File", render: (r) => <Mono>{r.id}</Mono> },
            { key: "open", label: "", render: (r) => <a className="text-forge-400 hover:underline" target="_blank" href={`/api/missions/${mid}/reports/${r.id}?token=${auth.token}`}>{r.id.endsWith(".pdf") ? "download" : "open"}</a> }]} />
        </Panel>
        <Panel title="Integrations unavailable during this mission">
          {unavailable.size ? [...unavailable].map(([k, v]) => <div key={k} className="mb-1 text-xs"><b className="text-zinc-300">{k}</b> <span className="text-zinc-500">{v}</span></div>)
            : <div className="text-sm text-zinc-500">All requested integrations ran.</div>}
          <p className="mt-2 text-[11px] text-zinc-600">Listed in the report as well; no results are fabricated for unavailable integrations.</p>
        </Panel>
        <Panel title="Evidence integrity lookup">
          <div className="flex gap-2"><input className={inputCls} placeholder="evidence id" value={evId} onChange={(e) => setEvId(e.target.value)} /><Button onClick={lookup}>Verify</Button></div>
          {ev && <div className="mt-3"><KV rows={[["Integrity", ev.integrity_ok ? <span className="text-emerald-400">SHA-256 verified</span> : <span className="text-red-400">MISMATCH</span>],
            ["SHA-256", <Mono>{ev.sha256}</Mono>], ["Tool / agent", `${ev.tool} / ${ev.agent}`], ["Kind", ev.kind], ["Size", `${ev.size} bytes`], ["Created", fmt.date(ev.created_at)],
            ["Command", ev.command ? <Mono>{ev.command}</Mono> : "—"],
            ["Raw", can("evidence.read_raw") ? <a className="text-forge-400" target="_blank" href={`/api/evidence/${ev.id}/raw?token=${auth.token}`}>open (access is audited)</a> : "no permission"]]} /></div>}
        </Panel>
        <Panel title="Conflicting results & resolutions" pad={false}>
          <Table rows={conflicts.data} empty="No conflicts detected" cols={[{ key: "subject", label: "Subject" }, { key: "resolution", label: "Resolution", render: (c) => <span className="text-xs text-zinc-400">{c.resolution}</span> }]} />
        </Panel>
      </div>
    </div>
  );
}

export default function Reports() {
  const { missionId } = useApp();
  return <><PageTitle title="Reports and Evidence" sub="Professional penetration test reports with hash-verified evidence" /><NeedMission>{missionId && <Body mid={missionId} />}</NeedMission></>;
}
