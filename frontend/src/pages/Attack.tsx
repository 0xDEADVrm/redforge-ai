import { useState } from "react";
import { api, useApi } from "../api";
import { NeedMission, PageTitle, useApp } from "../App";
import { Button, Drawer, Empty, ErrorBox, inputCls, KV, Panel, Status } from "../components/ui";

const TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion",
  "credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"];
const STATUS_BG: Record<string, string> = {
  planned: "border-ink-600 bg-ink-800", executed: "border-sky-700 bg-sky-950/50", detected: "border-emerald-700 bg-emerald-950/50",
  not_detected: "border-red-700 bg-red-950/50", blocked: "border-violet-700 bg-violet-950/40",
};

function Body({ mid }: { mid: string }) {
  const { can } = useApp();
  const { data, reload } = useApi<any[]>(`/api/missions/${mid}/techniques`);
  const [sel, setSel] = useState<any>(null);
  const [note, setNote] = useState("");
  const [err, setErr] = useState<string | null>(null);
  if (!data) return <Empty>Loading…</Empty>;
  if (!data.length) return <Empty>No ATT&CK emulation plan for this mission yet.</Empty>;
  const used = TACTICS.filter((t) => data.some((x) => (x.attributes.tactics ?? []).includes(t)));
  const unmapped = data.filter((x) => !(x.attributes.tactics ?? []).length);
  const set = async (status: string) => {
    try {
      const r = await api(`/api/missions/${mid}/techniques/${sel.identifier}`, { method: "PATCH", json: { status, note } });
      setSel(r); setNote(""); reload();
    } catch (x: any) { setErr(x.message); }
  };
  const cell = (t: any) => (
    <button key={t.identifier} onClick={() => setSel(t)} className={`block w-full rounded border p-2 text-left text-xs hover:brightness-125 ${STATUS_BG[t.attributes.status] ?? STATUS_BG.planned}`}>
      <div className="font-mono text-[10px] text-zinc-500">{t.identifier}</div>
      <div className="text-zinc-200">{t.attributes.name ?? "(ATT&CK KB unavailable)"}</div>
      <div className="mt-1 flex justify-between text-[10px] text-zinc-500"><span>{(t.attributes.finding_ids ?? []).length} findings</span><span>{t.attributes.detection_status ?? ""}</span></div>
    </button>
  );
  return (
    <>
      <div className="mb-3 flex gap-3 text-[11px] text-zinc-400">{Object.keys(STATUS_BG).map((s) => <span key={s} className={`rounded border px-2 py-0.5 ${STATUS_BG[s]}`}>{s.replace("_", " ")}</span>)}</div>
      <div className="flex gap-2 overflow-x-auto pb-3">
        {used.map((tac) => (
          <div key={tac} className="w-48 shrink-0">
            <div className="mb-2 border-b-2 border-forge-700 pb-1 text-[11px] font-semibold uppercase tracking-wide text-zinc-300">{tac.replace(/-/g, " ")}</div>
            <div className="space-y-1.5">{data.filter((x) => (x.attributes.tactics ?? []).includes(tac)).map(cell)}</div>
          </div>
        ))}
        {unmapped.length > 0 && <div className="w-48 shrink-0"><div className="mb-2 border-b-2 border-ink-600 pb-1 text-[11px] uppercase text-zinc-500">unmapped</div><div className="space-y-1.5">{unmapped.map(cell)}</div></div>}
      </div>
      <Drawer open={!!sel} onClose={() => setSel(null)} title={sel ? `${sel.identifier} ${sel.attributes.name ?? ""}` : ""}>
        {sel && <>
          <ErrorBox error={err} />
          <KV rows={[["Status", <Status s={sel.attributes.status} />], ["Tactics", (sel.attributes.tactics ?? []).join(", ")], ["Detection coverage", sel.attributes.detection_status ?? "not assessed"],
            ["Data sources", (sel.attributes.data_sources ?? []).join(", ") || "—"], ["Linked findings", (sel.attributes.finding_ids ?? []).length],
            ["Reference", sel.attributes.url ? <a className="text-forge-400" href={sel.attributes.url} target="_blank">{sel.attributes.url}</a> : "—"]]} />
          <Panel title="Controlled emulation procedure"><p className="text-sm text-zinc-300">{sel.attributes.procedure}</p>
            <p className="mt-2 text-[11px] text-zinc-600">The platform plans and tracks emulation; execution is performed by the operator under the rules of engagement.</p></Panel>
          {sel.attributes.detection && <Panel title="ATT&CK detection guidance"><p className="whitespace-pre-wrap text-xs text-zinc-400">{sel.attributes.detection}</p></Panel>}
          {can("mission.control") && <Panel title="Record outcome">
            <input className={inputCls} placeholder="Note (e.g. SIEM alert id)" value={note} onChange={(e) => setNote(e.target.value)} />
            <div className="mt-2 flex flex-wrap gap-2">{["executed", "detected", "not_detected", "blocked", "planned"].map((s) => <Button key={s} small onClick={() => set(s)}>{s.replace("_", " ")}</Button>)}</div>
            {(sel.attributes.history ?? []).map((h: any, i: number) => <div key={i} className="mt-1 text-[11px] text-zinc-500">{h.by}: {h.status} {h.note}</div>)}
          </Panel>}
        </>}
      </Drawer>
    </>
  );
}

export default function Attack() {
  const { missionId } = useApp();
  return <><PageTitle title="MITRE ATT&CK Navigator" sub="Techniques reachable through observed weaknesses, emulation status and detection outcomes" /><NeedMission>{missionId && <Body mid={missionId} />}</NeedMission></>;
}
