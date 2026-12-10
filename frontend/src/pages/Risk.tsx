import { useState } from "react";
import { useApi } from "../api";
import { NeedMission, PageTitle, useApp } from "../App";
import { Bar, Empty, Panel, Sev, Stat, Table } from "../components/ui";
import { FindingDrawer } from "./Vulns";

const BAND_HEX: Record<string, string> = { P1: "#b91c1c", P2: "#ef4444", P3: "#f97316", P4: "#71717a" };

function Body({ mid }: { mid: string }) {
  const { missions } = useApp();
  const rs = useApi<any[]>(`/api/missions/${mid}/assets?kind=risk_summary`);
  const findings = useApi<any[]>(`/api/findings?mission_id=${mid}`);
  const roadmap = useApi<any[]>(`/api/missions/${mid}/messages?agent=risk&msg_type=analysis`);
  const [baseline, setBaseline] = useState("");
  const cmp = useApi<any>(baseline ? `/api/missions/${mid}/compare/${baseline}` : null);
  const [sel, setSel] = useState<string | null>(null);
  const s = rs.data?.[0]?.attributes;
  const scored = (findings.data ?? []).filter((f) => f.risk_score != null);
  const current = missions.find((m) => m.id === mid);
  const peers = missions.filter((m) => m.id !== mid && m.client === current?.client);
  return (
    <div className="space-y-4">
      {!s ? <Empty>Risk agent has not scored this mission yet.</Empty> : (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
            <Stat label="Posture score" value={s.posture_score} sub="mean of top-10 risks (0–100)" accent />
            {["P1", "P2", "P3", "P4"].map((b) => <Stat key={b} label={`${b} findings`} value={s.bands[b]} />)}
          </div>
          <div className="grid gap-4 lg:grid-cols-[1fr_1.6fr]">
            <Panel title="Priority bands"><Bar data={["P1", "P2", "P3", "P4"].map((b) => ({ label: b, value: s.bands[b] }))} colors={BAND_HEX} />
              <p className="mt-3 text-[11px] text-zinc-500">risk = 100 × impact × likelihood. Impact: CVSS (or severity) × asset criticality. Likelihood: exposure × exploitability (KEV/EPSS) × confidence (validated = 1.0) × attack-path boost. Every factor is stored per finding.</p>
            </Panel>
            <Panel title="Remediation roadmap (LLM-assisted)">
              {roadmap.data?.map((m) => <div key={m.id} className="whitespace-pre-wrap text-sm text-zinc-300">{m.payload.text ?? <span className="text-zinc-600">{m.payload.purpose}</span>}</div>)}
              {!roadmap.data?.length && <div className="text-sm text-zinc-500">None recorded.</div>}
            </Panel>
          </div>
        </>
      )}
      <Panel title="Prioritised findings" pad={false}>
        <Table rows={scored} onRow={(f) => setSel(f.id)} empty="No scored findings" cols={[
          { key: "risk_score", label: "Risk", render: (f) => <span className="font-semibold tabular-nums text-forge-400">{f.risk_score}</span> },
          { key: "p", label: "Band", render: (f) => f.risk_rationale.priority, sort: (f) => f.risk_rationale.priority },
          { key: "severity", label: "Sev", render: (f) => <Sev s={f.severity} /> }, { key: "title", label: "Finding" },
          { key: "impact", label: "Impact", render: (f) => f.risk_rationale.impact }, { key: "likelihood", label: "Likelihood", render: (f) => f.risk_rationale.likelihood },
          { key: "path", label: "On path", render: (f) => (f.risk_rationale.on_attack_path ? "●" : "") }]} />
      </Panel>
      <Panel title="Historical comparison" actions={
        <select value={baseline} onChange={(e) => setBaseline(e.target.value)} className="!py-0.5 text-xs">
          <option value="">compare with baseline…</option>{peers.map((m) => <option key={m.id} value={m.id}>{m.name} ({m.status})</option>)}
        </select>}>
        {!baseline ? <div className="text-sm text-zinc-500">{peers.length ? "Select a previous mission for the same client." : "No earlier missions for this client."}</div> : cmp.data && (
          <>
            <div className="mb-3 grid grid-cols-3 gap-3"><Stat label="New" value={cmp.data.summary.new} accent /><Stat label="Resolved" value={cmp.data.summary.resolved} /><Stat label="Persisting" value={cmp.data.summary.persisting} /></div>
            <div className="grid gap-4 lg:grid-cols-3">
              {(["new", "resolved", "persisting"] as const).map((k) => (
                <div key={k}><div className="mb-1 text-xs uppercase text-zinc-500">{k}</div>
                  {cmp.data[k].slice(0, 25).map((f: any) => <div key={f.id} className="flex items-center gap-2 border-b border-ink-800 py-1 text-xs"><Sev s={f.severity} /><span className="flex-1 truncate">{f.title}</span>{k === "persisting" && <span className={f.delta > 0 ? "text-red-400" : "text-emerald-400"}>{f.delta > 0 ? "+" : ""}{f.delta}</span>}</div>)}
                </div>
              ))}
            </div>
          </>
        )}
      </Panel>
      <FindingDrawer id={sel} onClose={() => setSel(null)} />
    </div>
  );
}

export default function Risk() {
  const { missionId } = useApp();
  return <><PageTitle title="Risk Assessment" sub="Explainable business and technical risk, remediation priorities and trend" /><NeedMission>{missionId && <Body mid={missionId} />}</NeedMission></>;
}
