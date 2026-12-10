import { useNavigate } from "react-router-dom";
import { fmt, useApi, useLiveReload } from "../api";
import { PageTitle, useApp } from "../App";
import { Bar, Empty, Panel, Sev, SEV_HEX, SEVERITIES, Stat, Status, Table } from "../components/ui";

export default function Overview() {
  const { data, reload } = useApi<any>("/api/overview");
  const { setMissionId } = useApp();
  const nav = useNavigate();
  useLiveReload(reload, ["finding", "mission", "task", "approval"]);
  if (!data) return <Empty>Loading…</Empty>;
  const sev = data.findings_by_severity ?? {};
  const open = SEVERITIES.reduce((a, s) => a + (sev[s] ?? 0), 0);
  const trend = data.risk_trend ?? [];
  const maxPosture = Math.max(1, ...trend.map((t: any) => t.posture ?? 0));
  return (
    <>
      <PageTitle title="Executive Overview" sub="Posture across all authorized engagements — figures computed from recorded evidence" />
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
        <Stat label="Active engagements" value={data.active_engagements ?? 0} />
        <Stat label="Running tasks" value={data.running_tasks ?? 0} />
        <Stat label="Open findings" value={open} />
        <Stat label="Critical + High" value={(sev.critical ?? 0) + (sev.high ?? 0)} accent />
        <Stat label="Validated" value={data.validated ?? 0} sub="human-approved proof" />
        <Stat label="CISA KEV" value={data.kev ?? 0} sub="known exploited" accent={!!data.kev} />
        <Stat label="Pending approvals" value={data.pending_approvals ?? 0} />
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="Findings by severity">
          <Bar data={SEVERITIES.map((s) => ({ label: s, value: sev[s] ?? 0 }))} colors={SEV_HEX} />
        </Panel>
        <Panel title="Findings by category">
          <Bar data={Object.entries(data.findings_by_category ?? {}).sort((a: any, b: any) => b[1] - a[1]).slice(0, 9).map(([k, v]) => ({ label: k.replace(/_/g, " "), value: v as number }))} />
        </Panel>
        <Panel title="Risk posture trend (completed missions)">
          {trend.length ? (
            <div className="flex h-36 items-end gap-2">
              {trend.slice(-12).map((t: any) => (
                <div key={t.mission_id} className="flex flex-1 flex-col items-center gap-1" title={`${t.mission}: ${t.posture}`}>
                  <div className="text-[10px] tabular-nums text-zinc-400">{t.posture}</div>
                  <div className="w-full rounded-t bg-forge-600" style={{ height: `${((t.posture ?? 0) / maxPosture) * 100}px` }} />
                  <div className="w-full truncate text-center text-[10px] text-zinc-600">{t.mission}</div>
                </div>
              ))}
            </div>
          ) : <Empty>No completed missions yet</Empty>}
        </Panel>
        <Panel title="Top risks" className="lg:col-span-2" pad={false}>
          <Table rows={data.top_risks} empty="No scored findings yet" onRow={(f: any) => { setMissionId(f.mission_id); nav("/vulns?f=" + f.id); }} cols={[
            { key: "risk_score", label: "Risk", render: (f) => <span className="font-semibold tabular-nums text-forge-400">{f.risk_score}</span> },
            { key: "severity", label: "Sev", render: (f) => <Sev s={f.severity} /> },
            { key: "title", label: "Finding", render: (f) => <span className="text-zinc-200">{f.title}</span> },
            { key: "status", label: "Status", render: (f) => <Status s={f.status} /> },
          ]} />
        </Panel>
        <Panel title="Recent missions" pad={false}>
          <Table rows={data.recent_missions} empty="No missions" onRow={(m: any) => { setMissionId(m.id); nav("/missions"); }} cols={[
            { key: "name", label: "Mission" },
            { key: "status", label: "Status", render: (m) => <Status s={m.status} /> },
            { key: "created_at", label: "Created", render: (m) => fmt.ago(m.created_at) },
          ]} />
        </Panel>
      </div>
    </>
  );
}
