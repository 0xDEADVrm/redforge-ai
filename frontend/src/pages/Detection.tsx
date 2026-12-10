import { useApi } from "../api";
import { NeedMission, PageTitle, useApp } from "../App";
import { Badge, Empty, Panel, Sev, Stat, Status, Table } from "../components/ui";
import { ArtifactUpload } from "./Forensics";

function Body({ mid }: { mid: string }) {
  const { missions } = useApp();
  const eid = missions.find((m) => m.id === mid)?.engagement_id;
  const tech = useApi<any[]>(`/api/missions/${mid}/techniques`);
  const gaps = useApi<any[]>(`/api/findings?mission_id=${mid}&category=detection_gap`);
  const task = useApi<any[]>(`/api/missions/${mid}/tasks`);
  const recs = useApi<any[]>(`/api/missions/${mid}/messages?agent=blue_team&msg_type=analysis`);
  const blue = task.data?.find((t) => t.agent === "blue_team");
  const rows = tech.data ?? [];
  const status = (t: any) => t.attributes.detection_status ?? "not assessed";
  const covered = rows.filter((t) => status(t) === "covered").length;
  const partial = rows.filter((t) => status(t) === "partial").length;
  const gap = rows.filter((t) => status(t) === "gap").length;
  const executed = rows.filter((t) => ["executed", "detected", "not_detected"].includes(t.attributes.status));
  const detected = executed.filter((t) => t.attributes.status === "detected").length;
  return (
    <>
      {blue?.result?.summary?.coverage?.startsWith?.("unknown") && (
        <div className="mb-4 rounded border border-amber-800 bg-amber-950/40 p-3 text-sm text-amber-200">
          Detection coverage could not be assessed: no detection inventory was supplied. Upload the client's Sigma rule set (zip/tar or .yml) and re-run the Blue Team agent. No gaps are asserted without evidence.
        </div>
      )}
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-5">
        <Stat label="Techniques in plan" value={rows.length} />
        <Stat label="Rule coverage" value={covered} sub={`${partial} partial (parent technique)`} />
        <Stat label="Detection gaps" value={gap} accent={gap > 0} />
        <Stat label="Emulated" value={executed.length} />
        <Stat label="Observed detection rate" value={executed.length ? `${Math.round((detected / executed.length) * 100)}%` : "—"} sub="from operator-recorded outcomes" />
      </div>
      <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
        <Panel title="Technique coverage matrix" pad={false}>
          <Table rows={rows} rowKey="identifier" empty="No techniques" cols={[
            { key: "identifier", label: "Technique", render: (t) => <span><span className="font-mono text-xs text-zinc-500">{t.identifier}</span> {t.attributes.name}</span> },
            { key: "tactics", label: "Tactic", render: (t) => (t.attributes.tactics ?? []).join(", ") },
            { key: "det", label: "Rule coverage", render: (t) => <Status s={status(t)} /> },
            { key: "rules", label: "Rules", render: (t) => (t.attributes.rules ?? []).slice(0, 3).map((r: any, i: number) => <Badge key={i} cls="mr-1 bg-ink-700 ring-ink-600">{r.rule}</Badge>) },
            { key: "status", label: "Emulation", render: (t) => <Status s={t.attributes.status} /> }]} />
        </Panel>
        <div className="space-y-4">
          <Panel title="Detection gaps" pad={false}>
            <Table rows={gaps.data} empty="No gaps recorded" cols={[{ key: "severity", label: "Sev", render: (f) => <Sev s={f.severity} /> }, { key: "title", label: "Gap" },
              { key: "remediation", label: "Collect / build", render: (f) => <span className="text-xs text-zinc-400">{f.remediation}</span> }]} />
          </Panel>
          {eid && <Panel title="Detection inventory"><ArtifactUpload eid={eid} kinds={["sigma"]} /></Panel>}
          <Panel title="SIEM / EDR recommendations (LLM-assisted)">
            {recs.data?.map((m) => <div key={m.id} className="whitespace-pre-wrap text-sm text-zinc-300">{m.payload.text ?? <span className="text-zinc-600">{m.payload.purpose}</span>}</div>)}
            {!recs.data?.length && <div className="text-sm text-zinc-500">None recorded.</div>}
          </Panel>
        </div>
      </div>
      {!rows.length && <Empty>No emulation plan yet.</Empty>}
    </>
  );
}

export default function Detection() {
  const { missionId } = useApp();
  return <><PageTitle title="Blue Team Detection Analysis" sub="Sigma rule coverage against the ATT&CK emulation plan and recorded detection outcomes" /><NeedMission>{missionId && <Body mid={missionId} />}</NeedMission></>;
}
