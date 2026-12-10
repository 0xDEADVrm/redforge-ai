import { useApi } from "../api";
import { NeedMission, PageTitle, useApp } from "../App";
import { Badge, Empty, Mono, Panel, Sev, Stat, Table } from "../components/ui";

function Body({ mid }: { mid: string }) {
  const ctx = useApi<any[]>(`/api/missions/${mid}/assets?kind=threat_context`);
  const findings = useApi<any[]>(`/api/findings?mission_id=${mid}`);
  const analysis = useApi<any[]>(`/api/missions/${mid}/messages?agent=threat_intel&msg_type=analysis`);
  const t = ctx.data?.[0]?.attributes;
  if (!ctx.data) return <Empty>Loading…</Empty>;
  if (!t) return <Empty>Threat intelligence agent has not run for this mission.</Empty>;
  const cveFindings = (findings.data ?? []).filter((f) => f.cve_ids.length);
  const epss = Object.entries(t.epss ?? {}).map(([cve, v]: any) => ({ id: cve, ...v })).sort((a: any, b: any) => b.epss - a.epss);
  return (
    <>
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="CVE-bearing findings" value={cveFindings.length} />
        <Stat label="CISA KEV matches" value={Object.keys(t.kev_matches ?? {}).length} accent />
        <Stat label="EPSS scored" value={epss.length} />
        <Stat label="Relevant adversary groups" value={(t.groups ?? []).length} sub="use mapped techniques" />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Known exploited (CISA KEV)" pad={false}>
          <Table rows={Object.entries(t.kev_matches ?? {}).map(([id, v]: any) => ({ id, ...v }))} empty="No KEV matches" cols={[
            { key: "id", label: "CVE", render: (r) => <Mono>{r.id}</Mono> }, { key: "vulnerabilityName", label: "Name" },
            { key: "dateAdded", label: "Added" }, { key: "knownRansomwareCampaignUse", label: "Ransomware", render: (r) => r.knownRansomwareCampaignUse === "Known" ? <Badge cls="bg-red-950 text-red-300 ring-red-700">known</Badge> : r.knownRansomwareCampaignUse }]} />
        </Panel>
        <Panel title="Exploit prediction (FIRST EPSS)" pad={false}>
          <Table rows={epss} empty="No EPSS data" cols={[
            { key: "id", label: "CVE", render: (r) => <Mono>{r.id}</Mono> }, { key: "epss", label: "EPSS", render: (r) => r.epss.toFixed(4) },
            { key: "percentile", label: "Percentile", render: (r) => `${(r.percentile * 100).toFixed(1)}%` }]} />
        </Panel>
        <Panel title="Adversary groups using reachable techniques (MITRE ATT&CK)" pad={false}>
          <Table rows={t.groups ?? []} rowKey="name" empty="No groups" cols={[
            { key: "name", label: "Group" }, { key: "techniques", label: "Techniques", render: (g) => g.techniques.map((x: string) => <Badge key={x} cls="mr-1 bg-ink-700 ring-ink-600">{x}</Badge>), sort: (g) => g.techniques.length }]} />
        </Panel>
        <Panel title="CVE findings by threat priority" pad={false}>
          <Table rows={cveFindings.sort((a, b) => (+b.kev - +a.kev) || ((b.epss ?? 0) - (a.epss ?? 0)))} cols={[
            { key: "severity", label: "Sev", render: (f) => <Sev s={f.severity} /> }, { key: "title", label: "Finding" },
            { key: "kev", label: "KEV", render: (f) => (f.kev ? "yes" : "") }, { key: "epss", label: "EPSS", render: (f) => f.epss?.toFixed(3) ?? "—" }]} />
        </Panel>
      </div>
      <Panel title="Threat-informed prioritisation (LLM-assisted analysis)" className="mt-4">
        {analysis.data?.map((m) => <div key={m.id} className="whitespace-pre-wrap text-sm text-zinc-300">{m.payload.text ?? <span className="text-zinc-600">{m.payload.purpose}</span>}</div>)}
        {!analysis.data?.length && <div className="text-sm text-zinc-500">None recorded.</div>}
      </Panel>
    </>
  );
}

export default function Intel() {
  const { missionId } = useApp();
  return <><PageTitle title="Threat Intelligence" sub="CISA KEV, FIRST EPSS and ATT&CK adversary context for this mission" /><NeedMission>{missionId && <Body mid={missionId} />}</NeedMission></>;
}
