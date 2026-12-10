import { useMemo, useState } from "react";
import { useApi } from "../api";
import { NeedMission, PageTitle, useApp } from "../App";
import { Graph, Legend } from "../components/Graph";
import { Button, Empty, KV, Panel } from "../components/ui";

function Body({ mid }: { mid: string }) {
  const { data, reload } = useApi<any>(`/api/missions/${mid}/surface-graph`);
  const [sel, setSel] = useState<any>(null);
  const [layout, setLayout] = useState("cose");
  const elements = useMemo(() => data ? [
    ...data.nodes.map((n: any) => ({ data: { ...n, short: n.label.length > 32 ? n.label.slice(0, 30) + "…" : n.label, weight: 1 + Math.min(4, n.findings) } })),
    ...data.edges.map((e: any, i: number) => ({ data: { id: `e${i}`, ...e, p: 0.4 } })),
  ] : [], [data]);
  if (!data) return <Empty>Loading…</Empty>;
  if (!data.nodes.length) return <Empty>No surface discovered yet.</Empty>;
  const kinds = [...new Set<string>(data.nodes.map((n: any) => n.kind))];
  return (
    <div className="grid gap-4 xl:grid-cols-[1fr_320px]">
      <Panel title={`${data.nodes.length} assets · ${data.edges.length} relations`} actions={<>
        <select value={layout} onChange={(e) => setLayout(e.target.value)} className="!py-0.5 text-xs">
          {["cose", "breadthfirst", "concentric", "circle", "grid"].map((l) => <option key={l}>{l}</option>)}</select>
        <Button small onClick={reload}>Refresh</Button></>}>
        <Graph elements={elements} layout={layout} onSelect={setSel} height={620} />
        <div className="mt-2"><Legend kinds={kinds} /></div>
        <p className="mt-1 text-[11px] text-zinc-600">Node size reflects the number of findings attached to the asset.</p>
      </Panel>
      <Panel title="Selected asset">
        {sel ? <KV rows={[["Identifier", sel.label], ["Kind", sel.kind], ["Criticality", sel.criticality], ["Findings", sel.findings]]} /> : <div className="text-sm text-zinc-500">Click a node.</div>}
      </Panel>
    </div>
  );
}

export default function Surface() {
  const { missionId } = useApp();
  return <><PageTitle title="Attack Surface Explorer" sub="Domains → hosts → services → applications → endpoints" /><NeedMission>{missionId && <Body mid={missionId} />}</NeedMission></>;
}
