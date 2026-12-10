import { useMemo, useState } from "react";
import { useApi } from "../api";
import { NeedMission, PageTitle, useApp } from "../App";
import { Graph, Legend } from "../components/Graph";
import { Empty, Panel, Sev } from "../components/ui";
import { FindingDrawer } from "./Vulns";

function Body({ mid }: { mid: string }) {
  const { data } = useApi<any>(`/api/missions/${mid}/attack-graph`);
  const [sel, setSel] = useState<number | null>(0);
  const [finding, setFinding] = useState<string | null>(null);
  const elements = useMemo(() => data ? [
    ...data.nodes.map((n: any) => ({ data: { ...n, short: (n.label ?? n.id).slice(0, 34), weight: n.kind === "objective" ? 3 : n.kind === "finding" ? 2 : 1 } })),
    ...data.edges.map((e: any, i: number) => ({ data: { id: `e${i}`, ...e } })),
  ] : [], [data]);
  if (!data) return <Empty>Loading…</Empty>;
  if (!data.paths.length) return <Empty>No attack paths computed for this mission (requires the attack path agent to have run with progress-enabling findings).</Empty>;
  const path = sel != null ? data.paths[sel] : null;
  return (
    <div className="grid gap-4 xl:grid-cols-[380px_1fr]">
      <Panel title={`${data.paths.length} ranked paths`} pad={false}>
        <div className="max-h-[680px] overflow-y-auto">
          {data.paths.map((p: any, i: number) => (
            <button key={i} onClick={() => setSel(i)} className={`block w-full border-b border-ink-800 px-4 py-3 text-left ${sel === i ? "bg-ink-800" : "hover:bg-ink-850"}`}>
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium text-zinc-100">→ {p.objective}</span>
                <span className="text-sm font-semibold tabular-nums text-forge-400">{p.score}</span>
              </div>
              <div className="text-[11px] text-zinc-500">probability {p.probability} · {p.steps.length - 1} hops · {p.inferred_edges} inferred edge(s)</div>
            </button>
          ))}
        </div>
      </Panel>
      <div className="space-y-4">
        <Panel title="Attack graph" actions={<span className="text-[11px] text-zinc-500">dashed = inferred progression · width = likelihood</span>}>
          <Graph elements={elements} highlight={path?.nodes} onSelect={(n) => n.finding_id && setFinding(n.finding_id)} height={480} />
          <div className="mt-2"><Legend kinds={["entry", "service", "url", "host", "finding", "pivot", "objective"]} /></div>
        </Panel>
        {path && (
          <Panel title={`Path to ${path.objective}`}>
            <ol className="space-y-1.5">
              {path.steps.map((s: any, i: number) => {
                const node = data.nodes.find((n: any) => n.id === s.node);
                return (
                  <li key={i} className="flex items-center gap-2 text-sm">
                    <span className="w-5 text-right text-xs text-zinc-600">{i + 1}</span>
                    <span className="w-20 text-[11px] uppercase text-zinc-500">{s.kind}</span>
                    {node?.severity && <Sev s={node.severity} />}
                    {node?.finding_id ? <button className="text-left text-zinc-200 hover:text-forge-400" onClick={() => setFinding(node.finding_id)}>{s.label}</button> : <span className="text-zinc-300">{s.label}</span>}
                    {i > 0 && <span className="ml-auto text-[11px] text-zinc-600">{data.edges.find((e: any) => e.source === path.steps[i - 1].node && e.target === s.node)?.basis}</span>}
                  </li>
                );
              })}
            </ol>
          </Panel>
        )}
      </div>
      <FindingDrawer id={finding} onClose={() => setFinding(null)} />
    </div>
  );
}

export default function Paths() {
  const { missionId } = useApp();
  return <><PageTitle title="Attack Path Visualization" sub="Evidence-derived chains from the internet to high-value objectives, ranked by likelihood × criticality" /><NeedMission>{missionId && <Body mid={missionId} />}</NeedMission></>;
}
