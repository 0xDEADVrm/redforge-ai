import { useRef, useState } from "react";
import { api, fmt, useApi } from "../api";
import { NeedMission, PageTitle, useApp } from "../App";
import { Button, Empty, ErrorBox, inputCls, Mono, Panel, Sev, Stat, Table } from "../components/ui";

export function ArtifactUpload({ eid, kinds = ["log", "pcap", "sigma", "other"] }: { eid: string; kinds?: string[] }) {
  const { can } = useApp();
  const list = useApi<any[]>(`/api/engagements/${eid}/artifacts`);
  const [kind, setKind] = useState(kinds[0]);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const upload = async () => {
    const f = file.current?.files?.[0];
    if (!f) return;
    const fd = new FormData();
    fd.append("kind", kind);
    fd.append("file", f);
    setBusy(true);
    try { await api(`/api/engagements/${eid}/artifacts`, { method: "POST", body: fd }); list.reload(); if (file.current) file.current.value = ""; }
    catch (x: any) { setErr(x.message); } finally { setBusy(false); }
  };
  return (
    <div className="space-y-2">
      <ErrorBox error={err} />
      {can("artifact.upload") && (
        <div className="flex items-center gap-2">
          <select value={kind} onChange={(e) => setKind(e.target.value)}>{kinds.map((k) => <option key={k}>{k}</option>)}</select>
          <input ref={file} type="file" className={`${inputCls} !py-1`} />
          <Button onClick={upload} disabled={busy}>{busy ? "Uploading…" : "Upload"}</Button>
        </div>
      )}
      <Table rows={(list.data ?? []).filter((a) => kinds.includes(a.kind))} dense empty="No artifacts" cols={[
        { key: "filename", label: "File" }, { key: "kind", label: "Kind" }, { key: "size", label: "Size", render: (a) => `${(a.size / 1024).toFixed(1)} KB` },
        { key: "sha256", label: "SHA-256", render: (a) => <Mono>{a.sha256.slice(0, 16)}…</Mono> }, { key: "uploaded_by", label: "By" }, { key: "uploaded_at", label: "At", render: (a) => fmt.date(a.uploaded_at) }]} />
    </div>
  );
}

function Body({ mid }: { mid: string }) {
  const { missions } = useApp();
  const eid = missions.find((m) => m.id === mid)?.engagement_id;
  const tl = useApi<any>(`/api/missions/${mid}/timeline`);
  const pats = useApi<any[]>(`/api/findings?mission_id=${mid}&category=forensic_observation,evidence_integrity`);
  const [q, setQ] = useState("");
  const [onlyNotable, setOnlyNotable] = useState(true);
  const events = (tl.data?.events ?? []).filter((e: any) => (!onlyNotable || e.severity !== "info" || e.type !== "syslog" && e.type !== "http_request" && e.type !== "network")
    && (!q || JSON.stringify(e).toLowerCase().includes(q.toLowerCase())));
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Timeline events" value={tl.data?.events?.length ?? 0} />
        <Stat label="Verified artifacts" value={tl.data?.artifacts?.length ?? 0} sub="SHA-256 re-checked before analysis" />
        <Stat label="Correlated patterns" value={pats.data?.length ?? 0} accent={!!pats.data?.length} />
        <Stat label="Timeline integrity" value={tl.data?.evidence_sha256 ? "sealed" : "—"} sub={tl.data?.evidence_sha256 ? <Mono>{tl.data.evidence_sha256.slice(0, 20)}…</Mono> : undefined} />
      </div>
      {eid && <Panel title="Authorized artifacts (logs & packet captures)"><ArtifactUpload eid={eid} kinds={["log", "pcap"]} />
        <p className="mt-2 text-[11px] text-zinc-600">After uploading, run the Forensics agent: Mission Control → Current mission (new missions plan it automatically), or request a task via the API.</p></Panel>}
      <Panel title="Correlated patterns" pad={false}>
        <Table rows={pats.data} empty="No patterns" cols={[{ key: "severity", label: "Sev", render: (f) => <Sev s={f.severity} /> }, { key: "title", label: "Pattern" },
          { key: "attack_techniques", label: "ATT&CK", render: (f) => f.attack_techniques.join(", ") }, { key: "description", label: "Detail", render: (f) => <pre className="max-w-xl whitespace-pre-wrap text-[11px] text-zinc-400">{f.description.slice(0, 400)}</pre> }]} />
      </Panel>
      <Panel title="Unified timeline" actions={<>
        <label className="flex items-center gap-1 text-xs text-zinc-400"><input type="checkbox" checked={onlyNotable} onChange={(e) => setOnlyNotable(e.target.checked)} /> notable only</label>
        <input className={`${inputCls} !w-56 !py-0.5`} placeholder="filter (ip, user, path…)" value={q} onChange={(e) => setQ(e.target.value)} /></>} pad={false}>
        {tl.data?.note ? <Empty>{tl.data.note}</Empty> : (
          <div className="max-h-[560px] overflow-y-auto">
            <Table rows={events.slice(0, 2000)} rowKey="__" dense cols={[
              { key: "ts", label: "Time (UTC)", render: (e) => <Mono>{e.ts?.replace("T", " ").slice(0, 19) ?? "?"}</Mono> },
              { key: "type", label: "Type" }, { key: "severity", label: "Sev", render: (e) => <Sev s={e.severity} /> },
              { key: "src_ip", label: "Source", render: (e) => <Mono>{e.src_ip ?? e.host ?? ""}</Mono> },
              { key: "message", label: "Event", render: (e) => <span className="text-xs">{e.message}</span> },
              { key: "source", label: "Artifact", render: (e) => <span className="text-[11px] text-zinc-500">{e.source}:{e.line ?? ""}</span> }]} />
          </div>
        )}
      </Panel>
    </div>
  );
}

export default function Forensics() {
  const { missionId } = useApp();
  return <><PageTitle title="Digital Forensics" sub="Integrity-verified log and PCAP analysis with a unified, sealed timeline" /><NeedMission>{missionId && <Body mid={missionId} />}</NeedMission></>;
}
