import { useState } from "react";
import { useApi, useLiveReload } from "../api";
import { NeedMission, PageTitle, useApp } from "../App";
import { Badge, Mono, Panel, Stat, Table, Tabs } from "../components/ui";

function ReconBody({ mid }: { mid: string }) {
  const { data, reload } = useApi<any[]>(`/api/missions/${mid}/assets?kind=domain,host,service,url,endpoint,tls_endpoint,mail_domain,out_of_scope_name`);
  const analyses = useApi<any[]>(`/api/missions/${mid}/messages?msg_type=analysis&limit=50`);
  useLiveReload(reload, ["message"], mid);
  const [tab, setTab] = useState("service");
  const by = (k: string) => (data ?? []).filter((a) => a.kind === k);
  const recon = (analyses.data ?? []).filter((m) => ["osint", "network_recon", "web_recon"].includes(m.sender));
  return (
    <>
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-6">
        <Stat label="Domains" value={by("domain").length} />
        <Stat label="Hosts up" value={by("host").length} />
        <Stat label="Open services" value={by("service").length} />
        <Stat label="Web apps" value={by("url").filter((u) => u.attributes.reachable).length} />
        <Stat label="Endpoints" value={by("endpoint").length} />
        <Stat label="Out-of-scope names" value={by("out_of_scope_name").length} sub="never touched" />
      </div>
      <Tabs active={tab} onChange={setTab} tabs={[{ id: "service", label: "Services" }, { id: "host", label: "Hosts" }, { id: "domain", label: "Domains / DNS" },
        { id: "url", label: "Web applications" }, { id: "endpoint", label: "Endpoints" }, { id: "tls_endpoint", label: "TLS" }, { id: "mail_domain", label: "Mail posture" }, { id: "out_of_scope_name", label: "Out of scope" }]} />
      <Panel pad={false} className="mt-3">
        {tab === "service" && <Table rows={by("service")} dense cols={[
          { key: "identifier", label: "Service", render: (a) => <Mono>{a.identifier}</Mono> },
          { key: "hostname", label: "Host", render: (a) => a.attributes.hostname },
          { key: "service", label: "Proto", render: (a) => a.attributes.service },
          { key: "product", label: "Product / version", render: (a) => `${a.attributes.product ?? ""} ${a.attributes.version ?? ""}` },
          { key: "cpe", label: "CPE", render: (a) => <Mono>{(a.attributes.cpe ?? []).join(" ")}</Mono> }]} />}
        {tab === "host" && <Table rows={by("host")} dense cols={[
          { key: "identifier", label: "Address", render: (a) => <Mono>{a.identifier}</Mono> },
          { key: "hostnames", label: "Hostnames", render: (a) => (a.attributes.hostnames ?? []).join(", ") },
          { key: "ports", label: "Open ports", render: (a) => (a.attributes.open_ports ?? []).join(", ") },
          { key: "criticality", label: "Crit" }, { key: "os", label: "OS", render: (a) => a.attributes.os ?? "—" }]} />}
        {tab === "domain" && <Table rows={by("domain")} dense cols={[
          { key: "identifier", label: "Name", render: (a) => <Mono>{a.identifier}</Mono> },
          { key: "a", label: "A / CNAME", render: (a) => <Mono>{[...(a.attributes.dns?.A ?? []), ...(a.attributes.dns?.CNAME ?? [])].join(" ")}</Mono> },
          { key: "resolves", label: "Resolves", render: (a) => (a.attributes.resolves ? "yes" : "no") }]} />}
        {tab === "url" && <Table rows={by("url")} dense cols={[
          { key: "identifier", label: "URL", render: (a) => <Mono>{a.identifier}</Mono> },
          { key: "status", label: "Status", render: (a) => a.attributes.status ?? (a.attributes.reachable === false ? "unreachable" : "—") },
          { key: "title", label: "Title", render: (a) => a.attributes.title ?? "—" },
          { key: "tech", label: "Technologies", render: (a) => (a.attributes.technologies ?? []).map((t: string) => <Badge key={t} cls="mr-1 bg-ink-700 ring-ink-600">{t}</Badge>) },
          { key: "missing", label: "Missing headers", render: (a) => (a.attributes.missing_security_headers ?? []).length }]} />}
        {tab === "endpoint" && <Table rows={by("endpoint")} dense cols={[
          { key: "identifier", label: "Endpoint", render: (a) => <Mono>{a.identifier}</Mono> }, { key: "source", label: "Source", render: (a) => a.attributes.source },
          { key: "description", label: "Note", render: (a) => a.attributes.description ?? "" }]} />}
        {tab === "tls_endpoint" && <Table rows={by("tls_endpoint")} dense cols={[
          { key: "identifier", label: "Endpoint", render: (a) => <Mono>{a.identifier}</Mono> },
          { key: "chain", label: "Chain valid", render: (a) => String(a.attributes.chain_valid ?? "—") },
          { key: "exp", label: "Days to expiry", render: (a) => a.attributes.days_until_expiry ?? "—" },
          { key: "proto", label: "Protocols accepted", render: (a) => Object.entries(a.attributes.protocols ?? {}).filter(([, v]) => v === "accepted").map(([k]) => k).join(", ") }]} />}
        {tab === "mail_domain" && <Table rows={by("mail_domain")} dense cols={[
          { key: "identifier", label: "Domain" }, { key: "spf", label: "SPF", render: (a) => <Mono>{(a.attributes.spf ?? []).join(" ") || "none"}</Mono> },
          { key: "dmarc", label: "DMARC", render: (a) => <Mono>{(a.attributes.dmarc ?? []).join(" ") || "none"}</Mono> }]} />}
        {tab === "out_of_scope_name" && <Table rows={by("out_of_scope_name")} dense empty="None" cols={[
          { key: "identifier", label: "Name (public sources — not authorized, not contacted)", render: (a) => <Mono>{a.identifier}</Mono> }]} />}
      </Panel>
      <Panel title="Recon agent analysis (LLM-assisted, not findings)" className="mt-4">
        {recon.length ? recon.map((m) => (
          <div key={m.id} className="mb-3 text-sm"><div className="text-xs text-zinc-500">{m.sender} · {m.subject} · {m.payload.model ?? "unavailable"}</div>
            <div className="whitespace-pre-wrap text-zinc-300">{m.payload.text ?? <span className="text-zinc-600">{m.payload.purpose}</span>}</div></div>
        )) : <div className="text-sm text-zinc-500">No analysis recorded.</div>}
      </Panel>
    </>
  );
}

export default function Recon() {
  const { missionId } = useApp();
  return <><PageTitle title="Reconnaissance Intelligence" sub="OSINT, network and web discovery recorded in shared memory" /><NeedMission>{missionId && <ReconBody mid={missionId} />}</NeedMission></>;
}
