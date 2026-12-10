import { useState } from "react";
import { api, useApi } from "../api";
import { PageTitle, useApp } from "../App";
import { Badge, Button, Drawer, Empty, ErrorBox, Field, inputCls, Panel, Table } from "../components/ui";

export default function Models() {
  const { can } = useApp();
  const { data, reload } = useApi<any>("/api/models");
  const [edit, setEdit] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  if (!data) return <Empty>Loading…</Empty>;
  const rows = Object.entries(data.routes).map(([agent, r]: any) => ({ id: agent, agent, ...r }));
  const save = async () => {
    try {
      const { agent, provider, model, base_url, temperature, max_tokens, enabled } = edit;
      await api(`/api/models/${agent}`, { method: "PUT", json: { provider, model, base_url: base_url || null, temperature: +temperature, max_tokens: +max_tokens, enabled } });
      setEdit(null); reload();
    } catch (x: any) { setErr(x.message); }
  };
  const reset = async (agent: string) => { await api(`/api/models/${agent}`, { method: "DELETE" }); reload(); };
  return (
    <>
      <PageTitle title="AI Model Configuration" sub="Per-agent model routing. LLM output is analysis only — it never creates findings or authorizes actions." />
      <div className="mb-4 grid gap-3 md:grid-cols-3">
        {Object.entries(data.providers).map(([p, h]: any) => (
          <Panel key={p} title={p} actions={<Badge cls={h.available ? "bg-emerald-950 text-emerald-300 ring-emerald-800" : "bg-ink-800 text-zinc-500 ring-ink-700"}>{h.available ? "available" : "unavailable"}</Badge>}>
            {h.models ? <div className="flex flex-wrap gap-1">{h.models.map((m: string) => <Badge key={m} cls="bg-ink-700 ring-ink-600">{m}</Badge>)}{!h.models.length && <span className="text-xs text-zinc-500">no models pulled (try: ollama pull qwen3:8b)</span>}</div>
              : <div className="text-xs text-zinc-500">{h.reason ?? "configured"}</div>}
          </Panel>
        ))}
      </div>
      <Panel title="Agent routes" pad={false} actions={can("models.configure") && <Button small onClick={() => setEdit({ agent: "*", provider: "ollama", model: "qwen3:8b", temperature: 0.2, max_tokens: 1500, enabled: true })}>Set global default</Button>}>
        <Table rows={rows} cols={[
          { key: "agent", label: "Agent" }, { key: "provider", label: "Provider" }, { key: "model", label: "Model" },
          { key: "temperature", label: "Temp" }, { key: "max_tokens", label: "Max tokens" },
          { key: "enabled", label: "Enabled", render: (r) => (r.enabled ? "yes" : "no") },
          { key: "source", label: "Source", render: (r) => <Badge cls={r.source === "override" ? "bg-forge-900 text-forge-400 ring-forge-700" : "bg-ink-700 ring-ink-600"}>{r.source}</Badge> },
          { key: "act", label: "", render: (r) => can("models.configure") && <span className="space-x-2"><Button small onClick={() => setEdit({ ...r })}>Edit</Button>{r.source === "override" && <Button small variant="ghost" onClick={() => reset(r.agent)}>Reset</Button>}</span> }]} />
      </Panel>
      <Drawer open={!!edit} onClose={() => setEdit(null)} title={`Model route — ${edit?.agent}`}>
        {edit && <div className="space-y-3">
          <ErrorBox error={err} />
          <Field label="Provider"><select className="w-full" value={edit.provider} onChange={(e) => setEdit({ ...edit, provider: e.target.value })}>{["ollama", "huggingface", "openai", "none"].map((p) => <option key={p}>{p}</option>)}</select></Field>
          <Field label="Model" hint="e.g. qwen3:8b, qwen3:14b, llama3.1:8b, Qwen/Qwen3-8B"><input className={inputCls} value={edit.model} onChange={(e) => setEdit({ ...edit, model: e.target.value })} /></Field>
          <Field label="Base URL (optional)" hint="Ollama host, TGI endpoint, or any OpenAI-compatible server (vLLM, LM Studio)"><input className={inputCls} value={edit.base_url ?? ""} onChange={(e) => setEdit({ ...edit, base_url: e.target.value })} /></Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Temperature"><input type="number" step="0.1" className={inputCls} value={edit.temperature} onChange={(e) => setEdit({ ...edit, temperature: e.target.value })} /></Field>
            <Field label="Max tokens"><input type="number" className={inputCls} value={edit.max_tokens} onChange={(e) => setEdit({ ...edit, max_tokens: e.target.value })} /></Field>
          </div>
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={edit.enabled} onChange={(e) => setEdit({ ...edit, enabled: e.target.checked })} /> enabled</label>
          <Button variant="primary" onClick={save}>Save</Button>
        </div>}
      </Drawer>
    </>
  );
}
