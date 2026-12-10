import { FormEvent, Fragment, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api";
import { Badge, Button, ErrorBox, inputCls, Panel, Sev } from "./ui";

type Citation = { type: string; id: string; title?: string; severity?: string; target?: string; kind?: string; tool?: string; description?: string; identifier?: string };
type Reply = { available: boolean; answer: string | null; model: string | null; provider: string | null; unavailable_reason: string | null;
  note: string | null; citations: Citation[]; invalid_citations: string[]; context: Record<string, number> };
type Turn = { role: "user" | "assistant"; content: string; reply?: Reply };

const SUGGESTIONS = ["What is the riskiest finding and why?", "Which findings are validated with evidence?",
  "Explain the CVEs found and how to fix them", "Write a short executive summary", "Which ATT&CK techniques apply?"];

const CITE = /\[([FEA]):([0-9a-zA-Z]{6,32})\]/g;

function Cited({ text, valid }: { text: string; valid: Set<string> }) {
  const parts: React.ReactNode[] = [];
  let last = 0;
  for (const m of text.matchAll(CITE)) {
    parts.push(text.slice(last, m.index));
    const key = `${m[1]}:${m[2]}`;
    parts.push(<Badge key={`${key}-${m.index}`} cls={valid.has(key) ? "bg-forge-900/60 ring-forge-700 font-mono" : "bg-yellow-900/50 ring-yellow-700 font-mono line-through"}>{key}</Badge>);
    last = (m.index ?? 0) + m[0].length;
  }
  parts.push(text.slice(last));
  return <div className="whitespace-pre-wrap text-sm leading-relaxed text-zinc-200">{parts.map((p, i) => <Fragment key={i}>{p}</Fragment>)}</div>;
}

function Sources({ reply }: { reply: Reply }) {
  if (!reply.citations.length && !reply.invalid_citations.length) return null;
  return (
    <div className="mt-2 space-y-1 border-t border-ink-700 pt-2">
      <div className="text-[11px] uppercase tracking-wider text-zinc-500">{reply.available ? "Cited records" : "Most relevant stored records"}</div>
      {reply.citations.map((c) => (
        <div key={c.type + c.id} className="flex flex-wrap items-center gap-2 text-xs">
          <span className="font-mono text-zinc-500">{c.type[0].toUpperCase()}:{c.id}</span>
          {c.severity && <Sev s={c.severity} />}
          <span className="text-zinc-300">{c.title ?? c.description ?? c.identifier}</span>
          {c.target && <span className="text-zinc-500">{c.target}</span>}
          {c.tool && <span className="text-zinc-500">{c.kind} · {c.tool}</span>}
        </div>
      ))}
      {reply.invalid_citations.length > 0 && <div className="text-xs text-yellow-400">Not in mission records (ignore): {reply.invalid_citations.join(", ")}</div>}
    </div>
  );
}

export default function Analyst({ missionId }: { missionId: string }) {
  const [turns, setTurns] = useState<Turn[]>([]);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => { setTurns([]); setErr(null); }, [missionId]);
  useEffect(() => { end.current?.scrollIntoView({ behavior: "smooth" }); }, [turns, busy]);

  const ask = async (question: string) => {
    if (!question.trim() || busy) return;
    setErr(null); setBusy(true);
    const history = turns.slice(-6).map((t) => ({ role: t.role, content: t.content.slice(0, 6000) }));
    setTurns((t) => [...t, { role: "user", content: question }]);
    setQ("");
    try {
      const reply = await api<Reply>(`/api/missions/${missionId}/assistant`, { method: "POST", json: { question, history } });
      const content = reply.answer ?? `AI model unavailable: ${reply.unavailable_reason}`;
      setTurns((t) => [...t, { role: "assistant", content, reply }]);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : String(e));
      setTurns((t) => t.slice(0, -1));
      setQ(question);
    } finally { setBusy(false); }
  };
  const submit = (e: FormEvent) => { e.preventDefault(); ask(q); };

  return (
    <Panel title="Mission analyst" actions={<span className="text-xs text-zinc-500">Read-only · answers only from this mission's records · cannot run tools or approve</span>}>
      <div className="max-h-[60vh] min-h-[200px] space-y-3 overflow-y-auto pr-1">
        {!turns.length && (
          <div className="space-y-2">
            <p className="text-sm text-zinc-400">Ask about this mission's findings, evidence, CVEs, ATT&amp;CK mapping or risk. Every claim cites a record ID you can check.</p>
            <div className="flex flex-wrap gap-2">{SUGGESTIONS.map((s) => <Button key={s} small variant="ghost" onClick={() => ask(s)}>{s}</Button>)}</div>
          </div>
        )}
        {turns.map((t, i) => t.role === "user" ? (
          <div key={i} className="ml-auto max-w-[85%] rounded-lg bg-ink-700 px-3 py-2 text-sm text-zinc-100">{t.content}</div>
        ) : (
          <div key={i} className={`max-w-[95%] rounded-lg border px-3 py-2 ${t.reply?.available ? "border-ink-600 bg-ink-900" : "border-yellow-800 bg-yellow-950/30"}`}>
            {t.reply?.available
              ? <Cited text={t.content} valid={new Set(t.reply.citations.map((c) => `${c.type[0].toUpperCase()}:${c.id}`))} />
              : <div className="text-sm text-yellow-300">No AI answer: the model is unavailable ({t.reply?.unavailable_reason}). Nothing was generated. Configure it under AI Model Configuration (route "analyst").</div>}
            {t.reply?.note && <div className="mt-1 text-xs text-zinc-500">{t.reply.note}</div>}
            {t.reply && <Sources reply={t.reply} />}
            {t.reply?.model && <div className="mt-1 text-[11px] text-zinc-600">{t.reply.provider}/{t.reply.model} · context: {t.reply.context.findings} findings, {t.reply.context.evidence} evidence, {t.reply.context.assets} assets</div>}
          </div>
        ))}
        {busy && <div className="text-xs text-zinc-500 animate-pulse">Analysing mission records…</div>}
        <div ref={end} />
      </div>
      <ErrorBox error={err} />
      <form onSubmit={submit} className="mt-3 flex gap-2">
        <input className={inputCls} value={q} maxLength={2000} placeholder="Ask about this mission…" onChange={(e) => setQ(e.target.value)} disabled={busy} />
        <Button type="submit" variant="primary" disabled={busy || !q.trim()}>Ask</Button>
      </form>
    </Panel>
  );
}
