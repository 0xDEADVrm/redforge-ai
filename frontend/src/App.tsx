import { createContext, FormEvent, lazy, Suspense, useContext, useEffect, useState } from "react";
import { NavLink, Route, Routes } from "react-router-dom";
import { api, auth, useApi, useLiveReload } from "./api";
import { Button, ErrorBox, Field, inputCls } from "./components/ui";

const Overview = lazy(() => import("./pages/Overview"));
const MissionControl = lazy(() => import("./pages/MissionControl"));
const Agents = lazy(() => import("./pages/Agents"));
const Recon = lazy(() => import("./pages/Recon"));
const Surface = lazy(() => import("./pages/Surface"));
const Vulns = lazy(() => import("./pages/Vulns"));
const Paths = lazy(() => import("./pages/Paths"));
const Attack = lazy(() => import("./pages/Attack"));
const Intel = lazy(() => import("./pages/Intel"));
const Detection = lazy(() => import("./pages/Detection"));
const Forensics = lazy(() => import("./pages/Forensics"));
const Risk = lazy(() => import("./pages/Risk"));
const Reports = lazy(() => import("./pages/Reports"));
const Models = lazy(() => import("./pages/Models"));
const Settings = lazy(() => import("./pages/Settings"));

export interface Me { id: string; username: string; role: string; permissions: string[] }
interface Ctx { me: Me; can: (p: string) => boolean; missionId: string | null; setMissionId: (id: string | null) => void; missions: any[] }
const AppCtx = createContext<Ctx>(null!);
export const useApp = () => useContext(AppCtx);

const NAV: [string, string, string][] = [
  ["/", "Executive Overview", "◆"],
  ["/missions", "Mission Control", "▶"],
  ["/agents", "17-Agent Center", "⬢"],
  ["/recon", "Reconnaissance", "◎"],
  ["/surface", "Attack Surface", "⌘"],
  ["/vulns", "Vulnerability Intel", "⚠"],
  ["/paths", "Attack Paths", "⤳"],
  ["/attack", "ATT&CK Navigator", "▦"],
  ["/intel", "Threat Intelligence", "☢"],
  ["/detection", "Blue Team Detection", "⛨"],
  ["/forensics", "Digital Forensics", "⌕"],
  ["/risk", "Risk Assessment", "▲"],
  ["/reports", "Reports & Evidence", "▤"],
  ["/models", "AI Models", "✦"],
  ["/settings", "Settings & Audit", "⚙"],
];

function Login({ onLogin }: { onLogin: () => void }) {
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const r = await api("/api/auth/login", { method: "POST", json: { username: u, password: p } });
      auth.set(r.access_token);
      onLogin();
    } catch (x: any) {
      setErr(x.message);
    }
  };
  return (
    <div className="flex h-full items-center justify-center bg-[radial-gradient(ellipse_at_top,_#450a0a33,_transparent_60%)]">
      <form onSubmit={submit} className="w-80 space-y-4 rounded-lg border border-ink-700 bg-ink-900 p-6">
        <div>
          <div className="text-lg font-bold tracking-widest text-forge-500">REDFORGE<span className="text-zinc-400"> AI</span></div>
          <div className="text-xs text-zinc-500">Authorized security assessments only. All activity is audited.</div>
        </div>
        <ErrorBox error={err} />
        <Field label="Username"><input className={inputCls} value={u} onChange={(e) => setU(e.target.value)} autoFocus /></Field>
        <Field label="Password"><input className={inputCls} type="password" value={p} onChange={(e) => setP(e.target.value)} /></Field>
        <Button type="submit" variant="primary">Sign in</Button>
      </form>
    </div>
  );
}

function Shell({ me, onLogout }: { me: Me; onLogout: () => void }) {
  const [missionId, setMid] = useState<string | null>(localStorage.getItem("redforge.mission"));
  const missions = useApi<any[]>("/api/missions");
  const pending = useApi<any[]>("/api/approvals?status=pending");
  const connected = useLiveReload(() => { missions.reload(); pending.reload(); }, ["mission", "approval", "task"]);
  const setMissionId = (id: string | null) => {
    setMid(id);
    if (id) localStorage.setItem("redforge.mission", id);
    else localStorage.removeItem("redforge.mission");
  };
  useEffect(() => {
    if (!missionId && missions.data?.length) setMissionId(missions.data[0].id);
  }, [missions.data, missionId]);
  const can = (perm: string) => me.permissions.includes(perm);
  const current = missions.data?.find((m) => m.id === missionId);
  return (
    <AppCtx.Provider value={{ me, can, missionId, setMissionId, missions: missions.data ?? [] }}>
      <div className="flex h-full">
        <aside className="flex w-56 shrink-0 flex-col border-r border-ink-700 bg-ink-900">
          <div className="border-b border-ink-700 px-4 py-4">
            <div className="text-base font-bold tracking-[0.2em] text-forge-500">REDFORGE<span className="text-zinc-500"> AI</span></div>
            <div className="text-[10px] uppercase tracking-wider text-zinc-600">Red Team Command Center</div>
          </div>
          <nav className="flex-1 overflow-y-auto py-2">
            {NAV.map(([to, label, icon]) => (
              <NavLink key={to} to={to} end={to === "/"}
                className={({ isActive }) => `flex items-center gap-2.5 border-l-2 px-4 py-1.5 text-[13px] ${isActive ? "border-forge-500 bg-ink-800 text-zinc-100" : "border-transparent text-zinc-400 hover:bg-ink-850 hover:text-zinc-200"}`}>
                <span className="w-4 text-center text-forge-500/80">{icon}</span>{label}
              </NavLink>
            ))}
          </nav>
          <div className="border-t border-ink-700 px-4 py-3 text-xs text-zinc-500">
            <div className="flex items-center justify-between"><span>{me.username}</span><span className="uppercase text-zinc-600">{me.role}</span></div>
            <button className="mt-1 text-zinc-500 hover:text-forge-400" onClick={onLogout}>Sign out</button>
          </div>
        </aside>
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="flex items-center gap-4 border-b border-ink-700 bg-ink-900/80 px-5 py-2.5">
            <span className="text-[11px] uppercase tracking-wider text-zinc-500">Mission</span>
            <select value={missionId ?? ""} onChange={(e) => setMissionId(e.target.value || null)} className="min-w-[280px]">
              <option value="">— select mission —</option>
              {missions.data?.map((m) => <option key={m.id} value={m.id}>{m.client} · {m.name} ({m.status})</option>)}
            </select>
            {current && <span className="text-xs text-zinc-500">{current.engagement_name}</span>}
            <div className="ml-auto flex items-center gap-4 text-xs">
              {!!pending.data?.length && (
                <NavLink to="/missions?tab=approvals" className="rounded bg-amber-900/60 px-2 py-1 font-medium text-amber-200 ring-1 ring-amber-700">
                  {pending.data.length} approval{pending.data.length > 1 ? "s" : ""} pending
                </NavLink>
              )}
              <span className="flex items-center gap-1.5 text-zinc-500">
                <span className={`h-2 w-2 rounded-full ${connected ? "bg-emerald-500 shadow-[0_0_6px] shadow-emerald-500" : "bg-zinc-600"}`} />
                {connected ? "live" : "offline"}
              </span>
            </div>
          </header>
          <main className="flex-1 overflow-y-auto p-5">
            <Suspense fallback={<div className="text-sm text-zinc-500">Loading…</div>}>
              <Routes>
                <Route path="/" element={<Overview />} />
                <Route path="/missions" element={<MissionControl />} />
                <Route path="/agents" element={<Agents />} />
                <Route path="/recon" element={<Recon />} />
                <Route path="/surface" element={<Surface />} />
                <Route path="/vulns" element={<Vulns />} />
                <Route path="/paths" element={<Paths />} />
                <Route path="/attack" element={<Attack />} />
                <Route path="/intel" element={<Intel />} />
                <Route path="/detection" element={<Detection />} />
                <Route path="/forensics" element={<Forensics />} />
                <Route path="/risk" element={<Risk />} />
                <Route path="/reports" element={<Reports />} />
                <Route path="/models" element={<Models />} />
                <Route path="/settings" element={<Settings />} />
              </Routes>
            </Suspense>
          </main>
        </div>
      </div>
    </AppCtx.Provider>
  );
}

export function NeedMission({ children }: { children: React.ReactNode }) {
  const { missionId } = useApp();
  if (!missionId) return <div className="rounded border border-ink-700 bg-ink-900 p-8 text-center text-sm text-zinc-500">Select a mission in the top bar.</div>;
  return <>{children}</>;
}

export function PageTitle({ title, sub, actions }: { title: string; sub?: string; actions?: React.ReactNode }) {
  return (
    <div className="mb-4 flex items-end justify-between gap-4">
      <div>
        <h1 className="text-lg font-semibold text-zinc-100">{title}</h1>
        {sub && <p className="text-xs text-zinc-500">{sub}</p>}
      </div>
      <div className="flex gap-2">{actions}</div>
    </div>
  );
}

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [checked, setChecked] = useState(false);
  const load = () => {
    if (!auth.token) { setChecked(true); return; }
    api<Me>("/api/auth/me").then(setMe).catch(() => setMe(null)).finally(() => setChecked(true));
  };
  useEffect(() => {
    load();
    const out = () => setMe(null);
    window.addEventListener("redforge:logout", out);
    return () => window.removeEventListener("redforge:logout", out);
  }, []);
  if (!checked) return null;
  if (!me) return <Login onLogin={load} />;
  return <Shell me={me} onLogout={() => { auth.set(null); setMe(null); }} />;
}
