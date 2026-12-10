import { useCallback, useEffect, useRef, useState } from "react";

const TOKEN_KEY = "redforge.token";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export const auth = {
  get token() {
    return localStorage.getItem(TOKEN_KEY);
  },
  set(token: string | null) {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  },
};

export async function api<T = any>(path: string, opts: RequestInit & { json?: unknown } = {}): Promise<T> {
  const headers: Record<string, string> = { ...(opts.headers as Record<string, string>) };
  // Not "Authorization": that header is left to the optional basic-auth gate in front of the site.
  if (auth.token) headers["X-Redforge-Token"] = auth.token;
  let body = opts.body;
  if (opts.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.json);
  }
  const res = await fetch(path, { ...opts, headers, body });
  if (res.status === 401) {
    auth.set(null);
    window.dispatchEvent(new Event("redforge:logout"));
  }
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const j = await res.json();
      msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail ?? j);
    } catch {
      /* not json */
    }
    throw new ApiError(res.status, msg);
  }
  const ct = res.headers.get("content-type") ?? "";
  return (ct.includes("json") ? res.json() : res.text()) as Promise<T>;
}

/** Fetch with loading/error state; refetches when deps change or when `reload()` is called. */
export function useApi<T = any>(path: string | null, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [n, setN] = useState(0);
  useEffect(() => {
    if (!path) {
      setData(null);
      return;
    }
    let live = true;
    setLoading(true);
    api<T>(path)
      .then((d) => live && (setData(d), setError(null)))
      .catch((e) => live && setError(e.message))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, n, ...deps]);
  const reload = useCallback(() => setN((x) => x + 1), []);
  return { data, error, loading, reload, setData };
}

export type LiveEvent = { type: string; mission_id?: string | null; data: any };

/** Subscribes to the platform event stream over WebSocket with automatic reconnect. */
export function useEvents(onEvent: (e: LiveEvent) => void, missionId?: string | null) {
  const handler = useRef(onEvent);
  handler.current = onEvent;
  const [connected, setConnected] = useState(false);
  useEffect(() => {
    let ws: WebSocket | null = null;
    let stop = false;
    let retry: number | undefined;
    const connect = () => {
      if (!auth.token) return;
      const proto = location.protocol === "https:" ? "wss" : "ws";
      const q = new URLSearchParams({ token: auth.token });
      if (missionId) q.set("mission_id", missionId);
      ws = new WebSocket(`${proto}://${location.host}/api/ws?${q}`);
      ws.onopen = () => setConnected(true);
      ws.onmessage = (m) => {
        const e = JSON.parse(m.data) as LiveEvent;
        if (e.type !== "ping") handler.current(e);
      };
      ws.onclose = () => {
        setConnected(false);
        if (!stop) retry = window.setTimeout(connect, 3000);
      };
    };
    connect();
    return () => {
      stop = true;
      window.clearTimeout(retry);
      ws?.close();
    };
  }, [missionId]);
  return connected;
}

/** Debounced reload triggered by live events of given types. */
export function useLiveReload(reload: () => void, types: string[], missionId?: string | null) {
  const t = useRef<number>();
  return useEvents((e) => {
    if (!types.includes(e.type)) return;
    if (missionId && e.mission_id && e.mission_id !== missionId) return;
    window.clearTimeout(t.current);
    t.current = window.setTimeout(reload, 600);
  }, missionId);
}

export const fmt = {
  date: (s?: string | null) => (s ? new Date(s).toLocaleString() : "—"),
  ago(s?: string | null) {
    if (!s) return "—";
    const d = (Date.now() - new Date(s).getTime()) / 1000;
    if (d < 60) return `${Math.floor(d)}s ago`;
    if (d < 3600) return `${Math.floor(d / 60)}m ago`;
    if (d < 86400) return `${Math.floor(d / 3600)}h ago`;
    return `${Math.floor(d / 86400)}d ago`;
  },
  ms: (n?: number | null) => (n == null ? "—" : n < 1000 ? `${n}ms` : `${(n / 1000).toFixed(1)}s`),
};
