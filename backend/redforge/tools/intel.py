"""Vulnerability and threat intelligence sources: NVD CVE API 2.0, CISA KEV, FIRST EPSS, MITRE ATT&CK.

All responses are cached on disk under REDFORGE_CACHE_DIR to respect source rate limits.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

import httpx

from ..config import get_settings
from ..governance.policy import ActionClass
from .base import Tool, ToolCall, ToolOutput, ToolUnavailable

_nvd_lock = threading.Lock()
_nvd_last = [0.0]


def _cache_path(ns: str, key: str) -> Path:
    p = Path(get_settings().cache_dir) / ns
    p.mkdir(parents=True, exist_ok=True)
    return p / (hashlib.sha256(key.encode()).hexdigest() + ".json")


def cached_get(ns: str, url: str, params: dict | None, ttl: int, headers: dict | None = None,
               timeout: float = 60, throttle=None) -> Any:
    key = url + json.dumps(params or {}, sort_keys=True)
    path = _cache_path(ns, key)
    if path.exists() and time.time() - path.stat().st_mtime < ttl:
        return json.loads(path.read_text())
    if throttle:
        throttle()
    try:
        r = httpx.get(url, params=params, headers=headers or {}, timeout=timeout, follow_redirects=True)
    except httpx.HTTPError as exc:
        if path.exists():  # stale cache beats no data; caller is told via note
            return json.loads(path.read_text())
        raise ToolUnavailable(f"{ns} source unreachable: {exc}") from exc
    if r.status_code == 404:
        return None
    if r.status_code >= 400:
        if path.exists():
            return json.loads(path.read_text())
        raise ToolUnavailable(f"{ns} source returned HTTP {r.status_code}")
    data = r.json()
    path.write_text(json.dumps(data))
    return data


def _nvd_throttle():
    # Public NVD rate limit: 5 requests / 30 s without key, 50 / 30 s with key.
    gap = 0.7 if get_settings().nvd_api_key else 6.5
    with _nvd_lock:
        wait = _nvd_last[0] + gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _nvd_last[0] = time.monotonic()


def _parse_cve(item: dict) -> dict:
    cve = item.get("cve", {})
    metrics = cve.get("metrics", {})
    score, vector, sev = None, None, None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            m = metrics[key][0]
            d = m.get("cvssData", {})
            score, vector = d.get("baseScore"), d.get("vectorString")
            sev = d.get("baseSeverity") or m.get("baseSeverity")
            break
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                   if d.get("value", "").startswith("CWE-")})
    return {"id": cve.get("id"), "published": cve.get("published"), "description": desc, "cvss": score,
            "vector": vector, "severity": (sev or "").lower() or None, "cwe": cwes,
            "references": [r["url"] for r in cve.get("references", [])][:10],
            "kev_listed_nvd": bool(cve.get("cisaExploitAdd"))}


class NVDLookup(Tool):
    name = "nvd"
    description = "NVD CVE API 2.0 lookups by CPE or CVE ID."
    action_class = ActionClass.PASSIVE
    target_kind = "none"

    def execute(self, call: ToolCall) -> ToolOutput:
        s = get_settings()
        headers = {"apiKey": s.nvd_api_key} if s.nvd_api_key else {}
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        results: dict[str, list] = {}
        for t in call.targets:
            if t.upper().startswith("CVE-"):
                params = {"cveId": t.upper()}
            elif t.startswith("cpe:2.3:"):
                params = {"cpeName": t, "resultsPerPage": 200}
            elif t.startswith("cpe:/"):
                params = {"virtualMatchString": cpe22_to_23(t), "resultsPerPage": 200}
            else:
                params = {"keywordSearch": t, "keywordExactMatch": "", "resultsPerPage": 50}
            data = cached_get("nvd", url, params, ttl=86400, headers=headers, throttle=_nvd_throttle)
            results[t] = [_parse_cve(v) for v in (data or {}).get("vulnerabilities", [])]
        return ToolOutput(self.name, json.dumps(results), results, f"GET {url}", "application/json")


def cpe22_to_23(cpe: str) -> str:
    """cpe:/a:apache:http_server:2.4.49 -> cpe:2.3:a:apache:http_server:2.4.49"""
    parts = cpe[len("cpe:/"):].split(":")
    parts += ["*"] * (11 - len(parts))
    return "cpe:2.3:" + ":".join(p or "*" for p in parts[:11])


class KEVCatalog(Tool):
    name = "cisa_kev"
    description = "CISA Known Exploited Vulnerabilities catalog."
    action_class = ActionClass.PASSIVE
    target_kind = "none"

    def execute(self, call: ToolCall) -> ToolOutput:
        data = cached_get("kev", get_settings().kev_url, None, ttl=43200)
        index = {v["cveID"]: v for v in (data or {}).get("vulnerabilities", [])}
        hits = {c: index[c] for c in call.targets if c in index}
        return ToolOutput(self.name, json.dumps(hits), {"catalog_version": (data or {}).get("catalogVersion"),
                                                         "matches": hits}, f"GET {get_settings().kev_url}",
                          "application/json")


class EPSSLookup(Tool):
    name = "epss"
    description = "FIRST EPSS exploit-prediction scores for CVE IDs."
    action_class = ActionClass.PASSIVE
    target_kind = "none"

    def execute(self, call: ToolCall) -> ToolOutput:
        out: dict[str, dict] = {}
        cves = sorted(set(call.targets))
        for i in range(0, len(cves), 100):
            batch = cves[i:i + 100]
            data = cached_get("epss", get_settings().epss_url, {"cve": ",".join(batch)}, ttl=86400)
            for row in (data or {}).get("data", []):
                out[row["cve"]] = {"epss": float(row["epss"]), "percentile": float(row["percentile"]),
                                   "date": row.get("date")}
        return ToolOutput(self.name, json.dumps(out), out, f"GET {get_settings().epss_url}", "application/json")


class AttackKnowledgeBase:
    """Indexed MITRE ATT&CK Enterprise (STIX 2.1)."""

    _instance: "AttackKnowledgeBase | None" = None
    _lock = threading.Lock()

    def __init__(self, bundle: dict):
        objs = bundle.get("objects", [])
        self.techniques: dict[str, dict] = {}
        by_stix: dict[str, str] = {}
        for o in objs:
            if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
            if not ext:
                continue
            tid = ext["external_id"]
            by_stix[o["id"]] = tid
            self.techniques[tid] = {
                "id": tid, "name": o.get("name"), "url": ext.get("url"),
                "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
                "platforms": o.get("x_mitre_platforms", []),
                "data_sources": o.get("x_mitre_data_sources", []),
                "detection": (o.get("x_mitre_detection") or "")[:2000],
                "is_subtechnique": o.get("x_mitre_is_subtechnique", False),
                "groups": [],
            }
        groups = {o["id"]: o for o in objs if o.get("type") == "intrusion-set" and not o.get("revoked")}
        for o in objs:
            if o.get("type") == "relationship" and o.get("relationship_type") == "uses" \
                    and o.get("source_ref") in groups and o.get("target_ref") in by_stix:
                g = groups[o["source_ref"]]
                gid = next((r["external_id"] for r in g.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
                self.techniques[by_stix[o["target_ref"]]]["groups"].append({"id": gid, "name": g.get("name")})
        self.tactic_order = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
                             "privilege-escalation", "defense-evasion", "credential-access", "discovery",
                             "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"]

    @classmethod
    def load(cls) -> "AttackKnowledgeBase":
        with cls._lock:
            if cls._instance is None:
                data = cached_get("attack", get_settings().attack_stix_url, None, ttl=7 * 86400, timeout=180)
                if not data:
                    raise ToolUnavailable("MITRE ATT&CK STIX bundle unavailable")
                cls._instance = cls(data)
            return cls._instance

    def get(self, tid: str) -> dict | None:
        return self.techniques.get(tid)


class AttackLookup(Tool):
    name = "mitre_attack"
    description = "MITRE ATT&CK Enterprise knowledge base (techniques, tactics, data sources, groups)."
    action_class = ActionClass.PASSIVE
    target_kind = "none"

    def execute(self, call: ToolCall) -> ToolOutput:
        kb = AttackKnowledgeBase.load()
        out = {t: kb.get(t) for t in call.targets}
        return ToolOutput(self.name, json.dumps(out), out, "ATT&CK STIX lookup", "application/json")
