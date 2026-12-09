"""Web application scanner integrations via their REST APIs: OWASP ZAP and Burp Suite Professional."""
from __future__ import annotations

import json
import time

import httpx

from ..config import get_settings
from ..governance.policy import ActionClass
from .base import Tool, ToolCall, ToolError, ToolOutput, ToolUnavailable

ZAP_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}


class _Zap:
    def __init__(self):
        s = get_settings()
        if not s.zap_url:
            raise ToolUnavailable("REDFORGE_ZAP_URL not configured")
        self.base = s.zap_url.rstrip("/")
        self.key = s.zap_api_key or ""

    def get(self, path: str, **params):
        params["apikey"] = self.key
        try:
            r = httpx.get(f"{self.base}{path}", params=params, timeout=60)
        except httpx.HTTPError as exc:
            raise ToolUnavailable(f"ZAP unreachable at {self.base}: {exc}") from exc
        if r.status_code >= 400:
            raise ToolError(f"ZAP {path} -> HTTP {r.status_code}: {r.text[:300]}")
        return r.json()

    def wait(self, status_path: str, scan_id: str, timeout: int) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if int(self.get(status_path, scanId=scan_id).get("status", 0)) >= 100:
                return
            time.sleep(3)
        raise ToolError(f"ZAP scan {scan_id} did not finish within {timeout}s")

    def alerts(self, url: str) -> list[dict]:
        rows = self.get("/JSON/core/view/alerts/", baseurl=url, start=0, count=5000).get("alerts", [])
        return [{"name": a.get("name") or a.get("alert"), "risk": ZAP_RISK.get(str(a.get("riskcode")), "info"),
                 "confidence": a.get("confidence"), "url": a.get("url"), "param": a.get("param"),
                 "evidence": (a.get("evidence") or "")[:500], "description": a.get("description", ""),
                 "solution": a.get("solution", ""), "reference": a.get("reference", ""),
                 "cwe": a.get("cweid"), "plugin_id": a.get("pluginId")} for a in rows]


def _zap_available() -> tuple[bool, str]:
    s = get_settings()
    if not s.zap_url:
        return False, "REDFORGE_ZAP_URL not configured"
    try:
        httpx.get(s.zap_url.rstrip("/") + "/JSON/core/view/version/", params={"apikey": s.zap_api_key or ""}, timeout=5).raise_for_status()
        return True, "ok"
    except Exception as exc:
        return False, f"ZAP not reachable: {exc}"[:200]


class ZapBaseline(Tool):
    name = "zap_baseline"
    description = "OWASP ZAP spider + passive scan rules only (no attack payloads)."
    action_class = ActionClass.ACTIVE_RECON
    target_kind = "url"

    def available(self):
        return _zap_available()

    def execute(self, call: ToolCall) -> ToolOutput:
        zap = _Zap()
        results = {}
        for url in call.targets:
            zap.get("/JSON/core/action/accessUrl/", url=url, followRedirects="true")
            sid = zap.get("/JSON/spider/action/scan/", url=url, maxChildren=str(call.options.get("max_children", 50)),
                          subtreeOnly="true")["scan"]
            zap.wait("/JSON/spider/view/status/", sid, call.timeout)
            # Allow passive scanner queue to drain
            for _ in range(60):
                if int(zap.get("/JSON/pscan/view/recordsToScan/").get("recordsToScan", 0)) == 0:
                    break
                time.sleep(2)
            results[url] = {"urls": zap.get("/JSON/spider/view/results/", scanId=sid).get("results", [])[:500],
                            "alerts": zap.alerts(url)}
        return ToolOutput(self.name, json.dumps(results, indent=2), results, "ZAP spider+passive", "application/json")


class ZapActiveScan(Tool):
    name = "zap_active"
    description = "OWASP ZAP active scan (attack policy) — human approval required, in-scope URLs only."
    action_class = ActionClass.ACTIVE_VALIDATION
    target_kind = "url"

    def available(self):
        return _zap_available()

    def execute(self, call: ToolCall) -> ToolOutput:
        zap = _Zap()
        results = {}
        policy = call.options.get("scan_policy")  # configure a non-destructive policy in ZAP and name it here
        for url in call.targets:
            params = {"url": url, "recurse": "true", "inScopeOnly": "false"}
            if policy:
                params["scanPolicyName"] = policy
            sid = zap.get("/JSON/ascan/action/scan/", **params)["scan"]
            zap.wait("/JSON/ascan/view/status/", sid, call.timeout)
            results[url] = {"alerts": zap.alerts(url)}
        return ToolOutput(self.name, json.dumps(results, indent=2), results, "ZAP active scan", "application/json")


class BurpScan(Tool):
    name = "burp"
    description = "Burp Suite Professional REST API crawl-and-audit — human approval required."
    action_class = ActionClass.ACTIVE_VALIDATION
    target_kind = "url"

    def available(self):
        url = get_settings().burp_url
        if not url:
            return False, "REDFORGE_BURP_URL not configured (e.g. http://127.0.0.1:1337/<api-key>)"
        try:
            httpx.get(url.rstrip("/") + "/v0.1/", timeout=5)
            return True, "ok"
        except Exception as exc:
            return False, f"Burp REST API not reachable: {exc}"[:200]

    def execute(self, call: ToolCall) -> ToolOutput:
        base = (get_settings().burp_url or "").rstrip("/")
        config = call.options.get("scan_configuration", "Audit checks - passive")
        body = {"urls": call.targets, "scope": {"include": [{"rule": u} for u in call.targets], "type": "SimpleScope"},
                "scan_configurations": [{"name": config, "type": "NamedConfiguration"}]}
        try:
            r = httpx.post(f"{base}/v0.1/scan", json=body, timeout=30)
        except httpx.HTTPError as exc:
            raise ToolUnavailable(f"Burp unreachable: {exc}") from exc
        if r.status_code not in (200, 201):
            raise ToolError(f"Burp scan launch failed: HTTP {r.status_code} {r.text[:300]}")
        task_id = r.headers.get("location", "").strip("/")
        deadline = time.monotonic() + call.timeout
        data: dict = {}
        while time.monotonic() < deadline:
            data = httpx.get(f"{base}/v0.1/scan/{task_id}", timeout=30).json()
            if data.get("scan_status") in ("succeeded", "failed"):
                break
            time.sleep(5)
        issues = []
        for ev in data.get("issue_events", []):
            i = ev.get("issue", {})
            issues.append({"name": i.get("name"), "severity": (i.get("severity") or "info").lower(),
                           "confidence": i.get("confidence"), "origin": i.get("origin"), "path": i.get("path"),
                           "description": i.get("description", ""), "remediation": i.get("remediation", ""),
                           "type_index": i.get("type_index")})
        out = {"task_id": task_id, "status": data.get("scan_status"), "issues": issues}
        return ToolOutput(self.name, json.dumps(data, indent=2), out, f"POST {base}/v0.1/scan", "application/json")
