"""Defensive-side analysis tools: Sigma detection coverage and authorized log forensics."""
from __future__ import annotations

import json
import re
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from ..governance.policy import ActionClass
from .base import Tool, ToolCall, ToolOutput

_TECH_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)


def _iter_rule_texts(paths: list[Path]):
    for p in paths:
        if p.is_dir():
            for f in p.rglob("*.yml"):
                yield f.name, f.read_text(errors="replace")
            for f in p.rglob("*.yaml"):
                yield f.name, f.read_text(errors="replace")
        elif zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as z:
                for n in z.namelist():
                    if n.endswith((".yml", ".yaml")):
                        yield n, z.read(n).decode(errors="replace")
        elif tarfile.is_tarfile(p):
            with tarfile.open(p) as t:
                for m in t.getmembers():
                    if m.isfile() and m.name.endswith((".yml", ".yaml")):
                        fh = t.extractfile(m)
                        if fh:
                            yield m.name, fh.read().decode(errors="replace")
        elif p.suffix in (".yml", ".yaml"):
            yield p.name, p.read_text(errors="replace")


def _parse_sigma(text: str) -> list[dict]:
    try:
        import yaml
        docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    except Exception:
        docs = []
    if docs:
        return docs
    # Minimal fallback without PyYAML: title/status/level/tags only.
    out: dict = {"tags": []}
    in_tags = False
    for line in text.splitlines():
        if re.match(r"^\w", line):
            in_tags = line.startswith("tags:")
            m = re.match(r"^(title|status|level|id):\s*(.+)$", line)
            if m:
                out[m.group(1)] = m.group(2).strip().strip("'\"")
        elif in_tags and line.strip().startswith("- "):
            out["tags"].append(line.strip()[2:].strip())
    return [out] if out.get("title") else []


class SigmaCoverage(Tool):
    name = "sigma_coverage"
    description = "Parses Sigma rule sets (directory or uploaded archive) and maps detection coverage to ATT&CK techniques."
    action_class = ActionClass.ANALYSIS
    target_kind = "artifact"

    def execute(self, call: ToolCall) -> ToolOutput:
        paths = [Path(p) for p in call.options.get("paths", [])]
        coverage: dict[str, list[dict]] = {}
        rules = 0
        for fname, text in _iter_rule_texts(paths):
            for doc in _parse_sigma(text):
                if doc.get("status") in ("deprecated", "unsupported"):
                    continue
                rules += 1
                for tag in doc.get("tags") or []:
                    m = _TECH_TAG.match(str(tag))
                    if m:
                        coverage.setdefault(m.group(1).upper(), []).append(
                            {"rule": doc.get("title"), "level": doc.get("level"), "status": doc.get("status"), "file": fname})
        out = {"rules_parsed": rules, "techniques_covered": len(coverage), "coverage": coverage}
        return ToolOutput(self.name, json.dumps(out, indent=2), out, f"sigma parse {len(paths)} source(s)", "application/json")


# --- log forensics -----------------------------------------------------------------------------

_SYSLOG = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s(?P<host>\S+)\s(?P<proc>[\w\-/\.]+)(?:\[\d+\])?:\s(?P<msg>.*)$")
_ISO_SYSLOG = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s(?P<host>\S+)\s(?P<proc>[\w\-/\.]+)(?:\[\d+\])?:\s(?P<msg>.*)$")
_CLF = re.compile(r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# (regex, event type, severity, ATT&CK technique)
RULES = [
    (re.compile(r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+)"), "auth_failure", "low", "T1110"),
    (re.compile(r"Accepted (password|publickey) for (?P<user>\S+) from (?P<ip>\S+)"), "auth_success", "info", "T1078"),
    (re.compile(r"sudo: +(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)"), "privilege_use", "low", "T1548.003"),
    (re.compile(r"new user: name=(?P<user>[^,\s]+)"), "account_created", "medium", "T1136.001"),
    (re.compile(r"(?P<user>\S+) : user NOT in sudoers"), "privilege_denied", "medium", "T1548.003"),
    (re.compile(r"CRON\[\d+\]: \((?P<user>\S+)\) CMD \((?P<cmd>.*)\)"), "scheduled_exec", "info", "T1053.003"),
]
WEB_ATTACK = re.compile(r"(\.\./|%2e%2e|union\s+select|<script|/etc/passwd|\bcmd=|wp-admin|\.env|\.git/|phpmyadmin)", re.I)


def _parse_ts(raw: str, fmt_hint: str) -> str | None:
    try:
        if fmt_hint == "syslog":
            dt = datetime.strptime(f"{datetime.now().year} {raw}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        elif fmt_hint == "clf":
            dt = datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
        else:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        return None


def parse_log_lines(lines, source: str) -> list[dict]:
    events = []
    for n, line in enumerate(lines, 1):
        line = line.rstrip("\n")
        if not line:
            continue
        ev = None
        if line.startswith("{"):
            try:
                j = json.loads(line)
                ts = j.get("@timestamp") or j.get("timestamp") or j.get("time") or j.get("ts")
                ev = {"ts": _parse_ts(str(ts), "iso") if ts else None, "type": j.get("event", {}).get("action") if isinstance(j.get("event"), dict) else j.get("event_type", "json_event"),
                      "message": j.get("message") or json.dumps(j)[:500], "host": j.get("host", {}).get("name") if isinstance(j.get("host"), dict) else j.get("host")}
            except json.JSONDecodeError:
                pass
        if ev is None and (m := _CLF.match(line)):
            sus = bool(WEB_ATTACK.search(m.group("path")))
            ev = {"ts": _parse_ts(m.group("ts"), "clf"), "type": "web_attack_pattern" if sus else "http_request",
                  "severity": "medium" if sus else "info", "technique": "T1190" if sus else None,
                  "src_ip": m.group("ip"), "message": f'{m.group("method")} {m.group("path")} -> {m.group("status")}',
                  "status": int(m.group("status")), "user_agent": m.group("ua")}
        if ev is None:
            m = _SYSLOG.match(line) or _ISO_SYSLOG.match(line)
            if m:
                ev = {"ts": _parse_ts(m.group("ts"), "syslog" if m.re is _SYSLOG else "iso"), "host": m.group("host"),
                      "process": m.group("proc"), "type": "syslog", "severity": "info", "message": m.group("msg")}
                for rx, etype, sev, tech in RULES:
                    r = rx.search(m.group("msg"))
                    if r:
                        ev.update({"type": etype, "severity": sev, "technique": tech, **{k: v for k, v in r.groupdict().items() if v}})
                        if "ip" in ev:
                            ev["src_ip"] = ev.pop("ip")
                        break
        if ev is None:
            continue
        ev["source"] = source
        ev["line"] = n
        ev.setdefault("severity", "info")
        if "src_ip" not in ev:
            ip = _IP.search(ev.get("message") or "")
            if ip:
                ev["src_ip"] = ip.group(0)
        events.append(ev)
    return events


def detect_patterns(events: list[dict]) -> list[dict]:
    """Correlations over parsed events: brute force, success-after-failures, web attack bursts."""
    out = []
    fails: dict[str, list[dict]] = {}
    for e in events:
        if e["type"] == "auth_failure" and e.get("src_ip"):
            fails.setdefault(e["src_ip"], []).append(e)
    for ip, evs in fails.items():
        if len(evs) >= 10:
            users = sorted({e.get("user") for e in evs if e.get("user")})
            out.append({"pattern": "brute_force", "severity": "medium", "technique": "T1110", "src_ip": ip,
                        "count": len(evs), "users": users[:50], "first": evs[0].get("ts"), "last": evs[-1].get("ts"),
                        "lines": [e["line"] for e in evs[:50]]})
            succ = [e for e in events if e["type"] == "auth_success" and e.get("src_ip") == ip]
            if succ:
                out.append({"pattern": "success_after_bruteforce", "severity": "high", "technique": "T1110",
                            "src_ip": ip, "users": sorted({e.get("user") for e in succ}), "first": succ[0].get("ts"),
                            "lines": [e["line"] for e in succ]})
    web: dict[str, list[dict]] = {}
    for e in events:
        if e["type"] == "web_attack_pattern":
            web.setdefault(e["src_ip"], []).append(e)
    for ip, evs in web.items():
        out.append({"pattern": "web_attack_probing", "severity": "medium" if len(evs) > 5 else "low",
                    "technique": "T1190", "src_ip": ip, "count": len(evs), "first": evs[0].get("ts"),
                    "samples": [e["message"] for e in evs[:10]], "lines": [e["line"] for e in evs[:50]]})
    for e in events:
        if e["type"] == "account_created":
            out.append({"pattern": "account_created", "severity": "medium", "technique": "T1136.001",
                        "user": e.get("user"), "first": e.get("ts"), "lines": [e["line"]]})
    return out


class LogTimeline(Tool):
    name = "log_timeline"
    description = "Parses uploaded syslog/auth/web access/JSON logs into a normalized timeline and correlates patterns."
    action_class = ActionClass.ANALYSIS
    target_kind = "artifact"

    def execute(self, call: ToolCall) -> ToolOutput:
        events = []
        for p in call.options.get("paths", []):
            with open(p, errors="replace") as fh:
                events += parse_log_lines(fh, Path(p).name)
        events.sort(key=lambda e: e.get("ts") or "")
        patterns = detect_patterns(events)
        out = {"event_count": len(events), "patterns": patterns, "timeline": events[:20000]}
        return ToolOutput(self.name, json.dumps({"event_count": len(events), "patterns": patterns}, indent=2), out,
                          "log_timeline parse", "application/json")
