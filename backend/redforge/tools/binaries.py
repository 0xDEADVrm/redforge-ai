"""Wrappers for external CLI security tools: nmap, subfinder, httpx (ProjectDiscovery), nuclei, tshark."""
from __future__ import annotations

import json
import shlex
import xml.etree.ElementTree as ET

from ..governance.policy import ActionClass, PolicyViolation, assert_safe_arguments
from .base import Tool, ToolCall, ToolError, ToolOutput, ToolUnavailable, run_process, which

# NSE scripts that are in nmap's "safe" category and do not brute-force or exploit.
SAFE_NSE_SCRIPTS = {
    "banner", "http-headers", "http-title", "http-server-header", "http-methods", "ssl-cert",
    "ssl-enum-ciphers", "ssh2-enum-algos", "ssh-hostkey", "smb-protocols", "smb2-security-mode",
    "rdp-ntlm-info", "dns-nsid", "ftp-anon", "tls-alpn", "http-security-headers",
}


def parse_nmap_xml(xml_text: str) -> list[dict]:
    hosts = []
    root = ET.fromstring(xml_text)
    for h in root.findall("host"):
        status = h.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        names = [n.get("name") for n in h.findall("hostnames/hostname") if n.get("name")]
        ports = []
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = p.find("service")
            scripts = {s.get("id"): s.get("output", "") for s in p.findall("script")}
            ports.append({
                "port": int(p.get("portid")), "protocol": p.get("protocol"),
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "extrainfo": svc.get("extrainfo") if svc is not None else None,
                "tunnel": svc.get("tunnel") if svc is not None else None,
                "cpe": [c.text for c in svc.findall("cpe")] if svc is not None else [],
                "confidence": int(svc.get("conf", "0")) if svc is not None else 0,
                "scripts": scripts,
            })
        os_match = h.find("os/osmatch")
        hosts.append({"address": addr, "hostnames": names, "ports": ports,
                      "os": os_match.get("name") if os_match is not None else None})
    return hosts


class NmapScan(Tool):
    name = "nmap"
    description = "TCP connect scan with service/version detection and safe NSE scripts (non-intrusive)."
    action_class = ActionClass.ACTIVE_RECON
    target_kind = "host"
    binary = "nmap"

    def execute(self, call: ToolCall) -> ToolOutput:
        o = call.options
        scripts = [s for s in o.get("scripts", []) if s]
        bad = set(scripts) - SAFE_NSE_SCRIPTS
        if bad:
            raise PolicyViolation(f"NSE scripts not on safe allowlist: {sorted(bad)}")
        # Max packet rate derived from engagement rate limit (packets, not requests: scale generously).
        max_rate = max(10, int(call.rate_limit_rps * 20))
        args = [which("nmap"), "-sT", "-sV", "--version-intensity", str(max(0, min(9, int(o.get("version_intensity", 5))))),
                "-Pn" if o.get("skip_ping", True) else "-PE", "-T3", "--max-rate", str(max_rate),
                "--host-timeout", f"{max(60, call.timeout - 30)}s", "-oX", "-"]
        if o.get("ports"):
            args += ["-p", str(o["ports"])]
        else:
            args += ["--top-ports", str(int(o.get("top_ports", 1000)))]
        if scripts:
            args += ["--script", ",".join(sorted(scripts))]
        args += call.targets
        assert_safe_arguments(args)
        cp = run_process(args, timeout=call.timeout)
        if cp.returncode != 0 or not cp.stdout.strip().startswith("<?xml"):
            raise ToolError(f"nmap failed (rc={cp.returncode}): {cp.stderr.strip()[:500]}")
        return ToolOutput(self.name, cp.stdout, parse_nmap_xml(cp.stdout), shlex.join(args), "application/xml")


class Subfinder(Tool):
    name = "subfinder"
    description = "Passive subdomain enumeration from public sources (ProjectDiscovery subfinder)."
    action_class = ActionClass.PASSIVE
    target_kind = "domain"
    binary = "subfinder"

    def execute(self, call: ToolCall) -> ToolOutput:
        args = [which("subfinder"), "-silent", "-oJ"] + (["-all"] if call.options.get("all_sources") else [])
        for d in call.targets:
            args += ["-d", d]
        cp = run_process(args, timeout=call.timeout)
        if cp.returncode != 0:
            raise ToolError(f"subfinder failed: {cp.stderr.strip()[:500]}")
        rows = [json.loads(line) for line in cp.stdout.splitlines() if line.strip().startswith("{")]
        return ToolOutput(self.name, cp.stdout, rows, shlex.join(args), "application/x-ndjson")


def _pd_httpx_binary() -> str | None:
    """Kali ships ProjectDiscovery httpx as 'httpx-toolkit'; the Python 'httpx' CLI is a different tool."""
    for cand in ("httpx-toolkit", "pd-httpx", "httpx"):
        path = which(cand)
        if not path:
            continue
        try:
            cp = run_process([path, "-version"], timeout=15)
        except Exception:
            continue
        if "projectdiscovery" in (cp.stdout + cp.stderr).lower() or "current version" in (cp.stdout + cp.stderr).lower():
            return path
    return None


class PDHttpx(Tool):
    name = "httpx"
    description = "HTTP probing: status, title, server, technologies, TLS (ProjectDiscovery httpx)."
    action_class = ActionClass.ACTIVE_RECON
    target_kind = "host"

    def available(self) -> tuple[bool, str]:
        return (True, "ok") if _pd_httpx_binary() else (False, "ProjectDiscovery httpx (httpx-toolkit) not found")

    def execute(self, call: ToolCall) -> ToolOutput:
        binary = _pd_httpx_binary()
        if not binary:
            raise ToolUnavailable("ProjectDiscovery httpx not found")
        args = [binary, "-silent", "-json", "-title", "-status-code", "-tech-detect", "-web-server", "-ip",
                "-cdn", "-tls-grab", "-follow-redirects", "-rate-limit", str(max(1, int(call.rate_limit_rps))),
                "-timeout", "10"]
        if call.options.get("ports"):
            args += ["-ports", str(call.options["ports"])]
        cp = run_process(args, timeout=call.timeout, stdin="\n".join(call.targets) + "\n")
        rows = [json.loads(line) for line in cp.stdout.splitlines() if line.strip().startswith("{")]
        return ToolOutput(self.name, cp.stdout, rows, shlex.join(args) + " < targets", "application/x-ndjson")


NUCLEI_EXCLUDED_TAGS = "intrusive,dos,fuzz,fuzzing,brute-force,bruteforce,default-login,rce,sqli,xss-stored,takeover-attempt"


def _parse_nuclei(stdout: str) -> list[dict]:
    rows = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        r = json.loads(line)
        info = r.get("info", {})
        cls = info.get("classification") or {}
        rows.append({
            "template_id": r.get("template-id"), "name": info.get("name"), "severity": info.get("severity", "info"),
            "description": info.get("description", ""), "remediation": info.get("remediation", ""),
            "reference": info.get("reference") or [], "tags": info.get("tags") or [],
            "matched_at": r.get("matched-at") or r.get("host"), "host": r.get("host"),
            "matcher_name": r.get("matcher-name"), "extracted": r.get("extracted-results") or [],
            "cve_ids": [c.upper() for c in (cls.get("cve-id") or []) if c],
            "cwe_ids": [c.upper() for c in (cls.get("cwe-id") or []) if c],
            "cvss": cls.get("cvss-score"), "type": r.get("type"),
            "request": (r.get("request") or "")[:4000], "response": (r.get("response") or "")[:4000],
            "curl": r.get("curl-command"),
        })
    return rows


class NucleiScan(Tool):
    name = "nuclei"
    description = "Template-based detection with intrusive/DoS/fuzz/brute-force templates excluded."
    action_class = ActionClass.ACTIVE_RECON
    target_kind = "url"
    binary = "nuclei"

    def execute(self, call: ToolCall) -> ToolOutput:
        args = [which("nuclei"), "-silent", "-jsonl", "-disable-update-check", "-no-interactsh",
                "-etags", NUCLEI_EXCLUDED_TAGS, "-rate-limit", str(max(1, int(call.rate_limit_rps))),
                "-severity", call.options.get("severity", "low,medium,high,critical"),
                "-timeout", "10", "-retries", "1"]
        if call.options.get("tags"):
            args += ["-tags", ",".join(call.options["tags"])]
        cp = run_process(args, timeout=call.timeout, stdin="\n".join(call.targets) + "\n")
        if cp.returncode not in (0, 1) and not cp.stdout:
            raise ToolError(f"nuclei failed: {cp.stderr.strip()[:500]}")
        return ToolOutput(self.name, cp.stdout, _parse_nuclei(cp.stdout), shlex.join(args) + " < targets",
                          "application/x-ndjson")


class NucleiValidate(Tool):
    name = "nuclei_validate"
    description = "Re-run a single nuclei template against a single target to confirm a detection (approval required)."
    action_class = ActionClass.ACTIVE_VALIDATION
    target_kind = "url"
    binary = "nuclei"

    def execute(self, call: ToolCall) -> ToolOutput:
        tid = call.options.get("template_id")
        if not tid or not all(c.isalnum() or c in "-_" for c in tid):
            raise PolicyViolation("a single valid template_id is required")
        args = [which("nuclei"), "-silent", "-jsonl", "-disable-update-check", "-no-interactsh", "-id", tid,
                "-etags", NUCLEI_EXCLUDED_TAGS, "-rate-limit", "2", "-timeout", "10"]
        cp = run_process(args, timeout=call.timeout, stdin="\n".join(call.targets) + "\n")
        return ToolOutput(self.name, cp.stdout, _parse_nuclei(cp.stdout), shlex.join(args) + " < targets",
                          "application/x-ndjson")


class TsharkAnalyze(Tool):
    name = "tshark"
    description = "Offline analysis of an uploaded packet capture (Wireshark/tshark): conversations, DNS, HTTP, TLS SNI."
    action_class = ActionClass.ANALYSIS
    target_kind = "artifact"
    binary = "tshark"

    def execute(self, call: ToolCall) -> ToolOutput:
        path = call.options["artifact_path"]
        tshark = which("tshark")
        fields = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport", "udp.dstport", "dns.qry.name",
                  "http.host", "http.request.uri", "http.request.method", "tls.handshake.extensions_server_name",
                  "http.user_agent"]
        args = [tshark, "-n", "-r", path, "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
        for f in fields:
            args += ["-e", f]
        args += ["-Y", "dns.flags.response==0 || http.request || tls.handshake.type==1 || tcp.flags.syn==1 && tcp.flags.ack==0"]
        cp = run_process(args, timeout=call.timeout)
        if cp.returncode != 0:
            raise ToolError(f"tshark failed: {cp.stderr.strip()[:500]}")
        events = []
        for line in cp.stdout.splitlines():
            cols = line.split("\t")
            cols += [""] * (len(fields) - len(cols))
            row = dict(zip(fields, cols))
            if row["frame.time_epoch"]:
                events.append(row)
        conv = run_process([tshark, "-n", "-q", "-r", path, "-z", "conv,ip"], timeout=call.timeout)
        return ToolOutput(self.name, cp.stdout + "\n\n" + conv.stdout,
                          {"events": events, "conversations": conv.stdout}, shlex.join(args))
