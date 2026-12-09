"""Passive OSINT: DNS records, email security posture, Certificate Transparency."""
from __future__ import annotations

import json

import httpx

from ..governance.policy import ActionClass
from .base import Tool, ToolCall, ToolError, ToolOutput, ToolUnavailable


class DNSRecon(Tool):
    name = "dns"
    description = "Resolves A/AAAA/CNAME/MX/NS/TXT/CAA, SPF and DMARC via recursive resolvers (no zone transfers)."
    action_class = ActionClass.PASSIVE
    target_kind = "domain"

    def available(self) -> tuple[bool, str]:
        try:
            import dns.resolver  # noqa: F401
            return True, "ok"
        except ImportError:
            return False, "dnspython not installed"

    def execute(self, call: ToolCall) -> ToolOutput:
        import dns.exception
        import dns.resolver

        res = dns.resolver.Resolver()
        res.lifetime = 8
        out = {}
        for domain in call.targets:
            rec: dict = {}
            for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA"):
                try:
                    rec[rtype] = sorted(r.to_text().strip('"') for r in res.resolve(domain, rtype))
                except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
                    rec[rtype] = []
                except dns.exception.Timeout:
                    rec[rtype] = None
            if call.options.get("mail", True):
                try:
                    rec["DMARC"] = [r.to_text().strip('"') for r in res.resolve(f"_dmarc.{domain}", "TXT")]
                except Exception:
                    rec["DMARC"] = []
                rec["SPF"] = [t for t in rec.get("TXT") or [] if t.lower().startswith("v=spf1")]
            out[domain] = rec
        return ToolOutput(self.name, json.dumps(out, indent=2), out, f"dns resolve {' '.join(call.targets)}",
                          "application/json")


class CertTransparency(Tool):
    name = "crtsh"
    description = "Certificate Transparency log search (crt.sh) for subdomains of an in-scope domain."
    action_class = ActionClass.PASSIVE
    target_kind = "domain"

    def execute(self, call: ToolCall) -> ToolOutput:
        names: dict[str, set[str]] = {}
        raws = []
        for domain in call.targets:
            try:
                r = httpx.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=60,
                              headers={"User-Agent": "REDFORGE-AI"})
            except httpx.HTTPError as exc:
                raise ToolUnavailable(f"crt.sh unreachable: {exc}") from exc
            if r.status_code != 200:
                raise ToolError(f"crt.sh returned HTTP {r.status_code}")
            raws.append(r.text)
            found = set()
            for row in r.json():
                for n in str(row.get("name_value", "")).splitlines():
                    n = n.strip().lower().lstrip("*.")
                    if n == domain or n.endswith("." + domain):
                        found.add(n)
            names[domain] = found
        parsed = {d: sorted(v) for d, v in names.items()}
        return ToolOutput(self.name, "\n".join(raws), parsed, "GET https://crt.sh/?q=%.<domain>&output=json",
                          "application/json")
