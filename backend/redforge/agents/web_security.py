from __future__ import annotations

from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact
from ..governance.policy import capability_enabled

HEADER_RULES = {
    "strict-transport-security": ("Missing HTTP Strict-Transport-Security", "medium", "A02:2021-Cryptographic Failures", "CWE-319",
                                  "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.", True),
    "content-security-policy": ("Missing Content-Security-Policy", "low", "A05:2021-Security Misconfiguration", "CWE-693",
                                "Define a restrictive Content-Security-Policy.", False),
    "x-frame-options": ("Missing clickjacking protection", "low", "A05:2021-Security Misconfiguration", "CWE-1021",
                        "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.", False),
    "x-content-type-options": ("Missing X-Content-Type-Options", "info", "A05:2021-Security Misconfiguration", "CWE-693",
                               "Set X-Content-Type-Options: nosniff.", False),
}
SESSION_HINTS = ("sess", "sid", "auth", "token", "jwt", "login", "connect.sid", "phpsessid", "jsessionid", "asp.net_sessionid")


class WebSecurityAgent(BaseAgent):
    name = "web_security"
    title = "Web Security Agent"
    group = "vuln"
    phase = 40
    description = "Evaluates OWASP Top 10 risks: transport security, session cookies, misconfiguration; ZAP/Burp when authorized."
    allowed_tools = frozenset({"zap_baseline", "zap_active", "burp"})
    actions = {
        "assess": ActionSpec("OWASP-oriented analysis of web configuration + ZAP passive scan"),
        "active_scan": ActionSpec("ZAP active scan / Burp audit of approved URLs", requires_approval=True),
    }
    system_prompt = ("You are an application security tester mapping observations to the OWASP Top 10 (2021). "
                     "Explain which observed weaknesses compound each other. Use only provided observations.")

    def do_assess(self, ctx: AgentContext, params: dict) -> dict:
        mem = ctx.memory
        count = 0
        urls = [a for a in mem.assets("url") if a.attributes.get("reachable")]
        for a in urls:
            attrs = a.attributes
            final = attrs.get("final_url") or a.identifier
            https = final.startswith("https://")
            ev = a.evidence_ids[-1:]
            for h in attrs.get("missing_security_headers", []):
                rule = HEADER_RULES.get(h)
                if not rule or (rule[5] and not https):
                    continue
                title, sev, owasp, cwe, fix, _ = rule
                f = mem.record_finding(title=f"{title} ({final})", category="web_misconfiguration", severity=sev,
                                       confidence=0.95, target=final, asset_id=a.id, tool="web_probe", cwe_ids=[cwe],
                                       description=f"Response from {final} lacks the {h} header. OWASP: {owasp}.",
                                       remediation=fix, references=["https://owasp.org/www-project-secure-headers/"],
                                       evidence_ids=ev, dedupe_key=f"hdr-{h}")
                if not f.validation:
                    mem.update_finding(f, validation={"recipe": {"tool": "http_validate", "target": final,
                                                                 "check": {"type": "header_absent", "header": h}}})
                count += 1
            if not https and attrs.get("status") and not any(u.startswith("https://") for u in attrs.get("redirect_chain", [])):
                mem.record_finding(title=f"Application served over cleartext HTTP without HTTPS redirect ({a.identifier})",
                                   category="web_misconfiguration", severity="medium", confidence=0.9, target=a.identifier,
                                   asset_id=a.id, tool="web_probe", cwe_ids=["CWE-319"], attack_techniques=["T1557"],
                                   description="OWASP A02:2021. Traffic, including credentials and session tokens, is unencrypted.",
                                   remediation="Serve exclusively over HTTPS and redirect HTTP to HTTPS.", evidence_ids=ev,
                                   dedupe_key="cleartext-http")
                count += 1
            for ck in attrs.get("cookies", []):
                if not any(h in ck["name"].lower() for h in SESSION_HINTS):
                    continue
                missing = [flag for flag, ok in (("Secure", ck["secure"] or not https), ("HttpOnly", ck["httponly"])) if not ok]
                if (ck.get("samesite") or "").lower() not in ("lax", "strict"):
                    missing.append("SameSite")
                if missing:
                    f = mem.record_finding(title=f"Session cookie '{ck['name']}' missing {', '.join(missing)}",
                                           category="session_management", severity="medium" if "Secure" in missing or "HttpOnly" in missing else "low",
                                           confidence=0.9, target=final, asset_id=a.id, tool="web_probe",
                                           cwe_ids=["CWE-614" if "Secure" in missing else "CWE-1004"], attack_techniques=["T1539"],
                                           description="OWASP A07:2021 Identification and Authentication Failures.",
                                           remediation="Set Secure, HttpOnly and SameSite=Lax/Strict on session cookies.",
                                           evidence_ids=ev, dedupe_key=f"cookie-{ck['name']}")
                    flag = "secure" if "Secure" in missing else ("httponly" if "HttpOnly" in missing else None)
                    if flag and not f.validation:
                        mem.update_finding(f, validation={"recipe": {"tool": "http_validate", "target": final,
                                                                     "check": {"type": "cookie_flag_missing", "cookie": ck["name"], "flag": flag}}})
                    count += 1
            server = attrs.get("headers", {}).get("server", "")
            powered = attrs.get("headers", {}).get("x-powered-by", "")
            if any(ch.isdigit() for ch in server + powered):
                mem.record_finding(title=f"Version disclosure in HTTP headers ({final})", category="information_disclosure",
                                   severity="info", confidence=0.95, target=final, asset_id=a.id, tool="web_probe",
                                   cwe_ids=["CWE-200"], description=f"Server: {server!r} X-Powered-By: {powered!r}",
                                   remediation="Suppress version details in Server/X-Powered-By headers.", evidence_ids=ev,
                                   dedupe_key="version-headers")
                count += 1

        for t in mem.assets("tls_endpoint"):
            attrs = t.attributes
            ev = t.evidence_ids[-1:]
            if attrs.get("chain_valid") is False:
                mem.record_finding(title=f"Untrusted TLS certificate on {t.identifier}", category="tls", severity="medium",
                                   confidence=0.95, target=t.identifier, tool="tls_inspect", cwe_ids=["CWE-295"],
                                   attack_techniques=["T1557"], description=f"Verification error: {attrs.get('verify_error')}",
                                   remediation="Deploy a certificate from a trusted CA matching the hostname.", evidence_ids=ev,
                                   dedupe_key="tls-untrusted")
                count += 1
            days = attrs.get("days_until_expiry")
            if isinstance(days, int) and days < 30:
                mem.record_finding(title=f"TLS certificate {'expired' if days < 0 else 'expiring within 30 days'} on {t.identifier}",
                                   category="tls", severity="high" if days < 0 else "low", confidence=0.99,
                                   target=t.identifier, tool="tls_inspect", cwe_ids=["CWE-298"], evidence_ids=ev,
                                   description=f"Certificate notAfter: {attrs.get('certificate', {}).get('not_after')}",
                                   remediation="Renew the certificate and automate renewal.", dedupe_key="tls-expiry")
                count += 1
            legacy = [v for v in ("TLSv1", "TLSv1_1") if attrs.get("protocols", {}).get(v) == "accepted"]
            if legacy:
                mem.record_finding(title=f"Deprecated TLS protocol(s) {', '.join(legacy)} accepted on {t.identifier}",
                                   category="tls", severity="medium", confidence=0.95, target=t.identifier, tool="tls_inspect",
                                   cwe_ids=["CWE-327"], evidence_ids=ev, dedupe_key="tls-legacy",
                                   description="OWASP A02:2021. TLS 1.0/1.1 are deprecated (RFC 8996).",
                                   remediation="Disable TLS 1.0 and 1.1; support TLS 1.2+ only.")
                count += 1

        zap_alerts = 0
        targets = sorted({(a.attributes.get("final_url") or a.identifier) for a in urls})
        targets = [t for t in targets if ctx.guard.check(t).allowed][: int(params.get("max_zap_targets", 10))]
        if targets:
            z = ctx.tool("zap_baseline", targets, timeout=1800)
            if z:
                for url, data in z.parsed.items():
                    for al in data["alerts"]:
                        if not ctx.guard.check(al["url"]).allowed:
                            continue
                        zap_alerts += 1
                        mem.record_finding(title=al["name"], category="web_vulnerability", severity=al["risk"],
                                           confidence={"3": 0.9, "2": 0.7, "1": 0.5}.get(str(al.get("confidence")), 0.6),
                                           target=al["url"], tool="zap", cwe_ids=[f"CWE-{al['cwe']}"] if al.get("cwe") not in (None, "-1", "0") else [],
                                           description=al["description"] + (f"\n\nEvidence: {al['evidence']}" if al["evidence"] else ""),
                                           remediation=al["solution"], references=[r for r in al["reference"].split("\n") if r][:5],
                                           evidence_ids=[z.evidence_id], dedupe_key=f"zap-{al['plugin_id']}-{al.get('param')}")
                if capability_enabled(ctx.engagement, "web_active_scan") and params.get("request_active_scan", True):
                    ctx.request_task(self.name, "active_scan", {"urls": targets[:5]},
                                     "ZAP is available and engagement permits active validation; active scan needs human approval.",
                                     priority=40)
        obs = [{"title": f.title, "sev": f.severity.value} for f in mem.findings() if f.source_agent == self.name][:60]
        if obs:
            ctx.reason("OWASP risk synthesis", compact(obs))
        return {"applications": len(urls), "findings_recorded": count, "zap_alerts": zap_alerts}

    def do_active_scan(self, ctx: AgentContext, params: dict) -> dict:
        urls = params.get("urls", [])
        total = 0
        z = ctx.tool("zap_active", urls, timeout=int(params.get("timeout", 7200)), scan_policy=params.get("scan_policy"))
        if z:
            for url, data in z.parsed.items():
                for al in data["alerts"]:
                    if not ctx.guard.check(al["url"]).allowed:
                        continue
                    total += 1
                    ctx.memory.record_finding(title=al["name"], category="web_vulnerability", severity=al["risk"],
                                              confidence=0.8, target=al["url"], tool="zap_active",
                                              description=al["description"], remediation=al["solution"],
                                              evidence_ids=[z.evidence_id], dedupe_key=f"zap-{al['plugin_id']}-{al.get('param')}")
        b = ctx.tool("burp", urls, timeout=int(params.get("timeout", 7200)))
        if b:
            for i in b.parsed["issues"]:
                total += 1
                ctx.memory.record_finding(title=i["name"], category="web_vulnerability",
                                          severity=i["severity"] if i["severity"] in ("info", "low", "medium", "high") else "info",
                                          confidence={"certain": 0.95, "firm": 0.8, "tentative": 0.5}.get(i.get("confidence"), 0.6),
                                          target=f"{i['origin']}{i['path']}", tool="burp", description=i["description"],
                                          remediation=i["remediation"], evidence_ids=[b.evidence_id],
                                          dedupe_key=f"burp-{i['type_index']}-{i['path']}")
        return {"alerts": total}
