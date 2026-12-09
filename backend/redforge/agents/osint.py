from __future__ import annotations

from ..models import AssetKind
from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact


class OSINTAgent(BaseAgent):
    name = "osint"
    title = "OSINT Intelligence Agent"
    group = "recon"
    phase = 10
    description = "Collects public intelligence: DNS, certificate transparency, subdomains, mail security posture."
    allowed_tools = frozenset({"dns", "crtsh", "subfinder"})
    actions = {"enumerate": ActionSpec("Passive enumeration of in-scope domains")}
    system_prompt = ("You are an OSINT analyst on an authorized red team. Given structured public-footprint data, "
                     "summarise exposure themes and what an attacker would prioritise. Only reference data provided; "
                     "do not invent hosts or facts. Be concise.")

    def do_enumerate(self, ctx: AgentContext, params: dict) -> dict:
        g = ctx.guard
        roots = sorted({e.value.lstrip("*.").lower() for e in g.entries(AssetKind.domain, AssetKind.wildcard_domain)})
        mail_domains = sorted({e.value.lower() for e in g.entries(AssetKind.email_domain)})
        discovered: set[str] = set()
        out_of_scope: set[str] = set()

        if roots:
            for tool in ("crtsh", "subfinder"):
                res = ctx.tool(tool, roots, timeout=300)
                if res is None:
                    continue
                if tool == "crtsh":
                    names = {n for v in res.parsed.values() for n in v}
                else:
                    names = {r.get("host", "").lower() for r in res.parsed if r.get("host")}
                for n in names:
                    (discovered if g.check(n).allowed else out_of_scope).add(n)
            discovered |= {r for r in roots if g.check(r).allowed}

        # Resolve everything in scope (passive: recursive resolvers only).
        names = sorted(discovered)[: int(params.get("max_hosts", 300))]
        resolved = {}
        if names:
            for i in range(0, len(names), 50):
                res = ctx.tool("dns", names[i:i + 50], mail=False, timeout=300)
                if res:
                    resolved.update(res.parsed)
        for n in names:
            rec = resolved.get(n, {})
            ctx.memory.upsert_asset("domain", n, {"dns": rec, "resolves": bool(rec.get("A") or rec.get("AAAA") or rec.get("CNAME"))},
                                    criticality=g.criticality(n), evidence_ids=ctx.evidence_ids[-1:])
        for n in sorted(out_of_scope)[:500]:
            # Recorded for situational awareness only. Out-of-scope names are never acted upon.
            ctx.memory.upsert_asset("out_of_scope_name", n, {"note": "discovered via public sources; not authorized"})

        mail_targets = sorted(set(mail_domains) | set(roots))
        mail = ctx.tool("dns", mail_targets, mail=True) if mail_targets else None
        mail_findings = 0
        if mail:
            ev = [mail.evidence_id]
            for d, rec in mail.parsed.items():
                ctx.memory.upsert_asset("mail_domain", d, {"spf": rec.get("SPF"), "dmarc": rec.get("DMARC"), "mx": rec.get("MX")},
                                        evidence_ids=ev)
                if not rec.get("MX") and d not in mail_domains:
                    continue  # non-mail domain: only flag spoofing if explicitly listed as email domain
                dmarc = " ".join(rec.get("DMARC") or []).lower()
                spf = rec.get("SPF") or []
                if not dmarc:
                    ctx.memory.record_finding(title=f"No DMARC record for {d}", category="email_security", severity="medium",
                                              confidence=0.9, target=d, tool="dns", attack_techniques=["T1566", "T1656"],
                                              description="Without DMARC, receivers cannot reject mail spoofing this domain.",
                                              remediation="Publish a DMARC record, progressing to p=quarantine/reject.",
                                              evidence_ids=ev, dedupe_key="dmarc-missing",
                                              references=["https://www.rfc-editor.org/rfc/rfc7489"])
                    mail_findings += 1
                elif "p=none" in dmarc.replace(" ", ""):
                    ctx.memory.record_finding(title=f"DMARC policy is monitor-only (p=none) for {d}", category="email_security",
                                              severity="low", confidence=0.9, target=d, tool="dns",
                                              attack_techniques=["T1566"], evidence_ids=ev, dedupe_key="dmarc-none",
                                              description="p=none does not instruct receivers to block spoofed mail.",
                                              remediation="Move DMARC to p=quarantine then p=reject after monitoring.")
                    mail_findings += 1
                if not spf:
                    ctx.memory.record_finding(title=f"No SPF record for {d}", category="email_security", severity="medium",
                                              confidence=0.9, target=d, tool="dns", attack_techniques=["T1566"],
                                              evidence_ids=ev, dedupe_key="spf-missing",
                                              description="No SPF policy published.", remediation="Publish an SPF record ending in -all.")
                    mail_findings += 1
                elif any(s.strip().endswith("+all") for s in spf):
                    ctx.memory.record_finding(title=f"SPF permits any sender (+all) for {d}", category="email_security",
                                              severity="high", confidence=0.95, target=d, tool="dns", attack_techniques=["T1566"],
                                              evidence_ids=ev, dedupe_key="spf-plusall",
                                              description="'+all' authorizes every host on the internet to send as this domain.",
                                              remediation="Replace +all with -all (or ~all during transition).")
                    mail_findings += 1

        if names:
            ctx.reason("footprint assessment", "In-scope names and DNS records:\n" + compact(
                {n: resolved.get(n, {}) for n in names[:80]}) + f"\n\n{len(out_of_scope)} related names are out of scope.")
        return {"in_scope_names": len(names), "out_of_scope_names": len(out_of_scope), "mail_findings": mail_findings}
