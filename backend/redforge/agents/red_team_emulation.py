from __future__ import annotations

from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact

# Observed-weakness category -> ATT&CK techniques an adversary would use against it.
CATEGORY_TECHNIQUES = {
    "known_vulnerability": ["T1190"],
    "web_vulnerability": ["T1190"],
    "network_exposure": ["T1133", "T1110"],
    "sensitive_exposure": ["T1552.001", "T1213"],
    "session_management": ["T1539"],
    "email_security": ["T1566.001", "T1566.002"],
    "cloud_misconfiguration": ["T1530", "T1078.004"],
    "identity": ["T1087.002", "T1069.002"],
    "tls": ["T1557"],
}
# Safe, controlled emulation procedures described at the level of *what* to test and *what to look for*.
SAFE_PROCEDURES = {
    "T1190": "Replay the validated non-destructive check from an assessor host during an agreed window; confirm WAF/IDS alerting.",
    "T1133": "Perform a single authentication attempt with a test account against the exposed service; confirm logging and alerting.",
    "T1110": "With RoE approval, perform low-volume failed logins on a dedicated test account; confirm lockout and SIEM alert.",
    "T1552.001": "Request the exposed file path once; confirm web/WAF logs capture it and an alert fires for sensitive paths.",
    "T1213": "Request exposed repository/metadata paths once; verify access logging and alerting.",
    "T1539": "Using a test account, verify cookie attributes in a browser session; no interception of real user traffic.",
    "T1566.001": "Run the approved awareness campaign (no credential capture); measure reporting rate and mail-gateway detections.",
    "T1566.002": "Run the approved awareness campaign link variant; confirm URL rewriting/sandboxing and user reporting.",
    "T1530": "List the public object listing anonymously once; confirm data-access logging (e.g. S3 server access logs) records it.",
    "T1078.004": "Review sign-in logs for the identified identities; confirm MFA enforcement events and alerting on risky sign-ins.",
    "T1087.002": "Run a standard authenticated LDAP enumeration with the audit account; confirm directory-query detections.",
    "T1069.002": "Query privileged group membership with the audit account; confirm detection of bulk group enumeration.",
    "T1557": "Confirm TLS configuration from an assessor host; no interception of third-party traffic.",
    "T1558.003": "Confirm detection coverage for TGS requests with RC4 encryption against SPN accounts (Event 4769) using a test SPN.",
    "T1558.004": "Confirm detection for AS-REQ without pre-auth (Event 4768, pre-auth type 0) using a dedicated test account.",
}


class RedTeamEmulationAgent(BaseAgent):
    name = "red_team_emulation"
    title = "Red Team Emulation Agent"
    group = "adversary"
    phase = 70
    description = "Maps authorized activity and observed weaknesses to MITRE ATT&CK and builds a controlled emulation plan."
    allowed_tools = frozenset({"mitre_attack"})
    actions = {"plan": ActionSpec("Build ATT&CK-mapped emulation plan with detection opportunities")}
    system_prompt = ("You are a purple-team lead. Given an ATT&CK-mapped plan, describe objectives and detection "
                     "expectations for each step. Do not include payloads, malware, evasion or persistence guidance.")

    def do_plan(self, ctx: AgentContext, params: dict) -> dict:
        tech_findings: dict[str, list[str]] = {}
        for f in ctx.memory.findings():
            if f.status.value in ("false_positive", "not_reproduced", "remediated"):
                continue
            for t in set((f.attack_techniques or []) + CATEGORY_TECHNIQUES.get(f.category, [])):
                tech_findings.setdefault(t, []).append(f.id)
            if f.attack_techniques != sorted(set(f.attack_techniques or []) | set(CATEGORY_TECHNIQUES.get(f.category, []))):
                ctx.memory.update_finding(f, attack_techniques=sorted(set(f.attack_techniques or []) | set(CATEGORY_TECHNIQUES.get(f.category, []))))
        tids = sorted(tech_findings)
        if not tids:
            return {"techniques": 0}
        kb = ctx.tool("mitre_attack", tids, timeout=300)
        info = kb.parsed if kb else {}
        order = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
                 "privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement",
                 "collection", "command-and-control", "exfiltration", "impact"]
        steps = []
        for tid in tids:
            meta = info.get(tid) or {}
            tactics = meta.get("tactics") or []
            step = {"technique": tid, "name": meta.get("name"), "tactics": tactics, "url": meta.get("url"),
                    "data_sources": meta.get("data_sources", []), "detection": (meta.get("detection") or "")[:800],
                    "finding_ids": tech_findings[tid], "procedure": SAFE_PROCEDURES.get(tid, "Define a controlled test with the RoE owner."),
                    "status": "planned", "attack_kb": "available" if meta else "unavailable"}
            steps.append(step)
            ctx.memory.upsert_asset("technique", tid, {k: v for k, v in step.items() if k != "status"} | {"status": "planned"},
                                    evidence_ids=[kb.evidence_id] if kb else [])
        steps.sort(key=lambda s: min((order.index(t) for t in s["tactics"] if t in order), default=99))
        ctx.memory.upsert_asset("emulation_plan", ctx.mission.id, {"steps": steps})
        ctx.reason("emulation objectives", compact([{k: s[k] for k in ("technique", "name", "tactics", "procedure")} for s in steps]))
        return {"techniques": len(steps), "attack_kb": "available" if kb else "unavailable",
                "tactics": sorted({t for s in steps for t in s["tactics"]})}
