"""Active Directory configuration audit over LDAP (read-only search operations only).

Identifies misconfigurations and privilege exposure. It does NOT request
Kerberos tickets, crack hashes, or read secrets (LAPS/gMSA passwords).
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from ..config import get_settings
from ..governance.policy import ActionClass
from .base import Tool, ToolCall, ToolOutput, ToolUnavailable

UAC_ACCOUNTDISABLE = 0x0002
UAC_PASSWD_NOTREQD = 0x0020
UAC_DONT_EXPIRE = 0x10000
UAC_TRUSTED_FOR_DELEGATION = 0x80000
UAC_DONT_REQ_PREAUTH = 0x400000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000

PRIV_GROUPS = ["Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators",
               "Backup Operators", "Server Operators", "Print Operators", "DnsAdmins", "Group Policy Creator Owners"]


def _filetime(v) -> datetime | None:
    if isinstance(v, datetime):
        return v if v.year > 1601 else None
    try:
        iv = int(v)
    except (TypeError, ValueError):
        return None
    if iv <= 0:
        return None
    return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=iv / 10)


class LDAPAudit(Tool):
    name = "ldap_ad"
    description = "Read-only LDAP audit of AD: privileged membership, delegation, pre-auth, SPNs, stale/never-expiring accounts, domain policy."
    action_class = ActionClass.ACTIVE_RECON
    target_kind = "ad_domain"

    def available(self):
        try:
            import ldap3  # noqa: F401
        except ImportError:
            return False, "ldap3 not installed"
        return True, "ok (bind credentials verified at run time)"

    def execute(self, call: ToolCall) -> ToolOutput:
        from ldap3 import ALL, NTLM, SIMPLE, SUBTREE, Connection, Server
        from ldap3.core.exceptions import LDAPException

        domain = call.targets[0]
        o = call.options
        server_host = o["server"]  # validated in-scope by the agent before calling
        bind_dn = o.get("bind_user")
        password = get_settings().ldap_bind_password
        if not bind_dn or not password:
            raise ToolUnavailable("LDAP bind user (task option) and REDFORGE_LDAP_BIND_PASSWORD secret are required")
        base_dn = ",".join(f"DC={p}" for p in domain.split("."))
        try:
            server = Server(server_host, use_ssl=o.get("use_ssl", True), get_info=ALL, connect_timeout=10)
            conn = Connection(server, user=bind_dn, password=password,
                              authentication=NTLM if "\\" in bind_dn else SIMPLE, auto_bind=True, read_only=True,
                              receive_timeout=60)
        except LDAPException as exc:
            raise ToolUnavailable(f"LDAP bind to {server_host} failed: {exc}") from exc

        def search(flt: str, attrs: list[str], base: str | None = None) -> list[dict]:
            entries = conn.extend.standard.paged_search(base or base_dn, flt, SUBTREE, attributes=attrs, paged_size=500,
                                                        generator=False)
            return [{"dn": e["dn"], **{k: (v if not isinstance(v, bytes) else v.hex()) for k, v in e["attributes"].items()}}
                    for e in entries if e.get("type") == "searchResEntry"]

        now = datetime.now(timezone.utc)
        users_attrs = ["sAMAccountName", "userAccountControl", "servicePrincipalName", "adminCount", "pwdLastSet",
                       "lastLogonTimestamp", "memberOf", "msDS-AllowedToDelegateTo", "description"]
        users = search("(&(objectCategory=person)(objectClass=user))", users_attrs)
        computers = search("(objectCategory=computer)", ["dNSHostName", "userAccountControl", "operatingSystem",
                                                          "msDS-AllowedToDelegateTo", "lastLogonTimestamp"])
        groups = {}
        for g in PRIV_GROUPS:
            res = search(f"(&(objectCategory=group)(cn={g}))", ["member", "cn"])
            if res:
                # Transitive membership via LDAP_MATCHING_RULE_IN_CHAIN
                members = search(f"(memberOf:1.2.840.113556.1.4.1941:={res[0]['dn']})", ["sAMAccountName", "objectClass"])
                groups[g] = [m.get("sAMAccountName") for m in members]
        dom = search("(objectClass=domain)", ["minPwdLength", "lockoutThreshold", "pwdHistoryLength", "maxPwdAge",
                                               "ms-DS-MachineAccountQuota"], base=base_dn)
        conn.unbind()

        checks = []

        def uac(e):
            v = e.get("userAccountControl")
            return int(v) if isinstance(v, (int, str)) and str(v).isdigit() else 0

        enabled_users = [u for u in users if not uac(u) & UAC_ACCOUNTDISABLE]
        asrep = [u["sAMAccountName"] for u in enabled_users if uac(u) & UAC_DONT_REQ_PREAUTH]
        if asrep:
            checks.append({"check_id": "ad-asrep", "title": "Accounts without Kerberos pre-authentication",
                           "severity": "high", "objects": asrep, "technique": "T1558.004",
                           "remediation": "Enable Kerberos pre-authentication for all accounts."})
        spn_users = [u for u in enabled_users if u.get("servicePrincipalName") and u.get("sAMAccountName") != "krbtgt"]
        if spn_users:
            priv = [u["sAMAccountName"] for u in spn_users if str(u.get("adminCount")) == "1"]
            checks.append({"check_id": "ad-spn-users", "title": "User accounts with SPNs (Kerberoastable)",
                           "severity": "high" if priv else "medium", "objects": [u["sAMAccountName"] for u in spn_users],
                           "privileged_objects": priv, "technique": "T1558.003",
                           "remediation": "Use gMSAs for services; enforce 25+ char passwords and AES-only on service accounts."})
        unconstrained = [c.get("dNSHostName") for c in computers if uac(c) & UAC_TRUSTED_FOR_DELEGATION
                         and not (uac(c) & 0x2000)]  # exclude DCs (SERVER_TRUST_ACCOUNT)
        if unconstrained:
            checks.append({"check_id": "ad-unconstrained", "title": "Non-DC computers trusted for unconstrained delegation",
                           "severity": "high", "objects": unconstrained, "technique": "T1558",
                           "remediation": "Remove unconstrained delegation; use resource-based constrained delegation."})
        proto_tx = [e.get("sAMAccountName") or e.get("dNSHostName") for e in users + computers
                    if uac(e) & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION]
        if proto_tx:
            checks.append({"check_id": "ad-protocol-transition", "title": "Accounts with constrained delegation + protocol transition",
                           "severity": "medium", "objects": proto_tx, "technique": "T1134",
                           "remediation": "Review msDS-AllowedToDelegateTo targets; remove protocol transition where unneeded."})
        no_pwd = [u["sAMAccountName"] for u in enabled_users if uac(u) & UAC_PASSWD_NOTREQD]
        if no_pwd:
            checks.append({"check_id": "ad-passwd-notreqd", "title": "Accounts with PASSWD_NOTREQD flag",
                           "severity": "medium", "objects": no_pwd, "remediation": "Clear PASSWD_NOTREQD."})
        never_exp_priv = [u["sAMAccountName"] for u in enabled_users if uac(u) & UAC_DONT_EXPIRE and str(u.get("adminCount")) == "1"]
        if never_exp_priv:
            checks.append({"check_id": "ad-priv-noexpire", "title": "Privileged accounts with non-expiring passwords",
                           "severity": "medium", "objects": never_exp_priv,
                           "remediation": "Rotate privileged passwords; adopt tiered admin and PAM."})
        stale = []
        for u in enabled_users:
            ll = _filetime(u.get("lastLogonTimestamp"))
            if ll and (now - ll).days > 90:
                stale.append(u["sAMAccountName"])
        if stale:
            checks.append({"check_id": "ad-stale", "title": "Enabled accounts inactive > 90 days", "severity": "low",
                           "objects": stale[:500], "count": len(stale), "remediation": "Disable or remove stale accounts."})
        pwd_in_desc = [u["sAMAccountName"] for u in users if "pass" in str(u.get("description") or "").lower()
                       or "pwd" in str(u.get("description") or "").lower()]
        if pwd_in_desc:
            checks.append({"check_id": "ad-desc-password", "title": "Account descriptions referencing passwords",
                           "severity": "high", "objects": pwd_in_desc, "technique": "T1552",
                           "remediation": "Remove credentials from directory attributes and rotate them."})
        da = groups.get("Domain Admins", [])
        if len(da) > 5:
            checks.append({"check_id": "ad-da-count", "title": f"Domain Admins has {len(da)} transitive members",
                           "severity": "medium", "objects": da, "remediation": "Reduce standing privileged membership."})
        if dom:
            d = dom[0]
            if int(d.get("minPwdLength") or 0) < 12:
                checks.append({"check_id": "ad-pwd-length", "title": f"Domain minimum password length is {d.get('minPwdLength')}",
                               "severity": "medium", "objects": [domain], "remediation": "Set minimum length >= 14 or use FGPP."})
            if int(d.get("lockoutThreshold") or 0) == 0:
                checks.append({"check_id": "ad-no-lockout", "title": "No account lockout threshold", "severity": "medium",
                               "objects": [domain], "technique": "T1110", "remediation": "Configure lockout or smart lockout."})
            if int(d.get("ms-DS-MachineAccountQuota") or 0) > 0:
                checks.append({"check_id": "ad-maq", "title": f"ms-DS-MachineAccountQuota = {d.get('ms-DS-MachineAccountQuota')}",
                               "severity": "low", "objects": [domain],
                               "remediation": "Set MachineAccountQuota to 0 and delegate computer joins."})
        out = {"domain": domain, "server": server_host, "counts": {"users": len(users), "computers": len(computers)},
               "privileged_groups": groups, "checks": checks}
        return ToolOutput(self.name, json.dumps(out, indent=2, default=str), out, f"LDAP search {base_dn} @ {server_host}",
                          "application/json")
