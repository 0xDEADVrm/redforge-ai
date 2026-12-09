"""Read-only cloud configuration audits.

Each audit first verifies the credentials in use belong to the in-scope
account/subscription/project and refuses to continue otherwise.
Credentials come from the standard provider chains (env, profiles, workload
identity); use a read-only role (e.g. AWS SecurityAudit, Azure Reader, GCP Viewer).
"""
from __future__ import annotations

import json

from ..governance.policy import ActionClass
from ..governance.scope import ScopeViolation
from .base import Tool, ToolCall, ToolError, ToolOutput, ToolUnavailable, run_process, which

OPEN = ("0.0.0.0/0", "::/0", "*", "Internet", "Any")
RISKY_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 6379: "Redis",
               9200: "Elasticsearch", 27017: "MongoDB", 23: "Telnet", 445: "SMB", 5900: "VNC", 2375: "Docker API"}


def _check(rid: str, title: str, severity: str, resource: str, detail: dict, remediation: str, cis: str = "") -> dict:
    return {"check_id": rid, "title": title, "severity": severity, "resource": resource, "detail": detail,
            "remediation": remediation, "benchmark": cis}


class AWSAudit(Tool):
    name = "aws_audit"
    description = "AWS read-only audit: S3 public access, security groups, IAM MFA/keys, CloudTrail, EBS encryption."
    action_class = ActionClass.PASSIVE
    target_kind = "aws_account"

    def available(self):
        try:
            import boto3  # noqa: F401
        except ImportError:
            return False, "boto3 not installed"
        return True, "ok (credentials verified at run time)"

    def execute(self, call: ToolCall) -> ToolOutput:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

        account = call.targets[0]
        sess = boto3.Session(profile_name=call.options.get("profile")) if call.options.get("profile") else boto3.Session()
        try:
            ident = sess.client("sts").get_caller_identity()
        except (NoCredentialsError, BotoCoreError, ClientError) as exc:
            raise ToolUnavailable(f"AWS credentials unavailable: {exc}") from exc
        if ident["Account"] != account:
            raise ScopeViolation(f"credentials belong to account {ident['Account']}, not in-scope {account}")
        checks: list[dict] = []
        inventory: dict = {"caller": ident["Arn"], "regions": []}
        try:
            s3 = sess.client("s3")
            for b in s3.list_buckets().get("Buckets", []):
                name = b["Name"]
                try:
                    pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
                    fully_blocked = all(pab.values())
                except ClientError:
                    fully_blocked, pab = False, None
                try:
                    status = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]
                except ClientError:
                    status = False
                acl_public = False
                try:
                    for g in s3.get_bucket_acl(Bucket=name)["Grants"]:
                        if g["Grantee"].get("URI", "").endswith(("AllUsers", "AuthenticatedUsers")):
                            acl_public = True
                except ClientError:
                    pass
                if status or acl_public:
                    checks.append(_check("aws-s3-public", f"S3 bucket '{name}' is publicly accessible", "high",
                                         f"arn:aws:s3:::{name}", {"policy_public": status, "acl_public": acl_public},
                                         "Enable S3 Block Public Access and remove public grants/policy statements.", "CIS AWS 2.1.4"))
                elif not fully_blocked:
                    checks.append(_check("aws-s3-pab", f"S3 bucket '{name}' lacks full Block Public Access", "low",
                                         f"arn:aws:s3:::{name}", {"public_access_block": pab},
                                         "Enable all four Block Public Access settings.", "CIS AWS 2.1.4"))
            iam = sess.client("iam")
            summary = iam.get_account_summary()["SummaryMap"]
            if summary.get("AccountMFAEnabled", 0) != 1:
                checks.append(_check("aws-root-mfa", "Root account MFA not enabled", "critical", f"arn:aws:iam::{account}:root",
                                     {}, "Enable hardware MFA on the root user.", "CIS AWS 1.5"))
            if summary.get("AccountAccessKeysPresent", 0):
                checks.append(_check("aws-root-keys", "Root account has access keys", "critical", f"arn:aws:iam::{account}:root",
                                     {}, "Delete root access keys.", "CIS AWS 1.4"))
            for page in iam.get_paginator("list_users").paginate():
                for u in page["Users"]:
                    has_console = True
                    try:
                        iam.get_login_profile(UserName=u["UserName"])
                    except ClientError:
                        has_console = False
                    if has_console and not iam.list_mfa_devices(UserName=u["UserName"])["MFADevices"]:
                        checks.append(_check("aws-user-mfa", f"IAM user '{u['UserName']}' has console access without MFA",
                                             "high", u["Arn"], {}, "Require MFA for console users.", "CIS AWS 1.10"))
                    for pol in iam.list_attached_user_policies(UserName=u["UserName"])["AttachedPolicies"]:
                        if pol["PolicyArn"].endswith("/AdministratorAccess"):
                            checks.append(_check("aws-user-admin", f"IAM user '{u['UserName']}' has AdministratorAccess attached directly",
                                                 "medium", u["Arn"], {}, "Grant admin through roles with MFA, not users.", "CIS AWS 1.16"))
            regions = call.options.get("regions") or [r["RegionName"] for r in sess.client("ec2", region_name="us-east-1").describe_regions()["Regions"]]
            for region in regions:
                ec2 = sess.client("ec2", region_name=region)
                inventory["regions"].append(region)
                for sg in ec2.describe_security_groups()["SecurityGroups"]:
                    for perm in sg.get("IpPermissions", []):
                        cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])] + [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
                        if not any(c in OPEN for c in cidrs):
                            continue
                        lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
                        if perm.get("IpProtocol") == "-1":
                            lo, hi = 0, 65535
                        exposed = [f"{p}/{n}" for p, n in RISKY_PORTS.items() if lo <= p <= hi]
                        if exposed:
                            checks.append(_check("aws-sg-open", f"Security group {sg['GroupId']} exposes {', '.join(exposed)} to the internet",
                                                 "high", f"{region}/{sg['GroupId']}", {"from": lo, "to": hi, "cidrs": cidrs},
                                                 "Restrict ingress to known source ranges or use a bastion/SSM.", "CIS AWS 5.2"))
                if not ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]:
                    checks.append(_check("aws-ebs-default-enc", f"EBS default encryption disabled in {region}", "low",
                                         f"{region}/ebs", {}, "Enable EBS encryption by default.", "CIS AWS 2.2.1"))
            trails = sess.client("cloudtrail", region_name="us-east-1").describe_trails()["trailList"]
            if not any(t.get("IsMultiRegionTrail") for t in trails):
                checks.append(_check("aws-cloudtrail", "No multi-region CloudTrail trail configured", "high", f"{account}/cloudtrail",
                                     {"trails": [t["Name"] for t in trails]}, "Create a multi-region trail with log file validation.", "CIS AWS 3.1"))
        except ClientError as exc:
            raise ToolError(f"AWS API error (insufficient read permissions?): {exc}") from exc
        out = {"account": account, "inventory": inventory, "checks": checks}
        return ToolOutput(self.name, json.dumps(out, indent=2, default=str), out, "boto3 read-only API calls", "application/json")


def _cli_json(args: list[str], timeout: int):
    cp = run_process(args, timeout=timeout)
    if cp.returncode != 0:
        raise ToolError(f"{args[0]} {' '.join(args[1:3])} failed: {cp.stderr.strip()[:300]}")
    return json.loads(cp.stdout or "null")


class AzureAudit(Tool):
    name = "azure_audit"
    description = "Azure read-only audit via az CLI: storage public access/TLS, NSG internet exposure."
    action_class = ActionClass.PASSIVE
    target_kind = "azure_subscription"
    binary = "az"

    def execute(self, call: ToolCall) -> ToolOutput:
        sub = call.targets[0]
        az = which("az")
        try:
            acct = _cli_json([az, "account", "show", "--subscription", sub, "-o", "json"], 60)
        except ToolError as exc:
            raise ToolUnavailable(f"az not logged in or subscription not accessible: {exc}") from exc
        if acct.get("id") != sub:
            raise ScopeViolation(f"az resolved subscription {acct.get('id')}, not in-scope {sub}")
        checks = []
        for sa in _cli_json([az, "storage", "account", "list", "--subscription", sub, "-o", "json"], call.timeout) or []:
            if sa.get("allowBlobPublicAccess"):
                checks.append(_check("az-storage-public", f"Storage account '{sa['name']}' allows public blob access", "high",
                                     sa["id"], {}, "Set allowBlobPublicAccess=false.", "CIS Azure 3.7"))
            if sa.get("minimumTlsVersion") not in ("TLS1_2", "TLS1_3"):
                checks.append(_check("az-storage-tls", f"Storage account '{sa['name']}' permits TLS < 1.2", "medium",
                                     sa["id"], {"minimumTlsVersion": sa.get("minimumTlsVersion")}, "Set minimum TLS 1.2.", "CIS Azure 3.15"))
            if not sa.get("enableHttpsTrafficOnly", True):
                checks.append(_check("az-storage-http", f"Storage account '{sa['name']}' allows HTTP", "medium",
                                     sa["id"], {}, "Enable secure transfer required.", "CIS Azure 3.1"))
        for nsg in _cli_json([az, "network", "nsg", "list", "--subscription", sub, "-o", "json"], call.timeout) or []:
            for rule in nsg.get("securityRules", []):
                if rule.get("direction") != "Inbound" or rule.get("access") != "Allow":
                    continue
                srcs = [rule.get("sourceAddressPrefix")] + (rule.get("sourceAddressPrefixes") or [])
                if not any(s in OPEN for s in srcs if s):
                    continue
                ports = [rule.get("destinationPortRange")] + (rule.get("destinationPortRanges") or [])
                exposed = []
                for pr in [p for p in ports if p]:
                    lo, hi = (0, 65535) if pr == "*" else (tuple(int(x) for x in pr.split("-")) if "-" in pr else (int(pr), int(pr)))
                    exposed += [f"{p}/{n}" for p, n in RISKY_PORTS.items() if lo <= p <= hi]
                if exposed:
                    checks.append(_check("az-nsg-open", f"NSG '{nsg['name']}' rule '{rule['name']}' exposes {', '.join(sorted(set(exposed)))}",
                                         "high", nsg["id"], {"rule": rule.get("name")}, "Restrict source prefixes.", "CIS Azure 6.1"))
        out = {"subscription": sub, "checks": checks}
        return ToolOutput(self.name, json.dumps(out, indent=2), out, "az read-only CLI", "application/json")


class GCPAudit(Tool):
    name = "gcp_audit"
    description = "GCP read-only audit via gcloud: public buckets, firewall exposure, primitive IAM roles."
    action_class = ActionClass.PASSIVE
    target_kind = "gcp_project"
    binary = "gcloud"

    def execute(self, call: ToolCall) -> ToolOutput:
        project = call.targets[0]
        g = which("gcloud")
        try:
            proj = _cli_json([g, "projects", "describe", project, "--format=json"], 60)
        except ToolError as exc:
            raise ToolUnavailable(f"gcloud not authenticated or project not accessible: {exc}") from exc
        if proj.get("projectId") != project:
            raise ScopeViolation(f"gcloud resolved {proj.get('projectId')}, not in-scope {project}")
        checks = []
        for fw in _cli_json([g, "compute", "firewall-rules", "list", f"--project={project}", "--format=json"], call.timeout) or []:
            if fw.get("direction") != "INGRESS" or fw.get("disabled") or not any(s in OPEN for s in fw.get("sourceRanges", [])):
                continue
            exposed = []
            for a in fw.get("allowed", []):
                for pr in a.get("ports") or ["0-65535"]:
                    lo, hi = (tuple(int(x) for x in pr.split("-")) if "-" in pr else (int(pr), int(pr)))
                    exposed += [f"{p}/{n}" for p, n in RISKY_PORTS.items() if lo <= p <= hi]
            if exposed:
                checks.append(_check("gcp-fw-open", f"Firewall '{fw['name']}' exposes {', '.join(sorted(set(exposed)))} to 0.0.0.0/0",
                                     "high", fw.get("selfLink", fw["name"]), {}, "Restrict sourceRanges.", "CIS GCP 3.6/3.7"))
        policy = _cli_json([g, "projects", "get-iam-policy", project, "--format=json"], 60) or {}
        for b in policy.get("bindings", []):
            if b["role"] in ("roles/owner", "roles/editor"):
                users = [m for m in b.get("members", []) if m.startswith(("user:", "serviceAccount:"))]
                if b["role"] == "roles/editor" and any(m.startswith("serviceAccount:") for m in users):
                    checks.append(_check("gcp-primitive-sa", "Service account(s) hold primitive Editor role", "medium",
                                         project, {"members": users}, "Replace primitive roles with predefined least-privilege roles.", "CIS GCP 1.5"))
            if any(m in ("allUsers", "allAuthenticatedUsers") for m in b.get("members", [])):
                checks.append(_check("gcp-iam-public", f"Project IAM grants {b['role']} to allUsers/allAuthenticatedUsers", "critical",
                                     project, {}, "Remove public principals from project IAM.", "CIS GCP 1.x"))
        try:
            buckets = _cli_json([g, "storage", "buckets", "list", f"--project={project}", "--format=json"], call.timeout) or []
        except ToolError:
            buckets = []
        for bk in buckets:
            name = bk.get("name")
            try:
                pol = _cli_json([g, "storage", "buckets", "get-iam-policy", f"gs://{name}", "--format=json"], 60) or {}
            except ToolError:
                continue
            pub = [b["role"] for b in pol.get("bindings", []) if any(m in ("allUsers", "allAuthenticatedUsers") for m in b.get("members", []))]
            if pub:
                checks.append(_check("gcp-bucket-public", f"Bucket '{name}' is public ({', '.join(pub)})", "high",
                                     f"gs://{name}", {}, "Remove allUsers/allAuthenticatedUsers; enable public access prevention.", "CIS GCP 5.1"))
        out = {"project": project, "checks": checks}
        return ToolOutput(self.name, json.dumps(out, indent=2), out, "gcloud read-only CLI", "application/json")
