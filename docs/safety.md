# Safety controls

These controls are enforced in code on every tool call. Nothing an LLM produces is ever used as authorisation, a
scope decision or a finding.

| Requirement | Enforcement |
|---|---|
| Explicit authorisation per assessment | An engagement needs a rules-of-engagement reference, an authorised contact and a time window, and an approver other than its creator must approve it (`engagements.py` decision). `ScopeGuard.assert_authorized` runs before every tool call and checks status and window. |
| Scope validation before execution | `ScopeGuard.check` validates each target against the allowlist. Exclusions win, CIDR containment is version-aware, wildcards match subdomains only. A target out of scope raises `ScopeViolation` (not retried, audited). Tool outputs are filtered back through scope before they reach memory. |
| Allowlisted assets only | Scope entries are explicit. Over-broad entries (`0.0.0.0/0`, `*.com`, networks larger than /16 for IPv4 or /48 for IPv6) are rejected at input. Cloud tools check the live account or project ID against scope (e.g. AWS STS `get-caller-identity`). |
| Read-only recon by default | `allow_active_recon` and `allow_active_validation` are both false by default. Passive tools (DNS, CT, intel feeds) are the only ones permitted unless the engagement opts in. `engagement_permits(action_class)` is checked per call. |
| Human approval before active validation | `ACTIVE_VALIDATION` tools need an approved `Approval` whose target list covers the call's targets. Approvals are bound to the task and to exact targets. The mission's creator can't approve its own validation (admins excepted). |
| No destructive exploitation | There is no destructive action class. nmap runs `-sT -sV` with a safe NSE allowlist, nuclei excludes `intrusive,dos,fuzz,…` tags, validation checks are read-only HTTP assertions or a single non-intrusive template, and `assert_safe_arguments` rejects dangerous flags. |
| No persistence, stealth or lateral movement | No such tools exist. Red team emulation produces plans and tracking only; it never executes procedures. |
| No credential theft or real phishing | Campaigns are awareness drafts. The landing page is static education with no forms and nothing that captures input. The platform sends no email, and recipient lists must be in scoped email domains. |
| Rate limits and timeouts | A token-bucket limiter per engagement (`rate_limit_rps`). Every external process runs with a timeout and its process group is killed when the timeout expires. |
| Immutable audit trail | Each `audit_log` row holds the hash of the previous row. Database triggers reject UPDATE and DELETE on PostgreSQL and SQLite. Check the chain with `GET /api/audit/verify` or `redforge.cli verify-audit`. |
| Evidence integrity | Evidence is content-addressed by SHA-256, stored write-once with mode 0440, and re-hashed on every read. A mismatch is reported, never served silently. |
| Secrets management | Secrets come from `*_FILE` variables (Docker secrets) or the environment, never from the database or the UI. Production refuses to start without a JWT secret. Sensitive response bodies (e.g. `.env`) are recorded as present without storing their contents. |
| Tool permissions and isolation | Each agent has its own tool allowlist and its own LLM route. Containers run as a non-root user, and the API image needs no extra capabilities (`-sT`, so no raw sockets). |
| No fabricated results | A missing binary, service or credential makes the tool return `None`. The agent then reports `integration_unavailable`, the task is marked `partial`, and the report lists it under "Unavailable integrations". |

## Per-engagement capabilities

Inside the action classes, each engagement has ten capability switches (`governance/policy.py` `CAPABILITIES`),
checked by the gateway on every call right after the action-class check (`check_capabilities`).

| Capability | Class | Default | Governs |
|---|---|---|---|
| `network_port_scan` | active recon | on | nmap at all |
| `network_full_port_range` | active recon | on | more than 1,000 ports per host (explicit ranges are counted) |
| `network_deep_fingerprint` | active recon | on | nmap version intensity above 5 (up to 9) |
| `network_nse_scripts` | active recon | on | scripts from the safe NSE allowlist |
| `web_vuln_templates` | active recon | on | nuclei detection (excluded tags stay excluded) |
| `web_passive_scan` | active recon | on | ZAP baseline |
| `web_active_scan` | active validation | on | ZAP active / Burp (each run still needs approval) |
| `targeted_validation` | active validation | on | `http_validate`, `nuclei_validate` (each run still needs approval) |
| `ad_directory_audit` | active recon | on | read-only LDAP review |
| `cloud_config_audit` | passive | on | AWS / Azure / GCP read-only audit |

Rules:

- A capability is effective only if its setting is on **and** its action class is authorised for the engagement.
  Switching on a capability whose class isn't authorised is rejected (`422`), not silently ignored.
- Capabilities only adjust intensity within non-destructive testing. There is no capability for destructive
  exploitation, DoS, brute force, persistence, evasion, credential capture or lateral movement, and none can bypass
  scope, the authorisation window, the safe-argument check or human approval of validation.
- Enabling is possible only while the engagement is a draft, so the approver signs off on the exact set (the
  approval audit record includes it). Switching off is allowed at any time and applies from the next tool call.
- A disabled capability is a deliberate restriction, not an error: the call is skipped, audited as `tool.denied`
  with the capability name, sent as a `capability_restricted` message, and listed in the task result under
  `restricted`. The orchestrator also marks whole steps as skipped with the reason (e.g. AD audit switched off).
- New engagements store every switch explicitly, so a later change of default can't widen an engagement that is
  already approved. Engagements with no stored value for `network_full_port_range` or `network_deep_fingerprint`
  (created before these defaulted to on) keep them **off**. The database column is added in place on start-up.
- These two switches *permit* a wider scan; they don't make every scan wider. By default the network agent still
  scans the top 1,000 ports at intensity 5. Ask for more in the mission options, for example
  `{"network_recon": {"ports": "1-65535", "version_intensity": 9}}`.

## Two-person rules

- Engagement approval: approver or admin, and not the creator.
- Validation approval: approver or admin, and not the mission's creator unless they are an admin.
- Campaign activation: approver or admin.
