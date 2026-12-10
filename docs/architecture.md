# Architecture

## Components

| Layer | Module | Responsibility |
|---|---|---|
| API | `redforge/api` | FastAPI routers, input validation (Pydantic), RBAC dependencies, WebSocket event stream |
| Engine | `redforge/orchestration/engine.py` | Persists a mission's DAG, decides what runs (`tick`), runs tasks, handles retries, inserts follow-up tasks and approval checkpoints |
| Executors | `ThreadExecutor`, `CeleryExecutor` | Run the engine in-process (dev) or on Celery workers (`missions` and `agents` queues), with a Redis lock per mission driver |
| Agents | `redforge/agents/*` | 17 classes, each with its own `allowed_tools`, `actions`, model route and logic |
| Gateway | `AgentContext.tool()` (`agents/base.py`) | The only path from an agent to a tool. It enforces governance and records evidence |
| Governance | `redforge/governance` | Scope guard, action classes, engagement permissions, argument safety, rate limiting, audit chain |
| Shared memory | `core/memory.py` | Blackboard of assets and findings shared by every agent in a mission (upsert, corroboration) |
| Messaging | `core/messages.py`, `core/bus.py` | Typed envelopes, persisted to the database and broadcast through Redis pub/sub or in-process |
| Evidence | `core/evidence.py` | Content-addressed (SHA-256), write-once, read-only files, re-verified when read |
| LLM | `llm/router.py` | Model choice per agent, provider adapters, health checks |
| Reporting | `reporting/` | Jinja2 HTML report, optional WeasyPrint PDF, mission comparison |

The engine is a purpose-built durable DAG engine rather than LangGraph. Every state transition is written to the
database, so a mission can be resumed after a restart. Approval checkpoints are first-class task states, and the
executor can run either in-process or on Celery without changing any agent code.

## The 17 agents

| Agent | Title | Allowed tools | Actions |
|---|---|---|---|
| `orchestrator` | Chief Red Team Orchestrator | — | plan, resolve_conflicts |
| `osint` | OSINT Intelligence Agent | crtsh, dns, subfinder | enumerate |
| `network_recon` | Network Reconnaissance Agent | nmap | scan |
| `web_recon` | Web Application Recon Agent | httpx, tls_inspect, web_probe | probe |
| `vuln_assessment` | Vulnerability Assessment Agent | nuclei, nvd | correlate |
| `web_security` | Web Security Agent | burp, zap_active, zap_baseline | assess, active_scan (approval) |
| `cloud_security` | Cloud Security Agent | aws_audit, azure_audit, gcp_audit | audit |
| `ad_security` | Active Directory Security Agent | ldap_ad | audit |
| `attack_path` | Attack Path Analysis Agent | — (graph analysis) | analyze |
| `exploit_validation` | Exploit Validation Agent | http_validate, nuclei_validate | propose, validate (approval) |
| `red_team_emulation` | Red Team Emulation Agent | mitre_attack | plan |
| `social_engineering` | Social Engineering Assessment Agent | dns | assess, measure |
| `blue_team` | Blue Team Detection Agent | sigma_coverage | analyze |
| `threat_intel` | Threat Intelligence Agent | cisa_kev, epss, mitre_attack | enrich |
| `forensics` | Digital Forensics Agent | log_timeline, tshark | analyze |
| `risk` | Risk Assessment Agent | — (scoring model) | assess |
| `reporting` | Security Reporting Agent | — (report generator) | generate |

An agent can't call a tool that isn't in its `allowed_tools`. The gateway raises `PolicyViolation`, and the attempt
is audited.

### Agent interface

```python
class BaseAgent:
    name: str; title: str; group: str; description: str
    allowed_tools: frozenset[str]
    actions: dict[str, ActionSpec]          # ActionSpec(description, requires_approval=False)
    def run(self, ctx: AgentContext, action: str, params: dict) -> AgentResult
```

`AgentContext` gives an agent:

- `tool(name, targets, **kwargs)`, the governed tool call. It returns `ToolOutput`, or `None` when the integration is
  unavailable; an `integration_unavailable` message is emitted at the same time.
- `memory`, a `SharedMemory` with `upsert_asset`, `record_finding`, `findings(...)` and `assets(...)`.
- `send(...)` and `inbox()` for typed messages, and `request_task(agent, action, params, reason, targets)` for
  follow-up work.
- `reason(prompt, system)` for optional LLM analysis. The text is stored only as `analysis` messages and is never
  used as a finding or as authorisation. If the LLM is down, `ctx.llm_unavailable` is set and the deterministic
  logic carries on.
- `guard` (the `ScopeGuard`), `engagement`, `mission` and `heartbeat()`.

`AgentResult` holds a `summary`, `outputs` (structured data the UI renders), `partial` (some integration was
unavailable) and `unavailable` (a list of integrations).

## Execution workflow

1. **plan_mission.** The orchestrator's `build_plan` produces task specs with dependency keys. Specs that don't apply
   become tasks in `skipped` state, each with a reason.
2. **tick.** In one transaction, tick claims runnable tasks: all their dependencies are terminal and the parallelism
   cap isn't reached. It also recovers tasks whose heartbeat is older than `task_stale_seconds`.
3. **run_task.** Instantiates the agent, builds the `AgentContext` and calls `run`. On success the task becomes
   `succeeded` or `partial`. A transient failure is retried with exponential backoff up to `task_max_attempts`.
   `PolicyViolation`, `ScopeViolation` and `AuthorizationError` are never retried.
4. **Follow-ups.** `request_task` inserts a new task. Its downstream gate is every task with phase ≥ 80 (attack path,
   risk, reporting), so late intelligence still reaches the analysis stages. If the requested action
   `requires_approval`, an `Approval` row is created with the exact target list and the task waits in
   `awaiting_approval`.
5. **Approval.** An approver decides through `POST /api/approvals/{id}/decision`. Approve moves the task to
   `pending`. Reject skips it with the approver's comment. The gateway allows an `ACTIVE_VALIDATION` call only when
   the call's targets are a subset of `approval.targets`.
6. **Completion.** The mission becomes `completed` when every task is terminal, `awaiting_approval` when the only
   remaining work is blocked behind approvals, and `failed` when a task failed and nothing can proceed.

## Message protocol

Every message is an `Envelope`:

```json
{ "id": "...", "mission_id": "...", "task_id": "...", "sender": "web_recon", "recipient": "*",
  "type": "finding", "payload": { ... }, "correlation_id": "...", "created_at": "..." }
```

| type | Payload (validated) | Emitted when |
|---|---|---|
| `task_assigned` | agent, action, params | the engine dispatches a task |
| `task_status` | status, summary?, error? | a task changes state |
| `observation` | kind, identifier, attributes | an asset is discovered or updated |
| `finding` | finding_id, title, severity, confidence, target | a finding is recorded or corroborated |
| `task_request` | agent, action, reason, targets | an agent asks for follow-up work |
| `approval_required` | approval_id, agent, action, targets | a gated action is queued |
| `conflict` | subject, finding_ids, resolution | the orchestrator reconciles contradictory results |
| `integration_unavailable` | tool, reason | a tool can't run on this host |
| `analysis` | text, model | LLM commentary (advisory only) |

Messages are stored in `agent_messages` and broadcast on the `redforge:events` channel. The UI receives them over
`/api/ws`.

## Shared memory and conflict handling

- Assets are keyed by `(mission, kind, identifier)` and attributes are merged.
- Findings are keyed by a SHA-256 fingerprint of their identifying fields (category, target, and title or the agent's dedupe key). When a second agent reports the
  same finding, it is recorded as corroboration: confidence goes up, sources are appended, and severity is never
  lowered.
- `orchestrator.resolve_conflicts` finds contradictions, for example the same CVE on the same host where one
  approved validation did not reproduce it and another tool still reports it. These are resolved with an evidence
  hierarchy: validated, then validated-negative, then tool-detected by confidence. Each resolution is stored as a
  `Conflict` row with its rationale.

## Data model (main tables)

`users`, `engagements` (authorisation window, flags, rate limit, approval), `scope_assets` (allowlist and exclusions
with criticality), `missions`, `tasks` (status, attempts, depends_on, heartbeat, result), `agent_messages`, `assets`,
`findings` (severity, confidence, CVEs, CWE, ATT&CK, evidence ids, risk score and rationale, validation recipe),
`evidence` (sha256, path, size, tool, targets), `approvals`, `audit_log` (hash-chained, immutable), `model_configs`,
`conflicts`, `artifacts` (uploaded logs and pcaps), `campaigns` and `campaign_recipients`.

## Risk model

`risk = 100 × impact × likelihood`.

- Impact comes from severity and the asset criticality set in scope.
- Likelihood combines confidence, validation status, KEV listing, EPSS, internet exposure and whether the finding
  sits on an attack path.

The inputs and the rationale are stored on each finding. Priority bands are P1 ≥ 60, P2 ≥ 35, P3 ≥ 15, and P4 for
the rest.

## Attack graph

The graph runs `internet → exposed surface → finding → objective`. Edge weight is `-log(p)`, where p is derived
from finding confidence and validation status. Paths are ranked with k-shortest simple paths. Edges that weren't
directly observed are labelled `inferred` and appear in the UI.
