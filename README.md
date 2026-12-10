# REDFORGE AI

A local-first platform where 17 specialised agents run authorised security assessments together. They share one
intelligence store, pass typed messages to each other, and work under a governance layer that no agent and no LLM can
bypass. Every finding comes from a real tool run and links to SHA-256-addressed evidence. When an integration is
missing, the platform says so in the UI, the audit log and the report. It never fills the gap with made-up output.

```
                        ┌──────────────────────────────────────────┐
  React command center ─┤ FastAPI  ·  JWT/RBAC  ·  WebSocket events │
                        └──────────────┬───────────────────────────┘
                                       │
                 Mission engine (durable DAG, retries, approval checkpoints)
                                       │
   ┌──────────────┬─────────────────────┼────────────────────┬───────────────────┐
 Recon & Intel   Vulnerability Intel   Adversary Simulation  Defensive Intel     Orchestrator
 osint           vuln_assessment       attack_path           blue_team           plan
 network_recon   web_security          exploit_validation    threat_intel        resolve_conflicts
 web_recon       cloud_security        red_team_emulation    forensics
                 ad_security           social_engineering    risk · reporting
                                       │
             Tool gateway: allowlist → authorization window → scope → action class
                         → human approval → availability → rate limit → audit → evidence
                                       │
   nmap · nuclei · subfinder · httpx · ZAP · Burp · tshark · boto3/az/gcloud · LDAP · NVD · KEV · EPSS · ATT&CK · Sigma
                                       │
             PostgreSQL (state, findings, hash-chained audit)  ·  Redis (Celery, events)  ·  evidence store
```

## What it does

- **Planning.** The orchestrator turns the engagement's scope and authorisation flags into a dependency graph of
  agent tasks. Steps that can't run are kept as skipped tasks with a reason, so the record shows what was not done
  and why.
- **Reconnaissance.** DNS, certificate transparency, subfinder, nmap (`-sT -sV` with a small allowlist of safe NSE
  scripts), HTTP/TLS fingerprinting and ProjectDiscovery httpx.
- **Vulnerability intelligence.** CPE→CVE correlation through NVD, nuclei with intrusive, DoS and fuzzing templates
  excluded, ZAP baseline, read-only AWS/Azure/GCP posture checks and read-only LDAP checks of Active Directory.
- **Adversary simulation.** Weighted attack graphs built with networkx, validation proposals that need a human to
  approve them, ATT&CK-mapped emulation plans (procedures are tracked, nothing is executed) and awareness-campaign
  drafts that have no credential capture and don't send email.
- **Defensive intelligence.** Sigma coverage measured against the emulation plan, CISA KEV, EPSS and ATT&CK
  enrichment, log and pcap timelines with evidence re-verified, risk scores with written reasons, and reports.
- **Command center.** 15 pages: overview, mission control, the agent center, recon, attack surface, vulnerabilities,
  attack paths, the ATT&CK navigator, threat intel, detection, forensics, risk, reports and evidence, model
  configuration, and settings with the audit log.

## Quick start (Docker)

```bash
./scripts/init-secrets.sh          # creates ./secrets (never committed) and prints the admin password
cp .env.example .env               # set POSTGRES_PASSWORD
docker compose up -d --build       # postgres, redis, api, worker, frontend
# optional:
docker compose --profile llm up -d   # Ollama; then: docker compose exec ollama ollama pull qwen3:8b
docker compose --profile zap up -d   # OWASP ZAP daemon (set REDFORGE_ZAP_URL / ZAP_API_KEY in .env)
```

Open <http://localhost:8080> and sign in as `admin`. The UI is bound to 127.0.0.1 only. Put a TLS reverse proxy in
front of it before you expose it to anyone else.

The API image installs nmap, tshark, WeasyPrint, subfinder, httpx and nuclei. Pass
`--build-arg INSTALL_PD_TOOLS=false` to leave out the ProjectDiscovery tools.

## Local install (Kali / Debian, no Docker)

```bash
sudo apt install nmap tshark subfinder httpx-toolkit nuclei   # whichever you want; missing ones are reported as unavailable
cd backend
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,cloud,pdf]"
export REDFORGE_JWT_SECRET=$(openssl rand -hex 32)
export REDFORGE_BOOTSTRAP_ADMIN_PASSWORD='choose-a-long-password'
uvicorn redforge.api.main:app --host 127.0.0.1 --port 8000

cd ../frontend && npm ci && npm run dev    # http://localhost:5173 (proxies /api to :8000)
```

Without `REDFORGE_DATABASE_URL` and `REDFORGE_REDIS_URL` the backend uses SQLite and runs tasks in a thread pool. To
use PostgreSQL and Celery, set `REDFORGE_DATABASE_URL=postgresql+psycopg://…`, `REDFORGE_REDIS_URL=redis://…` and
`REDFORGE_EXECUTOR=celery`, then start a worker with `celery -A redforge.worker worker -Q missions,agents`.

Run `python -m redforge.cli tools` to see which integrations are available on this host and why the others aren't.

## Running a first assessment

1. **Mission Control → New engagement** (operator). Enter the client, the rules-of-engagement reference, an
   authorised contact, the time window and the allowlisted scope (domains, IPs, CIDRs no larger than /16, URLs,
   cloud accounts, AD domains, email domains). Add exclusions; they always override inclusions. Active recon and
   active validation are both off by default.
2. **Approve the engagement.** This must be done by an approver who did not create it.
3. **Create and start a mission.** You can pass options such as `{"agents": ["osint","network_recon"]}` or
   `{"network_recon": {"top_ports": 100}}`.
4. Follow the agents live in Mission Control and on the Agents page. A validation proposal pauses the mission in
   `awaiting_approval` and lists the exact targets and checks. An approver approves or rejects it, and the approved
   validation runs against those targets only.
5. Triage findings, review the attack paths, the ATT&CK mapping and the risk ranking, then generate an HTML or PDF
   report on the Reports page. Compare the mission against an earlier one on the Risk page.

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Components, agents, engine, message protocol, shared memory, data model |
| [docs/safety.md](docs/safety.md) | Safety controls and where each one is enforced in code |
| [docs/operations.md](docs/operations.md) | Configuration, integrations, users and roles, the audit log, backups, troubleshooting |
| [docs/api.md](docs/api.md) | REST and WebSocket reference |
| [docs/REDFORGE-AI-Guide.pdf](docs/REDFORGE-AI-Guide.pdf) | Complete working process and usage guide (PDF) |

## Tests

```bash
cd backend && python -m pytest -q        # governance, parsers, engine end-to-end, API/RBAC
cd frontend && npm run build             # type-check + production build
```

## Repository layout

```
backend/redforge/
  agents/          17 agent modules + base (AgentContext tool gateway) + registry
  orchestration/   mission engine (DAG, retries, approvals, executors)
  governance/      scope guard, policy/action classes, rate limiter, hash-chained audit
  core/            message envelopes, event bus, shared memory, evidence store
  tools/           integrations (binaries, web, osint, intel, scanners, cloud, identity, defense)
  llm/             per-agent model router (Ollama, Hugging Face, OpenAI-compatible)
  reporting/       HTML/PDF report generator + template, mission comparison
  api/             FastAPI app and routers;  security/ auth + RBAC
  worker.py        Celery tasks;  cli.py operator CLI
frontend/src/      React + TypeScript + Tailwind command center
docker-compose.yml, backend/Dockerfile, frontend/Dockerfile, scripts/init-secrets.sh
```

## Legal

Use REDFORGE only against systems you are explicitly authorised in writing to test. The platform enforces the
scope and authorisation you record in it, but recording them doesn't create authorisation.
