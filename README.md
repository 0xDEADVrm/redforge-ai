<div align="center">

```
 ██████╗ ███████╗██████╗ ███████╗ ██████╗ ██████╗  ██████╗ ███████╗     █████╗ ██╗
 ██╔══██╗██╔════╝██╔══██╗██╔════╝██╔═══██╗██╔══██╗██╔════╝ ██╔════╝    ██╔══██╗██║
 ██████╔╝█████╗  ██║  ██║█████╗  ██║   ██║██████╔╝██║  ███╗█████╗      ███████║██║
 ██╔══██╗██╔══╝  ██║  ██║██╔══╝  ██║   ██║██╔══██╗██║   ██║██╔══╝      ██╔══██║██║
 ██║  ██║███████╗██████╔╝██║     ╚██████╔╝██║  ██║╚██████╔╝███████╗    ██║  ██║██║
 ╚═╝  ╚═╝╚══════╝╚═════╝ ╚═╝      ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝    ╚═╝  ╚═╝╚═╝
```

### Autonomous 17-Agent Red Teaming Intelligence Platform

*Seventeen specialist agents · one shared brain · zero fabricated findings*

![Python](https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React_18-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-DC382D?style=for-the-badge&logo=redis&logoColor=white)
![Laravel](https://img.shields.io/badge/Laravel_11-FF2D20?style=for-the-badge&logo=laravel&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![Kali](https://img.shields.io/badge/Kali_Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)

![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-B3121F?style=flat-square)
![Ollama](https://img.shields.io/badge/LLM-Ollama%20%C2%B7%20Qwen3-black?style=flat-square)
![Audit](https://img.shields.io/badge/audit-hash--chained-success?style=flat-square)
![Evidence](https://img.shields.io/badge/evidence-SHA--256-success?style=flat-square)
![Tests](https://img.shields.io/badge/tests-49%20%2B%2018%20passing-brightgreen?style=flat-square)

[**Quick Start**](#-quick-start) · [**Architecture**](#%EF%B8%8F-architecture) · [**Agents**](#-the-17-agents) · [**Guardrails**](#-guardrails-by-design) · [**Docs**](#-documentation) · [**Operator Guide (PDF)**](docs/REDFORGE-AI-Guide.pdf)

</div>

---

> [!WARNING]
> **Authorised use only.** REDFORGE AI is for security assessments you hold **written permission** to perform.
> The platform enforces the scope and authorisation you record in it, but recording them doesn't create authorisation.

---

## ⚡ Overview

REDFORGE AI isn't a chatbot with a security prompt. It runs a red team operation as a **coordinated team of 17
specialist agents**:

- **The Chief Orchestrator plans the operation** as a durable task graph.
- **Recon agents map the attack surface** with real tooling.
- **Intelligence agents correlate CVEs**, along with CISA KEV, EPSS and MITRE ATT&CK data.
- **The Attack Path agent chains weaknesses** into ranked kill chains.
- **Validation runs only after a human approves** the exact targets.
- **Defensive agents measure detection coverage** and analyse forensic artifacts.
- **The Reporting agent writes the deliverable**, with every claim backed by evidence.

Between every agent and every tool sits a **governance gateway**. No agent and no LLM can bypass it. When a tool is
missing, the platform says so. It never fills the gap with made-up output.

<table>
<tr>
<td width="50%">

**🧠 Multi-agent intelligence**
- Structured, schema-validated inter-agent messages
- Shared blackboard memory with corroboration scoring
- Agents request follow-up tasks from each other
- Conflict resolution by evidence hierarchy
- Per-agent LLM routing (Ollama, Hugging Face, OpenAI-compatible)

</td>
<td width="50%">

**🛡️ Governance core**
- Allowlisted scope with exclusions that always win
- Read-only by default; active work needs explicit opt-in
- Two-person approval bound to exact targets
- Hash-chained, database-enforced immutable audit trail
- Write-once SHA-256 evidence, re-verified on every read

</td>
</tr>
<tr>
<td>

**⚙️ Durable execution engine**
- DAG planner with dependency gating and dynamic follow-ups
- Retries with exponential backoff and stale-task recovery
- Resumes after a restart; scales out on Celery and Redis
- Live WebSocket telemetry for every agent action

</td>
<td>

**📊 SOC-grade command center**
- 15 dark-mode operational pages
- Interactive attack-surface and attack-path graphs
- MITRE ATT&CK navigator with detection tracking
- HTML and PDF reports, plus historical risk comparison

</td>
</tr>
</table>

---

## 🖥️ Command Center

<div align="center">

<img src="docs/screenshots/overview.png" alt="Executive overview" width="90%"/>

<sub><b>Executive Overview</b>: posture, top risks and validation status, all computed from recorded evidence (lab run)</sub>

<br/><br/>

<table>
<tr>
<td><img src="docs/screenshots/paths.png" alt="Attack paths"/><br/><sub><b>Attack Path Visualization</b>: ranked chains from the internet to an objective</sub></td>
<td><img src="docs/screenshots/missions.png" alt="Mission control"/><br/><sub><b>Mission Control</b>: live task graph, message stream and approvals</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/agents.png" alt="Agents"/><br/><sub><b>17-Agent Center</b>: tools, permissions, model routes and metrics</sub></td>
<td><img src="docs/screenshots/vulns.png" alt="Vulnerabilities"/><br/><sub><b>Vulnerability Intelligence</b>: triage with evidence and validation</sub></td>
</tr>
</table>

</div>

---

## 🏗️ Architecture

```mermaid
flowchart TB
    UI["🖥️ React Command Center<br/>15 pages · WebSocket live feed"] -->|HTTPS · JWT · RBAC| API["⚡ FastAPI"]
    API --> ENG["🧭 Mission Engine<br/>durable DAG · retries · approval checkpoints"]
    ENG -->|Thread / Celery executors| AG

    subgraph AG["🤖 17 Specialist Agents"]
        direction LR
        R["🔍 Recon & Intel<br/>OSINT · Network · Web"]
        V["🧬 Vulnerability Intel<br/>Vuln · WebSec · Cloud · AD"]
        S["⚔️ Adversary Simulation<br/>Paths · Validation · Emulation · SE"]
        D["🛡️ Defensive Intel<br/>Blue · TI · Forensics · Risk · Report"]
    end

    AG <-->|typed envelopes| BUS["📡 Message Bus<br/>Redis pub/sub"]
    AG <--> MEM["🧠 Shared Memory<br/>assets · findings · corroboration"]
    AG ==>|every tool call| GW

    subgraph GW["🔐 Governance Gateway"]
        direction LR
        G1[tool allowlist] --> G2[authorisation window] --> G3[scope check] --> G4[action class] --> G5[human approval] --> G6[rate limit] --> G7[audit]
    end

    GW --> TOOLS["🛠️ nmap · nuclei · subfinder · httpx · ZAP · Burp · tshark<br/>AWS · Azure · GCP · LDAP · NVD · KEV · EPSS · ATT&CK · Sigma"]
    TOOLS --> EV["🗄️ Evidence Store<br/>SHA-256 · write-once"]
    ENG --> DB[("🐘 PostgreSQL<br/>state · hash-chained audit")]
```

### Mission kill chain

```
 ┌─────────┐   ┌───────────────┐   ┌───────────┐   ┌──────────────┐
 │  OSINT  │──▶│ Network Recon │──▶│ Web Recon │──▶│ Web Security │──┐
 └─────────┘   └───────────────┘   └───────────┘   └──────────────┘  │
                       └──────────▶ Vuln Assessment ─────────────────┤
 Cloud · AD · Forensics · Social Engineering ────────────────────────┤
                                                                     ▼
                     ┌──────────────┐   ┌───────────────────┐   ┌──────────────┐
                     │ Threat Intel │──▶│ Conflict Resolver │──▶│ Attack Paths │
                     └──────────────┘   └───────────────────┘   └──────┬───────┘
                                                                       │
                  ┌─────────────────────────────┬──────────────────────┘
                  ▼                             ▼
     ┌────────────────────────┐     ┌──────────────────────┐   ┌────────────┐
     │ Exploit Validation     │     │ Red Team Emulation   │──▶│ Blue Team  │
     │ 🔒 HUMAN APPROVAL GATE │     └──────────────────────┘   └─────┬──────┘
     └───────────┬────────────┘                                      │
                 └────────────────────▶ ┌──────────┐ ◀───────────────┘
                                        │   Risk   │──▶ 📄 Report
                                        └──────────┘
```

---

## 🤖 The 17 Agents

| # | Agent | Division | Mission | Arsenal |
|:-:|---|:-:|---|---|
| 01 | **Chief Red Team Orchestrator** | 🧭 Command | Plans the DAG, delegates work, resolves conflicting findings | planning engine |
| 02 | **OSINT Intelligence** | 🔍 Recon | Passive footprinting: DNS, CT logs, subdomains | `dns` `crt.sh` `subfinder` |
| 03 | **Network Reconnaissance** | 🔍 Recon | Hosts, ports, services and versions | `nmap -sT -sV` |
| 04 | **Web Application Recon** | 🔍 Recon | Tech stack, endpoints, headers, TLS, exposed paths | `httpx` `web_probe` `tls_inspect` |
| 05 | **Vulnerability Assessment** | 🧬 Vuln Intel | CPE → CVE correlation and template detection | `NVD` `nuclei` |
| 06 | **Web Security** | 🧬 Vuln Intel | OWASP Top 10 review; active DAST after approval | `ZAP` `Burp Suite` |
| 07 | **Cloud Security** | 🧬 Vuln Intel | Read-only AWS, Azure and GCP posture | `boto3` `az` `gcloud` |
| 08 | **Active Directory Security** | 🧬 Vuln Intel | Kerberoast and AS-REP exposure, delegation, privilege hygiene | `LDAP` (read-only) |
| 09 | **Attack Path Analysis** | ⚔️ Adversary Sim | Probabilistic kill-chain graph and ranked paths | `networkx` |
| 10 | **Exploit Validation** | ⚔️ Adversary Sim | Non-destructive proof, approval-gated | `http_validate` `nuclei` |
| 11 | **Red Team Emulation** | ⚔️ Adversary Sim | ATT&CK-mapped emulation plans and technique tracking | `MITRE ATT&CK` |
| 12 | **Social Engineering** | ⚔️ Adversary Sim | Email exposure and awareness campaigns (no credential capture) | `dns` |
| 13 | **Blue Team Detection** | 🛡️ Defense | Sigma coverage and detection-gap analysis | `Sigma` |
| 14 | **Threat Intelligence** | 🛡️ Defense | KEV, EPSS and ATT&CK enrichment | `CISA KEV` `FIRST EPSS` |
| 15 | **Digital Forensics** | 🛡️ Defense | Log and pcap timelines with integrity checks | `tshark` `log_timeline` |
| 16 | **Risk Assessment** | 🛡️ Defense | `100 × impact × likelihood`, bands P1–P4 with rationale | scoring model |
| 17 | **Security Reporting** | 🛡️ Defense | Executive and technical report in HTML and PDF | `Jinja2` `WeasyPrint` |

> Each agent has its **own tool allowlist, action catalogue, model route and metrics**. If an agent calls a tool
> outside its allowlist, the call is a `PolicyViolation`. It is audited and never retried.

---

## 🔐 Guardrails by Design

```
 agent.tool("nmap", targets)
   │
   ├─▶ [1] Tool in agent allowlist? ................ else PolicyViolation
   ├─▶ [2] Engagement approved and in time window? .. else AuthorizationError
   ├─▶ [3] Every target in scope, none excluded? .... else ScopeViolation
   ├─▶ [4] Engagement permits this action class? .... PASSIVE / ACTIVE_RECON / ACTIVE_VALIDATION
   ├─▶ [4b] Engagement capability enabled? .......... else skipped + audited (e.g. full port range)
   ├─▶ [5] Validation? Approved for exact targets? .. else blocked → awaiting_approval
   ├─▶ [6] Integration available? ................... else reported UNAVAILABLE (never faked)
   ├─▶ [7] Rate limit (token bucket per engagement)
   ├─▶ [8] Audit (hash-chained) → execute with timeout → evidence (SHA-256) → audit
   ▼
 ToolOutput
```

| Control | Implementation |
|---|---|
| 🚫 **No destructive class** | There are only four action classes: `ANALYSIS`, `PASSIVE`, `ACTIVE_RECON` and `ACTIVE_VALIDATION`. Nothing exists for persistence, stealth or lateral movement |
| 🎚️ **Per-engagement capabilities** | Ten switches inside the action classes (full port range, deep fingerprinting, NSE scripts, ZAP/Burp, AD, cloud…). The approver signs off on them; after approval they can only be switched off. They never bypass scope, the time window or human approval |
| 👥 **Two-person integrity** | The creator of an engagement can't approve it, and the creator of a mission can't approve its validations |
| 🧾 **Immutable audit** | Each record chains the previous record's hash, and PostgreSQL triggers reject `UPDATE` and `DELETE` |
| 🧪 **Safe tooling defaults** | nmap runs TCP connect scans with a small allowlist of safe NSE scripts; nuclei excludes `intrusive`, `dos` and `fuzz` templates |
| 🎣 **Ethical social engineering** | Landing pages are educational with no forms. The platform sends no email and stores no credentials |
| 🤖 **LLM is advisory only** | Model output is never used as a finding, a scope decision or authorisation |
| 🌐 **Browser login gate** | On the public deployment, HTTP basic auth in front of both sites (`scripts/edge-auth.sh`); session tokens are kept out of every log |
| 🚪 **Login lockout** | 5 failures per user or 20 per IP in 15 minutes returns `429` (shared through Redis); every lockout is audited |
| 🔑 **Secrets** | Docker secrets via `*_FILE` variables. Nothing secret is stored in the database or the UI |

---

## 🚀 Quick Start

### 🐳 Docker (recommended)

```bash
git clone https://github.com/0xDEADVrm/redforge-ai && cd redforge-ai
./scripts/init-secrets.sh            # generates ./secrets and prints the admin password
cp .env.example .env                 # set POSTGRES_PASSWORD
docker compose up -d --build         # postgres · redis · api · worker · frontend · portal
```

| Interface | URL | Purpose |
|---|---|---|
| ⚔️ **Command Center** (React) | http://localhost:8080 | Full 15-page SOC console with live graphs and the WebSocket stream |
| 🧩 **Operations Portal** (Laravel) | http://localhost:8081 | Server-rendered portal for engagements, missions, approvals, findings, reports and audit |
| 🔌 **API** (FastAPI) | http://localhost:8000/docs | REST and WebSocket API, OpenAPI docs |

Sign in as `admin` on either interface. Both use the same accounts and roles. The UI is bound to 127.0.0.1; put a TLS reverse proxy in
front of it before anyone else uses it.

```bash
# Optional power-ups
docker compose --profile llm up -d && docker compose exec ollama ollama pull qwen3:8b   # local LLM
docker compose --profile zap up -d                                                    # OWASP ZAP daemon
```

> The API image includes **nmap, tshark, subfinder, httpx, nuclei and WeasyPrint**. Pass
> `--build-arg INSTALL_PD_TOOLS=false` to leave out the ProjectDiscovery tools.

### 🌐 Public deployment on your own domain

```bash
# .env → REDFORGE_DOMAIN=redforge.varmaa.me  PORTAL_DOMAIN=portal.varmaa.me  ACME_EMAIL=you@…
docker compose -f docker-compose.yml -f docker-compose.public.yml up -d --build
```

Caddy issues Let's Encrypt certificates automatically and is the only exposed service. Both sites sit behind a
browser login gate (basic auth), and the app logins have brute-force lockout, HSTS and secure cookies. See the full guide, covering DNS, firewall and hardening:
**[docs/deployment.md](docs/deployment.md)**.

Prefer no open ports? Add `-f docker-compose.tunnel.yml` to publish through a **Cloudflare Tunnel** instead (works from
a home Kali box behind NAT).

### 🐉 Bare metal on Kali

```bash
sudo apt install nmap tshark subfinder httpx-toolkit nuclei
cd backend && python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,cloud,pdf]"
export REDFORGE_JWT_SECRET=$(openssl rand -hex 32)
export REDFORGE_BOOTSTRAP_ADMIN_PASSWORD='choose-a-long-password'
uvicorn redforge.api.main:app --host 127.0.0.1 --port 8000

cd ../frontend && npm ci && npm run dev          # → http://localhost:5173
```

```console
$ python -m redforge.cli tools        # live integration inventory
nmap             active_recon       OK  ok
nuclei           active_recon       N/A binary 'nuclei' not found on PATH
zap_baseline     active_recon       N/A REDFORGE_ZAP_URL not configured
...
```

Without PostgreSQL and Redis configured, the backend uses SQLite and an in-process executor. See
[Operations](docs/operations.md) for the production setup.

---

## 🎯 Operation Workflow

| Phase | Who | What happens |
|:-:|:-:|---|
| **1 · Authorise** | Operator | Create an engagement: rules-of-engagement reference, contact, time window, scope allowlist and exclusions, active recon and validation switches |
| **2 · Approve** | Approver | A *different* person approves the engagement; no tool runs before this |
| **3 · Launch** | Operator | Create a mission (optional JSON tuning) and start it; the orchestrator builds the DAG |
| **4 · Observe** | Everyone | Agent messages, findings and task states stream live over WebSocket |
| **5 · Gate** | Approver | Validation proposals pause the mission; approve or reject the exact targets |
| **6 · Analyse** | Analyst | Triage findings, walk the attack paths, map ATT&CK, review detection gaps |
| **7 · Deliver** | Analyst | Generate HTML and PDF reports, then compare against earlier missions |

<details>
<summary><b>🔧 Example: drive a mission through the API</b></summary>

```bash
TOKEN=$(curl -s localhost:8000/api/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"..."}' | jq -r .access_token)

curl -s localhost:8000/api/missions -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"engagement_id":"<eid>","name":"Baseline","options":{"network_recon":{"top_ports":100}}}'

curl -s -X POST localhost:8000/api/missions/<mid>/start -H "Authorization: Bearer $TOKEN"
websocat "ws://localhost:8000/api/ws?token=$TOKEN&mission_id=<mid>"
```

</details>

---

## 🧠 Mission Analyst (AI Q&A)

Ask questions about a mission in plain language: *"What is the riskiest finding and why?"*, *"Explain these CVEs and how to fix them"*, *"Write a short executive summary"*.

- **Grounded:** answers come only from that mission's findings, evidence, assets, CVE/KEV/EPSS data, ATT&CK mappings and risk rationale.
- **Cited and checked:** every claim cites record IDs such as `[F:…]` or `[E:…]`; IDs that aren't in the mission are flagged, never trusted.
- **Read-only:** it has no tools. It can't start scans, approve checkpoints or change findings.
- **Honest:** if the model is down, it says so and shows the relevant stored records instead of inventing an answer.
- **Guarded:** target-supplied text is treated as untrusted data (prompt-injection aware), 12 questions per user per minute, and every question is in the audit log.

Open it from **Mission Control → Ask analyst** or the portal's **Ask analyst** button. The model is the `analyst` route under **AI Models** (default `qwen3:14b` on Ollama).

---

## 🧩 Laravel Operations Portal

`portal/` is a Laravel 11 app for people who live in approval queues and reports rather than graphs. It signs in
against the REDFORGE API and keeps the user's JWT in an encrypted server-side session. Every request goes through the
API, so **scope, roles, two-person rules and approvals are enforced there and can't be bypassed from the portal**.
When the API refuses something, the portal shows the refusal.

| Page | What you can do |
|---|---|
| Overview | Posture tiles, severity breakdown, top risks, recent missions |
| Engagements | Review authorisation and scope, approve or reject, check targets against scope |
| Missions | Create, start, resume or cancel missions; follow the task graph (including unavailable integrations); retry tasks; generate and download reports |
| Findings | Filter and search; open a finding with its CVE, CWE, ATT&CK, risk rationale and SHA-256 evidence |
| Approvals | Approve or reject validation for the exact listed targets |
| Agents & Tools | All 17 agents with tool availability, model routes and metrics |
| Audit Log | Browse the hash-chained log and verify the chain (admin and approver only) |

```bash
# Run the portal outside Docker
cd portal && composer install && cp .env.example .env && php artisan key:generate
REDFORGE_API_URL=http://localhost:8000 php artisan serve --port 8081
```

---

## 🧰 Tech Stack

| Layer | Technologies |
|---|---|
| **Backend** | Python 3.12 · FastAPI · Pydantic v2 · SQLAlchemy 2 · Celery · Redis |
| **Data** | PostgreSQL 16 (SQLite for development) · content-addressed evidence store |
| **AI** | Ollama (Qwen3 8B/14B) · Hugging Face Inference · OpenAI-compatible endpoints · per-agent routing |
| **Graph** | networkx (k-shortest-path attack chains) · Cytoscape.js |
| **Frontend** | React 18 · TypeScript · Vite · Tailwind CSS · WebSocket |
| **Portal** | Laravel 11 · PHP 8.3 · Blade · session auth against the REDFORGE API |
| **Intel** | NVD · CISA KEV · FIRST EPSS · MITRE ATT&CK STIX · Sigma |
| **Deploy** | Docker · Compose · nginx · Docker secrets · non-root containers |

---

## 📚 Documentation

| | Document | Contents |
|:-:|---|---|
| 📘 | [Operator Guide (PDF)](docs/REDFORGE-AI-Guide.pdf) | The complete working process and usage, end to end |
| 🏛️ | [Architecture](docs/architecture.md) | Engine, agent interface, message protocol, memory, data model |
| 🔐 | [Safety](docs/safety.md) | Every control and where it is enforced in code |
| 🛠️ | [Operations](docs/operations.md) | Configuration, integrations, roles, backup, troubleshooting |
| 🌐 | [Deployment](docs/deployment.md) | Public HTTPS deployment on your own domain (Caddy, DNS, hardening) |
| 🔌 | [API Reference](docs/api.md) | REST and WebSocket endpoints |

---

## 🧪 Testing

```bash
cd backend  && python -m pytest -q     # governance · parsers · engine e2e · API/RBAC
cd frontend && npm run build           # type-check + production bundle
cd portal   && php artisan test        # Laravel portal feature tests
```

---

## 🗂️ Repository Layout

```
redforge-ai/
├── backend/redforge/
│   ├── agents/          # 17 agents + AgentContext tool gateway + registry
│   ├── orchestration/   # durable DAG engine, retries, approvals, executors
│   ├── governance/      # scope guard · policy · rate limiter · audit chain
│   ├── core/            # message envelopes · event bus · shared memory · evidence
│   ├── tools/           # nmap · nuclei · ZAP · Burp · cloud · LDAP · intel · forensics
│   ├── llm/             # per-agent model router
│   ├── reporting/       # HTML/PDF report engine
│   └── api/ · security/ # FastAPI routers · JWT + RBAC
├── frontend/src/        # React command center (15 pages)
├── portal/              # Laravel 11 operations portal (Blade, PHPUnit feature tests)
├── docs/                # architecture · safety · operations · API · operator guide
├── deploy/              # Caddy configs: public HTTPS and Cloudflare Tunnel modes
├── scripts/             # init-secrets.sh · edge-auth.sh
├── docker-compose.yml   # local stack
├── docker-compose.public.yml  # public override: Caddy, HTTPS, login gate
└── docker-compose.tunnel.yml  # Cloudflare Tunnel override (no open ports)
```

---

<div align="center">

**REDFORGE AI** · Built for professional red teams who need evidence, not guesses.

<sub>⚠️ Use only against systems you are explicitly authorised in writing to test. Unauthorised access to computer systems is illegal.</sub>

</div>
