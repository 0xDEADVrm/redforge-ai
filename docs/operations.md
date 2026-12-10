# Operations guide

## Configuration

All settings are environment variables prefixed `REDFORGE_`. Any secret can also be given as `<NAME>_FILE` pointing
at a file, which is how the Docker secrets in `docker-compose.yml` are used.

| Variable | Default | Purpose |
|---|---|---|
| `ENV` | development | `production` refuses to start without a JWT secret |
| `DATABASE_URL` | sqlite:///./redforge.db | `postgresql+psycopg://user:pass@host/db` in production |
| `REDIS_URL` | — | Enables Redis pub/sub events and the Celery executor |
| `EXECUTOR` | thread | `thread` or `celery` |
| `MAX_PARALLEL_TASKS` | 4 | Tasks running at once per mission |
| `JWT_SECRET` (`_FILE`) | — | HS256 signing key |
| `JWT_TTL_MINUTES` | 480 | Token lifetime |
| `BOOTSTRAP_ADMIN_USER` / `BOOTSTRAP_ADMIN_PASSWORD` (`_FILE`) | admin / — | First admin, created only when no users exist |
| `EVIDENCE_DIR`, `UPLOAD_DIR`, `REPORT_DIR`, `CACHE_DIR` | ./data/* | Storage locations |
| `DEFAULT_TOOL_TIMEOUT` | 600 | Seconds; agents may set a longer timeout per tool |
| `DEFAULT_RATE_LIMIT_RPS` | 5.0 | Fallback when the engagement doesn't set one |
| `TASK_MAX_ATTEMPTS`, `TASK_STALE_SECONDS` | 3, 1800 | Retry and recovery |
| `OLLAMA_URL`, `DEFAULT_LLM_PROVIDER`, `DEFAULT_LLM_MODEL` | localhost:11434, ollama, qwen3:8b | LLM routing defaults |
| `HF_TOKEN`, `HF_API_URL` | — | Hugging Face Inference provider |
| `OPENAI_BASE_URL`, `OPENAI_API_KEY` | — | Any OpenAI-compatible endpoint (vLLM, LM Studio, hosted) |
| `NVD_API_KEY` | — | Raises the NVD rate limit |
| `ZAP_URL`, `ZAP_API_KEY` | — | OWASP ZAP daemon |
| `BURP_URL` | — | Burp Suite Professional REST API, including the key path segment |
| `SIGMA_RULES_DIR` | — | Directory of Sigma rules (an uploaded rules archive also works) |
| `LDAP_BIND_PASSWORD` | — | Read-only bind account for the AD agent |
| `ATTACK_STIX_URL`, `KEV_URL`, `EPSS_URL` | public feeds | Can point at internal mirrors for offline use |
| `PUBLIC_BASE_URL`, `CORS_ORIGINS` | | Campaign links and CORS |

## LLM routing

By default, `orchestrator`, `attack_path`, `risk`, `reporting` and `red_team_emulation` use `qwen3:14b`, and every
other agent uses `qwen3:8b`. Change this on the **AI Model Configuration** page or with `PUT /api/models/{agent}`
(`{provider: ollama|huggingface|openai|none, model, base_url?, temperature, max_tokens, enabled}`); the agent `*` sets the global default. The LLM is optional. Without
one, agents run their deterministic logic and the UI shows the LLM as unavailable.

```bash
ollama pull qwen3:8b && ollama pull qwen3:14b
```

The **mission analyst** (Mission Control → Ask analyst, and the portal's Ask analyst page) uses its own route,
`analyst` (default `qwen3:14b`). It has no tools and cannot change anything. Without a working model it answers
"unavailable" and lists the relevant stored findings instead. Questions are limited to 12 per user per minute and
audited as `assistant.ask` (the question text, the model, and which record IDs it cited).

## Integrations

Check what's available with `python -m redforge.cli tools` or on **Settings → Integrations**.

| Integration | Requirement |
|---|---|
| nmap, tshark | Binaries on PATH (in the Docker image) |
| subfinder, httpx, nuclei | ProjectDiscovery binaries. On Kali, `httpx-toolkit` is detected. `REDFORGE_BIN_<NAME>` overrides the path |
| OWASP ZAP | `docker compose --profile zap up -d`, `REDFORGE_ZAP_URL`, API key |
| Burp Suite Pro | Enable the REST API in Burp and set `REDFORGE_BURP_URL` |
| AWS | `pip install .[cloud]` plus standard AWS credentials for a read-only (SecurityAudit) role. The account must be in scope |
| Azure | `az login` with Reader rights on the subscription in scope |
| GCP | `gcloud auth` with Viewer or Security Reviewer rights on the project in scope |
| Active Directory | Mission option `{"ad": {"domains": {"corp.local": {"server": "dc01.corp.local", "bind_user": "CORP\\svc_audit"}}}}` plus `LDAP_BIND_PASSWORD` |
| NVD, CISA KEV, EPSS, ATT&CK | Outbound HTTPS. Responses are cached in `CACHE_DIR` |
| PDF reports | `pip install .[pdf]` (WeasyPrint plus system Pango). Without it only HTML is produced, and the UI says so |

## Users and roles

| Role | Can |
|---|---|
| admin | everything, including users, model configuration and audit |
| approver | approve engagements, validations and campaigns; read audit |
| operator | create engagements and missions, control missions, triage, upload artifacts, generate reports |
| analyst | triage, upload artifacts, generate reports, read raw evidence |
| viewer | read only |

Create users in the UI (**Settings → Users**) or with `python -m redforge.cli create-user alice operator`.

## Routine checks

- Audit integrity: run `python -m redforge.cli verify-audit`, or use **Settings → Audit → Verify chain**. A broken
  chain names the first bad record.
- Evidence integrity: every read re-hashes the file, and the forensics agent re-verifies every artifact it analyses.
- Stuck missions: tasks whose heartbeat is older than `TASK_STALE_SECONDS` are re-queued automatically. On restart
  the API resumes missions that were `running`. `POST /api/missions/{id}/resume` does the same by hand.

## Backup

Back up the PostgreSQL database (`pg_dump`) together with the `evidence`, `uploads` and `reports` volumes. They
belong together, because findings reference evidence by SHA-256. Restore both before you verify the audit chain.

## Troubleshooting

| Symptom | Cause / action |
|---|---|
| Task `partial` with "integration unavailable" | The tool isn't installed or reachable. The reason is in the task drawer and in `/api/tools` |
| `ScopeViolation` in a task error | The target isn't in the allowlist (or is excluded). Add it to scope only if it is genuinely authorised |
| Mission `awaiting_approval` | An approver must decide on the pending validation in Mission Control |
| `AuthorizationError` | The engagement isn't approved, or the time window has closed |
| LLM shown as unavailable | Ollama isn't running or the model hasn't been pulled. The deterministic analysis still runs |
| NVD 403 or 429 | Rate limit or network policy. Set `NVD_API_KEY` or point it at a mirror |

## Laravel operations portal

The `portal` service (Laravel 11, PHP 8.3) is published on `127.0.0.1:8081`. It has no database of its own. Users
sign in with their REDFORGE credentials, and the API's JWT is kept in an encrypted file-based session.

| Variable | Default | Purpose |
|---|---|---|
| `REDFORGE_API_URL` | http://api:8000 (Docker) | Base URL of the REDFORGE API |
| `REDFORGE_API_TIMEOUT` | 30 | Seconds per API request |
| `APP_KEY` / `APP_KEY_FILE` | `secrets/portal_app_key` | Laravel encryption key. `init-secrets.sh` generates it |
| `APP_URL` | http://localhost:8081 | Public URL of the portal (`PORTAL_URL` in `.env`) |

Run its tests with `cd portal && composer install && php artisan test`.
