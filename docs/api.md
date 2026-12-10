# API reference

Interactive OpenAPI docs are served at `/docs` by the running API. Every endpoint except `POST /api/auth/login`,
`/api/health` and `/t/{token}` needs a `Bearer` JWT. The permission each endpoint needs is shown in brackets.

## Auth and users
- `POST /api/auth/login` — `{username, password}` → `{access_token, user}`
- `GET /api/auth/me`
- `GET|POST /api/users`, `PATCH /api/users/{id}` [users.manage]

## Engagements
- `GET /api/engagements`, `POST /api/engagements` [engagement.create]
- `GET /api/engagements/{eid}`
- `POST /api/engagements/{eid}/scope` [engagement.create]: add a scope or exclusion entry
- `POST /api/engagements/{eid}/decision` [engagement.approve]: `{approve, comment}`; the creator can't approve
- `PUT /api/engagements/{eid}/capabilities` [engagement.create]: `{capabilities: {key: bool}, reason}`. Enabling is allowed only while the engagement is a draft (so the approver signs off on it, `409` otherwise); switching off is allowed any time and applies from the next tool call. Audited as `engagement.capabilities_changed` with before/after and reason
- Engagement responses include `capabilities` (explicit settings) and `capabilities_effective` (per key: `enabled`, `setting`, `default`, `action_class`, `blocked_by_class`, label, description). `POST /api/engagements` accepts `capabilities` too and stores every switch explicitly (omitted keys take the current default); switching on a capability whose action class isn't authorised returns `422`
- `POST /api/engagements/{eid}/close`
- `POST /api/engagements/{eid}/check-scope`: JSON array of targets → per-target scope decision with reason
- `POST /api/engagements/{eid}/authorization-document`: upload the signed rules of engagement (stored as evidence)
- `GET|POST /api/engagements/{eid}/artifacts` [artifact.upload]: logs, pcaps or Sigma rule archives (≤ 512 MB)
- `GET /api/engagements/{eid}/missions`

## Capabilities
- `GET /api/capabilities`: the registry: key, label, group, action class, default, and which tools each one governs

## Missions
- `GET /api/missions`, `POST /api/missions` [mission.create]: `{engagement_id, name, objective, options}`
- `GET /api/missions/{mid}`
- `POST /api/missions/{mid}/start|resume|cancel` [mission.control]
- `GET /api/missions/{mid}/tasks`, `POST /api/missions/{mid}/tasks` (operator-requested task), `POST /api/missions/{mid}/tasks/{tid}/retry`
- `GET /api/missions/{mid}/messages?agent=&msg_type=&limit=`
- `GET /api/missions/{mid}/assets`
- `GET /api/missions/{mid}/attack-graph`, `GET /api/missions/{mid}/surface-graph`
- `GET /api/missions/{mid}/techniques`, `PATCH /api/missions/{mid}/techniques/{tid}`: emulation status and detection outcome
- `GET /api/missions/{mid}/timeline`, `GET /api/missions/{mid}/conflicts`
- `GET /api/missions/{mid}/compare/{baseline_mid}`: new, resolved and persisting findings, plus risk delta
- `POST /api/missions/{mid}/assistant` [read]: mission analyst. Body `{question, history?: [{role, content}]}` (question ≤ 2000 chars, ≤ 12 history turns). Returns `{available, answer, model, provider, unavailable_reason, note, citations: [...], invalid_citations: [...], context: {findings, evidence, assets}}`. Read-only: it never runs tools or changes state. When the model is unavailable, `available` is `false`, `answer` is `null` and `citations` lists the most relevant stored findings. Cited IDs (`[F:id]`, `[E:id]`, `[A:id]`) are checked against the mission; unknown ones go to `invalid_citations`. 12 questions per user per minute (`429` + `Retry-After`). Every question is audited as `assistant.ask`. Model route: `analyst` (configure with `PUT /api/models/analyst`).
- `POST /api/missions/{mid}/report` [report.generate], `GET /api/missions/{mid}/reports`, `GET /api/missions/{mid}/reports/{name}`

## Findings and approvals
- `GET /api/findings?mission_id=&engagement_id=&severity=&category=&status=&agent=&q=`
- `GET /api/findings/{fid}` (includes evidence metadata), `PATCH /api/findings/{fid}` [finding.triage]
- `GET /api/approvals?status=`, `POST /api/approvals/{aid}/decision` [approval.decide]

## Platform
- `GET /api/agents`: descriptors and per-agent metrics (runs, success rate, average duration, findings)
- `GET /api/tools`: integration inventory with availability reasons
- `GET /api/models`, `PUT|DELETE /api/models/{agent}` [models.configure]: the agent `*` sets the global default
- `GET /api/evidence/{id}`, `GET /api/evidence/{id}/raw` [evidence.read_raw]: integrity-checked, and every read is audited
- `GET /api/audit`, `GET /api/audit/verify` [audit.read]
- `GET /api/overview`, `GET /api/health`

## Campaigns (awareness only)
- `GET /api/campaigns`, `GET /api/campaigns/{cid}`, `POST /api/campaigns/{cid}/recipients` [campaign.manage]
- `POST /api/campaigns/{cid}/status`: draft → approved [campaign.activate] → active → closed
- `GET /t/{token}`: public educational landing page, with no forms; `GET /t/{token}/report`: user-reported

## WebSocket
`GET /api/ws?token=<jwt>&mission_id=<optional>` streams JSON events (`message`, `task`, `mission`, `approval`, `finding`, plus `ping` keep-alives).
Leave out `mission_id` to receive every mission's events.
