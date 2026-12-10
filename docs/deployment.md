# Public deployment on your own domain

This guide puts REDFORGE AI on the internet at your own domain with automatic HTTPS:

| URL | Serves |
|---|---|
| `https://redforge.varmaa.me` | React command center, plus its API and live WebSocket feed |
| `https://portal.varmaa.me` | Laravel operations portal |

Caddy is the only container that publishes ports (80 and 443). PostgreSQL, Redis, the API, the worker, nginx and
the portal are reachable only on the internal Docker network. The interactive API docs (`/docs`) are not exposed.

> [!CAUTION]
> This is an offensive-security platform holding client findings and evidence. Before you expose it, read
> [Hardening](#hardening). If only you and your team need access, a private VPN such as Tailscale is safer than a
> public site.

## 1. Get a server

Any Linux VPS works: Hetzner, DigitalOcean, Vultr, AWS Lightsail, or a home server with ports 80 and 443 forwarded.

- 2 vCPU and 4 GB RAM minimum (8 GB if you run Ollama on it)
- Ubuntu 24.04 / Debian 12 or later
- A public IPv4 address (IPv6 is optional)

Install Docker:

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER && newgrp docker
```

> Scans run from this server's IP address. Make sure your engagement's rules of engagement allow testing from it,
> and that your hosting provider's acceptable-use policy allows security testing.

## 2. Point DNS at the server

At your DNS provider for `varmaa.me`, create two records:

| Type | Name | Value | TTL |
|---|---|---|---|
| A | `redforge` | `<server IPv4>` | 300 |
| A | `portal` | `<server IPv4>` | 300 |

Add matching `AAAA` records only if the server has working IPv6. If you use Cloudflare, set both records to
**DNS only** (grey cloud) so Caddy can obtain certificates directly.

Check propagation:

```bash
dig +short redforge.varmaa.me
dig +short portal.varmaa.me
```

## 3. Open the firewall

```bash
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 443/udp      # HTTP/3
sudo ufw enable
```

Port 80 must be reachable, because Let's Encrypt uses it for the HTTP-01 challenge and Caddy redirects it to HTTPS.

## 4. Configure and start

```bash
git clone https://github.com/0xDEADVrm/redforge-ai && cd redforge-ai
./scripts/init-secrets.sh                 # prints the admin password; save it
cp .env.example .env
nano .env
```

In `.env`, set:

```ini
POSTGRES_PASSWORD=<long random value>
REDFORGE_DOMAIN=redforge.varmaa.me
PORTAL_DOMAIN=portal.varmaa.me
ACME_EMAIL=<your email, for certificate expiry notices>
```

Then start it:

```bash
docker compose -f docker-compose.yml -f docker-compose.public.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.public.yml logs -f caddy   # watch certificates being issued
```

After about a minute, open `https://redforge.varmaa.me` and `https://portal.varmaa.me`, and sign in as `admin`.

Tip: `alias rf='docker compose -f docker-compose.yml -f docker-compose.public.yml'`, then use `rf ps` and `rf logs`.

## 5. The browser login gate

Both sites sit behind a second login: an HTTP basic-auth prompt shown by the browser before the app loads. Bots and
scanners never reach the application's login page. `init-secrets.sh` creates the gate and prints its credentials:

```
Edge login (browser prompt): redforge / <random password>
```

Signing in is then two steps: first the browser prompt, then your normal REDFORGE account.

```bash
./scripts/edge-auth.sh alice 'a-long-passphrase'     # set your own gate username and password
docker compose -f docker-compose.yml -f docker-compose.public.yml restart caddy
```

- Only a bcrypt hash reaches Caddy, in `secrets/edge_auth.caddy`. The plain password stays in `secrets/edge_password`
  on the server.
- Awareness-campaign landing pages (`/t/…`) are deliberately left outside the gate so campaign recipients can open
  them.
- To turn the gate off, empty the file (`: > secrets/edge_auth.caddy`) and restart Caddy.
- API scripts that call `https://redforge.varmaa.me/api/…` must send the gate credentials too, for example
  `curl -u redforge:… -H "X-Redforge-Token: <jwt>" …`. The browser app sends its session token in `X-Redforge-Token`
  so the `Authorization` header stays free for the gate.

## 6. First steps after going live

1. Sign in as `admin`, open **Settings → Users** and create personal accounts. Give each person the lowest role
   they need: viewer, analyst, operator or approver.
2. Change the admin password, or disable the bootstrap admin once you have another admin account.
3. Check that **Settings → Audit → Verify chain** reports the chain as intact.

## Alternative: Cloudflare Tunnel (no open ports)

If `varmaa.me` is on Cloudflare, you can publish REDFORGE through a **Cloudflare Tunnel** instead of opening ports
80 and 443. The `cloudflared` container dials out to Cloudflare, which serves HTTPS at its edge. This works from a home
Kali machine behind NAT, with no public IP and no firewall changes.

```
Browser ──HTTPS──▶ Cloudflare edge ──tunnel──▶ cloudflared ──HTTP──▶ Caddy (login gate, headers) ──▶ frontend / portal
```

### 1. Create the tunnel and its routes

In the Cloudflare dashboard, go to **Zero Trust → Networks → Tunnels → Create a tunnel → Cloudflared**, name it
`redforge`, and add two **public hostnames**:

| Public hostname | Service |
|---|---|
| `redforge.varmaa.me` | `HTTP` · `caddy:80` |
| `portal.varmaa.me` | `HTTP` · `caddy:80` |

Cloudflare creates the proxied DNS records automatically. Then copy the tunnel **token**: the long value after
`--token` in the install command.

### 2. Start REDFORGE with the tunnel override

```bash
./scripts/init-secrets.sh
printf '%s' '<tunnel token>' > secrets/cloudflare_tunnel_token
# .env: REDFORGE_DOMAIN=redforge.varmaa.me  PORTAL_DOMAIN=portal.varmaa.me
docker compose -f docker-compose.yml -f docker-compose.public.yml -f docker-compose.tunnel.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.public.yml -f docker-compose.tunnel.yml logs -f cloudflared   # "Registered tunnel connection"
```

In tunnel mode:

- **No ports are published.** Caddy serves plain HTTP on the internal network only (`deploy/Caddyfile.tunnel`).
- **The same protections apply.** The browser login gate, security headers, HSTS and token redaction come from
  `deploy/hardening.caddy`, shared with the direct-HTTPS mode.
- **The real visitor IP is kept.** Caddy reads Cloudflare's `CF-Connecting-IP` header, so the login lockout and the
  audit log record the visitor's IP rather than the tunnel's.
- **SSL/TLS mode:** keep the zone on **Full** or **Full (strict)**. Cloudflare-to-tunnel traffic is already encrypted
  by the tunnel itself.
- **Optional:** add a Cloudflare Access policy in front of both hostnames (Zero Trust → Access → Applications) to
  replace or complement the basic-auth gate with SSO and email one-time codes.

## Hardening

Built in:

| Control | Where |
|---|---|
| HTTPS only: HTTP redirects to HTTPS, HSTS for a year, HTTP/2 and HTTP/3 | Caddy |
| Security headers: `X-Frame-Options DENY`, `nosniff`, `no-referrer`, a CSP on the command center | Caddy and nginx |
| Login lockout: 5 failures per username or 20 per IP in 15 minutes returns `429`, and every lockout is audited | API (shared through Redis) |
| Browser login gate (HTTP basic auth) in front of both sites. Awareness-campaign pages `/t/*` stay reachable for recipients | Caddy, generated by `scripts/edge-auth.sh` |
| Portal login throttling: 10 attempts per minute | Laravel |
| Secure, HttpOnly, SameSite cookies; encrypted portal sessions | Laravel |
| Session tokens kept out of access logs (`?token=REDACTED` in Caddy; nginx logs paths without query strings) | Caddy and nginx |
| Database, Redis, API and worker not published | Compose override |
| Non-root containers; secrets supplied as Docker secrets | Images and Compose |

Recommended extras:

- **Restrict by source IP** if you work from fixed addresses. Add this inside each site block in the Caddyfile:

  ```
  @blocked not remote_ip 203.0.113.10 198.51.100.0/24
  respond @blocked 403
  ```

- **Keep it updated:** `git pull && rf up -d --build`.
- **Back up** the database and the `rfdata` volume, as described in [operations.md](operations.md#backup).

## Updating

```bash
cd redforge-ai
git pull
docker compose -f docker-compose.yml -f docker-compose.public.yml up -d --build
```

Certificates renew automatically. They are stored in the `caddy_data` volume, so keep that volume between deploys.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Caddy logs `challenge failed` or `no such host` | DNS doesn't point at this server yet, port 80 is blocked, or Cloudflare proxying is on. Check `dig` and the firewall |
| Browser shows a certificate warning | Certificates are still being issued. Check `rf logs caddy` |
| `429 too many failed attempts` | The lockout is working. Wait for the time in the message, or clear all lockouts with `docker compose -f docker-compose.yml -f docker-compose.public.yml exec redis sh -c "redis-cli --scan --pattern 'redforge:login:*' \| xargs -r redis-cli del"` |
| Live indicator stays grey | WebSocket blocked by an upstream proxy or CDN. Use DNS-only mode on Cloudflare |
| Portal links use `http://` | `APP_URL` or `TRUSTED_PROXIES` is missing. Use the public override file |
