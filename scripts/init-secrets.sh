#!/usr/bin/env bash
# Creates ./secrets with strong random values (never committed). Re-running keeps existing files.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p secrets && chmod 700 secrets   # the directory keeps other host users out
# Files are 0644 so the non-root container user (uid 10001) can read the bind-mounted secrets.
chmod 644 secrets/* 2>/dev/null || true
gen() { [ -s "secrets/$1" ] || { head -c 48 /dev/urandom | base64 | tr -d '\n/+=' | head -c "$2" > "secrets/$1"; chmod 644 "secrets/$1"; echo "created secrets/$1"; }; }
gen jwt_secret 64
gen admin_password 24
gen zap_api_key 32
# Laravel portal encryption key (base64:<32 random bytes>)
[ -s secrets/portal_app_key ] || { printf 'base64:%s' "$(head -c 32 /dev/urandom | base64 | tr -d '\n')" > secrets/portal_app_key; chmod 644 secrets/portal_app_key; echo "created secrets/portal_app_key"; }
for f in nvd_api_key ldap_bind_password cloudflare_tunnel_token; do [ -e "secrets/$f" ] || { : > "secrets/$f"; chmod 644 "secrets/$f"; echo "created empty secrets/$f (optional)"; }; done
./scripts/edge-auth.sh
echo
echo "Initial admin user: admin / $(cat secrets/admin_password)"
echo "Change it after first login (Settings → Users)."
