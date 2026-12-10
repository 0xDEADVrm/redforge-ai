#!/bin/sh
# Loads APP_KEY from a Docker secret (APP_KEY_FILE) and warms Laravel's caches.
set -e
if [ -z "$APP_KEY" ] && [ -n "$APP_KEY_FILE" ] && [ -r "$APP_KEY_FILE" ]; then
  APP_KEY=$(cat "$APP_KEY_FILE"); export APP_KEY
fi
if [ -z "$APP_KEY" ]; then
  echo "APP_KEY is not set (provide APP_KEY or APP_KEY_FILE)" >&2; exit 1
fi
php artisan config:cache >/dev/null
php artisan route:cache >/dev/null
php artisan view:cache >/dev/null
exec "$@"
