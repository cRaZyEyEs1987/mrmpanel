#!/bin/bash
# Restart the panel if /health stops responding (e.g. hung under memory pressure).
set -euo pipefail

URL="${MRMPANEL_HEALTH_URL:-http://127.0.0.1:8080/health}"
TIMEOUT="${MRMPANEL_HEALTH_TIMEOUT:-20}"

# Mail TLS self-heal: at install time the real certificate almost never exists
# yet (Traefik issues it on first use), so mail starts on a temporary
# self-signed cert. Once Traefik's acme.json holds the hostname cert, export
# it into the mailserver config and restart the container — once, only when
# the exported certificate actually changes.
sync_mail_tls() {
  local data="${MRMPANEL_DATA:-/var/lib/mrmpanel}"
  local syncer="${MRMPANEL_INSTALL:-/opt/mrmpanel}/scripts/sync-mail-tls.py"
  local ssl_dir="${data}/mail/config/ssl"
  [[ -d "$ssl_dir" && -f "$syncer" ]] || return 0
  command -v docker >/dev/null 2>&1 || return 0
  local volume acme hostn before after
  volume="$(docker volume inspect mrmpanel_traefik_letsencrypt --format '{{.Mountpoint}}' 2>/dev/null || true)"
  [[ -n "$volume" ]] || return 0
  acme="${volume}/acme.json"
  [[ -f "$acme" ]] || return 0
  hostn="$(hostname -f 2>/dev/null || hostname)"
  before="$(sha256sum "${ssl_dir}/fullchain.pem" 2>/dev/null | cut -d' ' -f1 || true)"
  python3 "$syncer" "$acme" "$hostn" "$ssl_dir" >/dev/null 2>&1 || return 0
  after="$(sha256sum "${ssl_dir}/fullchain.pem" 2>/dev/null | cut -d' ' -f1 || true)"
  if [[ -n "$after" && "$before" != "$after" ]]; then
    logger -t mrmpanel-healthcheck "mail TLS certificate synced from Traefik — restarting mail container"
    docker restart mrmpanel-mail >/dev/null 2>&1 || true
  fi
}

if curl -fsS -m "$TIMEOUT" "$URL" >/dev/null; then
  sync_mail_tls || true
  exit 0
fi

logger -t mrmpanel-healthcheck "health check failed (${URL}), restarting mrmpanel.service"
systemctl restart mrmpanel.service
