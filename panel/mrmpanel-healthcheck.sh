#!/bin/bash
# Restart the panel if /health stops responding (e.g. hung under memory pressure).
set -euo pipefail

URL="${MRMPANEL_HEALTH_URL:-http://127.0.0.1:8080/health}"
TIMEOUT="${MRMPANEL_HEALTH_TIMEOUT:-20}"

if curl -fsS -m "$TIMEOUT" "$URL" >/dev/null; then
  exit 0
fi

logger -t mrmpanel-healthcheck "health check failed (${URL}), restarting mrmpanel.service"
systemctl restart mrmpanel.service
