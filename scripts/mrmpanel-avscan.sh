#!/usr/bin/env bash
# Scheduled ClamAV helper. Does nothing unless ClamAV is enabled.
set -euo pipefail

KIND="quick"
if [[ "${1:-}" == "--full" || "${1:-}" == "full" ]]; then
  KIND="full"
fi

INSTALL_ROOT="${MRMPANEL_INSTALL:-/opt/mrmpanel}"
DATA_ROOT="${MRMPANEL_DATA:-/var/lib/mrmpanel}"
PANEL_PY="${INSTALL_ROOT}/panel/.venv/bin/python"
[[ -x "$PANEL_PY" ]] || PANEL_PY=python3

export PYTHONPATH="${INSTALL_ROOT}/panel${PYTHONPATH:+:$PYTHONPATH}"
export MRMPANEL_DATA="${DATA_ROOT}"
export MRMPANEL_FEATURES="${MRMPANEL_FEATURES:-${DATA_ROOT}/features.json}"
export MRMPANEL_STACKS="${MRMPANEL_STACKS:-${INSTALL_ROOT}/stacks}"

exec "$PANEL_PY" - "$KIND" <<'PY'
import sys
from app.services import antivirus

kind = sys.argv[1] if len(sys.argv) > 1 else "quick"
result = antivirus.run_scheduled_scan(kind)
if result.get("skipped"):
    print(f"skipped: {result.get('reason')}")
    raise SystemExit(0)
if result.get("error"):
    print(result["error"], file=sys.stderr)
    raise SystemExit(1)
print(f"{result.get('scan_id')} infected={result.get('infected_files', 0)}")
PY
