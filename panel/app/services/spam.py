"""Email spam filtering service integration with rspamd."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from ..config import get_settings


def _spam_db_dir() -> Path:
    """Spam statistics and rules database."""
    d = get_settings().data_dir / "spam"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _settings_file() -> Path:
    return _spam_db_dir() / "settings.json"


def _whitelist_file() -> Path:
    return _spam_db_dir() / "whitelist.txt"


def get_rspamd_status() -> dict[str, Any]:
    """Check if rspamd is installed and running."""
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "rspamd"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        active = result.returncode == 0
    except Exception:
        active = False

    return {
        "installed": active,
        "status": "active" if active else "inactive",
        "service": "rspamd",
    }


def get_spam_settings() -> dict[str, Any]:
    """Get current spam filter settings."""
    settings_file = _settings_file()
    if settings_file.exists():
        try:
            return json.loads(settings_file.read_text())
        except Exception:
            pass

    return {
        "enable_spam_filtering": True,
        "spam_threshold": 6.0,
        "greylist_enabled": True,
        "dkim_verification": True,
        "spf_check": True,
    }


def update_spam_settings(settings: dict[str, Any]) -> dict[str, Any]:
    """Update spam filter settings."""
    settings_file = _settings_file()
    settings_file.write_text(json.dumps(settings, indent=2))

    try:
        subprocess.run(
            ["systemctl", "reload", "rspamd"],
            capture_output=True,
            timeout=10,
        )
        return {"status": "updated", "settings": settings}
    except Exception as e:
        return {"error": str(e), "settings": settings}


def get_whitelist() -> list[str]:
    """Get email whitelist."""
    wl_file = _whitelist_file()
    if wl_file.exists():
        return [line.strip() for line in wl_file.read_text().split("\n") if line.strip()]
    return []


def add_to_whitelist(email: str) -> dict[str, Any]:
    """Add email/domain to whitelist."""
    wl_file = _whitelist_file()
    whitelist = get_whitelist()
    if email not in whitelist:
        whitelist.append(email)
        wl_file.write_text("\n".join(whitelist) + "\n")
    return {"status": "added", "whitelist": whitelist}


def remove_from_whitelist(email: str) -> dict[str, Any]:
    """Remove email/domain from whitelist."""
    wl_file = _whitelist_file()
    whitelist = get_whitelist()
    if email in whitelist:
        whitelist.remove(email)
        wl_file.write_text("\n".join(whitelist) + "\n")
    return {"status": "removed", "whitelist": whitelist}


def get_spam_stats(days: int = 7) -> dict[str, Any]:
    """Get spam statistics for the last N days."""
    stats_file = _spam_db_dir() / "stats.json"

    if stats_file.exists():
        try:
            return json.loads(stats_file.read_text())
        except Exception:
            pass

    return {
        "period_days": days,
        "total_scanned": 0,
        "spam_detected": 0,
        "ham_detected": 0,
        "rejection_rate": "0%",
        "top_spammers": [],
    }


def log_spam_event(event: dict[str, Any]) -> None:
    """Log a spam detection event."""
    log_dir = _spam_db_dir()
    log_file = log_dir / "spam_log.jsonl"

    event["timestamp"] = datetime.now().isoformat()
    with open(log_file, "a") as f:
        f.write(json.dumps(event) + "\n")


def get_spam_log(limit: int = 100) -> list[dict[str, Any]]:
    """Get recent spam detection logs."""
    log_file = _spam_db_dir() / "spam_log.jsonl"
    logs = []

    if log_file.exists():
        try:
            with open(log_file) as f:
                for line in f.readlines()[-limit:]:
                    if line.strip():
                        logs.append(json.loads(line))
        except Exception:
            pass

    return logs
