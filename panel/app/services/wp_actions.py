"""WordPress quick actions via WP-CLI in running containers."""

from __future__ import annotations

import subprocess
from typing import Any

from . import sites


def _run_wp_cli(site_id: str, username: str, *args: str) -> dict[str, Any]:
    """Run WP-CLI command in a WordPress site container."""
    site = sites.site_owned_by(site_id, username)
    if not site:
        raise ValueError("Site not found or not owned by this user")
    if site.get("stack") != "wordpress":
        raise ValueError("Site is not WordPress")

    container = str(site.get("container") or "").strip()
    if not container:
        raise ValueError("Site has no container")

    try:
        cmd = ["docker", "exec", container, "wp"] + list(args) + ["--allow-root"]
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            error = (result.stderr or result.stdout or "Command failed").strip()[-500:]
            return {"ok": False, "error": error, "output": ""}
        return {
            "ok": True,
            "output": (result.stdout or "").strip(),
            "command": " ".join(args),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "Command timed out after 120s", "output": ""}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)[-500:], "output": ""}


def wp_cache_flush(site_id: str, username: str) -> dict[str, Any]:
    """Clear WordPress cache."""
    result = _run_wp_cli(site_id, username, "cache", "flush")
    if result["ok"]:
        result["action"] = "cache-flush"
        result["message"] = "WordPress cache flushed"
    return result


def wp_plugin_update_all(site_id: str, username: str) -> dict[str, Any]:
    """Update all WordPress plugins."""
    result = _run_wp_cli(site_id, username, "plugin", "update", "--all")
    if result["ok"]:
        result["action"] = "plugin-update"
        result["message"] = result.get("output", "Plugins updated")
    return result


def wp_theme_update_all(site_id: str, username: str) -> dict[str, Any]:
    """Update all WordPress themes."""
    result = _run_wp_cli(site_id, username, "theme", "update", "--all")
    if result["ok"]:
        result["action"] = "theme-update"
        result["message"] = result.get("output", "Themes updated")
    return result


def wp_core_update(site_id: str, username: str) -> dict[str, Any]:
    """Update WordPress core."""
    result = _run_wp_cli(site_id, username, "core", "update")
    if result["ok"]:
        result["action"] = "core-update"
        result["message"] = result.get("output", "WordPress core updated")
    return result


def wp_db_optimize(site_id: str, username: str) -> dict[str, Any]:
    """Optimize WordPress database."""
    result = _run_wp_cli(site_id, username, "db", "optimize")
    if result["ok"]:
        result["action"] = "db-optimize"
        result["message"] = result.get("output", "Database optimized")
    return result
