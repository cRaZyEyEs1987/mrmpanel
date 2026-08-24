"""Per-site Docker logs for users and admins."""

from __future__ import annotations

import subprocess
import time
from typing import Any

from . import sites


def get_site_logs(
    site_id: str,
    username: str,
    tail: int = 200,
) -> dict[str, Any]:
    """Fetch Docker logs for a site owned by the user."""
    site = sites.site_owned_by(site_id, username)
    if not site:
        raise ValueError("Site not found or not owned by this user")

    container = str(site.get("container") or "").strip()
    if not container:
        raise ValueError("Site has no container")

    try:
        result = subprocess.run(
            ["docker", "logs", f"--tail={tail}", container],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            return {
                "ok": False,
                "error": (result.stderr or result.stdout or "docker logs failed").strip()[-500:],
                "logs": "",
                "site_id": site_id,
                "container": container,
            }
        return {
            "ok": True,
            "logs": result.stdout or "",
            "site_id": site_id,
            "container": container,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "error": "Logs fetch timed out",
            "logs": "",
            "site_id": site_id,
            "container": container,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "error": str(exc)[-500:],
            "logs": "",
            "site_id": site_id,
            "container": container,
        }


def restart_site_container(site_id: str, username: str) -> dict[str, Any]:
    """Restart a site's Docker container."""
    site = sites.site_owned_by(site_id, username)
    if not site:
        raise ValueError("Site not found or not owned by this user")

    container = str(site.get("container") or "").strip()
    if not container:
        raise ValueError("Site has no container")

    try:
        result = subprocess.run(
            ["docker", "restart", container],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            raise RuntimeError((result.stderr or result.stdout or "restart failed").strip()[-500:])
        return {
            "ok": True,
            "action": "restart",
            "site_id": site_id,
            "container": container,
            "message": f"Container restarted",
        }
    except subprocess.TimeoutExpired:
        raise RuntimeError("Restart timed out after 30s")
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(str(exc)[-500:])


def rebuild_site_container(site_id: str, username: str) -> dict[str, Any]:
    """Clear build caches and restart (forces rebuild on next start)."""
    site = sites.site_owned_by(site_id, username)
    if not site:
        raise ValueError("Site not found or not owned by this user")

    container = str(site.get("container") or "").strip()
    if not container:
        raise ValueError("Site has no container")

    files_path = sites.site_files_directory(site)
    if files_path is None:
        raise ValueError("Site files directory not found")

    try:
        subprocess.run(
            ["docker", "stop", container],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError("Stop timed out")

    import shutil
    from pathlib import Path

    cache_dirs = [
        "node_modules",
        ".next",
        ".nuxt",
        ".output",
        ".cache",
        ".vercel",
        "vendor",
        "build",
        "dist",
    ]
    cleared: list[str] = []
    for dirname in cache_dirs:
        cache_path = files_path / dirname
        if cache_path.exists():
            try:
                shutil.rmtree(cache_path, ignore_errors=True)
                cleared.append(dirname)
            except Exception:
                pass

    try:
        result = subprocess.run(
            ["docker", "start", container],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            raise RuntimeError((result.stderr or result.stdout or "start failed").strip()[-500:])
    except subprocess.TimeoutExpired:
        raise RuntimeError("Start timed out after 30s")

    return {
        "ok": True,
        "action": "rebuild",
        "site_id": site_id,
        "container": container,
        "cleared": cleared,
        "message": f"Caches cleared and container restarting",
    }
