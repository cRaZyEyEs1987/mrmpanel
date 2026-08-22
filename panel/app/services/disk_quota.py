"""OS-level disk quota helpers (XFS project or soft fallback)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..config import get_settings, load_features
from .users import user_home


def filesystem_for(path: Path) -> dict[str, Any]:
    """Return fstype and whether hard quotas look available."""
    path = path.resolve()
    try:
        st = os.statvfs(path)
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    fstype = ""
    # Parse /proc/mounts for the longest matching mount
    mount = "/"
    try:
        best = ""
        with open("/proc/mounts", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 3:
                    continue
                mnt, fs = parts[1], parts[2]
                if str(path).startswith(mnt.rstrip("/") + "/") or str(path) == mnt:
                    if len(mnt) >= len(best):
                        best = mnt
                        fstype = fs
                        mount = mnt
    except OSError:
        pass
    hard = False
    detail = "soft"
    if fstype == "xfs" and shutil.which("xfs_quota"):
        hard = True
        detail = "xfs_quota"
    elif fstype in {"ext4", "ext3"} and shutil.which("setquota"):
        # Only claim hard if usrquota mount option present
        try:
            with open("/proc/mounts", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) >= 4 and parts[1] == mount and "usrquota" in parts[3]:
                        hard = True
                        detail = "usrquota"
                        break
        except OSError:
            pass
    return {
        "ok": True,
        "path": str(path),
        "mount": mount,
        "fstype": fstype or "unknown",
        "hard_available": hard,
        "mode": detail if hard else "soft",
        "blocks": st.f_blocks,
    }


def apply_user_disk_quota(username: str, disk_gb: float | int | None) -> dict[str, Any]:
    """Apply hard quota when possible; otherwise report soft-only."""
    home = user_home(username)
    info = filesystem_for(home)
    result: dict[str, Any] = {
        "username": username,
        "disk_gb": disk_gb,
        "mode": info.get("mode") or "soft",
        "hard_available": bool(info.get("hard_available")),
        "applied": False,
    }
    if disk_gb is None:
        result["cleared"] = _clear_quota(username, info)
        return result
    limit_kb = int(float(disk_gb) * 1024 * 1024)
    if not info.get("hard_available"):
        result["warning"] = (
            "Filesystem does not support hard quotas here; "
            "panel soft limits (du) still block new sites when over quota."
        )
        return result
    if info.get("mode") == "xfs_quota":
        # Project quota requires setup; fall back to user quota on XFS if usrquota enabled
        # Use setquota-compatible soft/hard in KB when available
        if shutil.which("setquota"):
            r = subprocess.run(
                ["setquota", "-u", username, "0", str(limit_kb), "0", "0", info["mount"]],
                capture_output=True,
                text=True,
            )
            result["applied"] = r.returncode == 0
            if r.returncode != 0:
                result["error"] = (r.stderr or r.stdout or "setquota failed").strip()
                result["mode"] = "soft"
                result["warning"] = result["error"]
            return result
        result["warning"] = "xfs_quota tools present but setquota missing; using soft limits"
        result["mode"] = "soft"
        return result
    if info.get("mode") == "usrquota" and shutil.which("setquota"):
        r = subprocess.run(
            ["setquota", "-u", username, "0", str(limit_kb), "0", "0", info["mount"]],
            capture_output=True,
            text=True,
        )
        result["applied"] = r.returncode == 0
        if r.returncode != 0:
            result["error"] = (r.stderr or r.stdout or "setquota failed").strip()
            result["mode"] = "soft"
        return result
    result["mode"] = "soft"
    return result


def _clear_quota(username: str, info: dict[str, Any]) -> bool:
    if not info.get("hard_available") or not shutil.which("setquota"):
        return False
    r = subprocess.run(
        ["setquota", "-u", username, "0", "0", "0", "0", info["mount"]],
        capture_output=True,
        text=True,
    )
    return r.returncode == 0


def quota_status_for_user(username: str) -> dict[str, Any]:
    from . import plans as plans_svc

    view = plans_svc.user_quota_view(username)
    home = user_home(username)
    fs = filesystem_for(home)
    return {
        **view,
        "filesystem": fs,
        "enforcement": "hard" if fs.get("hard_available") else "soft",
        "enforcement_note": (
            "OS disk quota enforced when the home filesystem has usrquota/setquota."
            if fs.get("hard_available")
            else "Soft panel limit via du; new sites blocked when over disk_gb."
        ),
    }


def sync_all_user_quotas() -> list[dict[str, Any]]:
    from . import plans as plans_svc
    from .users import list_hosting_users

    out: list[dict[str, Any]] = []
    for user in list_hosting_users():
        username = user["username"]
        view = plans_svc.user_quota_view(username)
        limit = view.get("limits", {}).get("disk_gb")
        out.append(apply_user_disk_quota(username, limit))
    return out
