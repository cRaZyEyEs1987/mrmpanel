"""Scheduled backups, status, verify, retention, and optional offsite copy."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tarfile
import time
from pathlib import Path
from typing import Any

from ..config import get_settings

TIMER_UNIT = "mrmpanel-backup.timer"
SERVICE_UNIT = "mrmpanel-backup.service"
DEFAULT_SCHEDULE = "daily"
DEFAULT_RETENTION = 7


def _cfg_path() -> Path:
    return get_settings().data_dir / "backup.json"


def _status_path() -> Path:
    return get_settings().data_dir / "backup-status.json"


def _backup_root() -> Path:
    return Path(os.environ.get("MRMPANEL_BACKUP_DIR", "/var/backups/mrmpanel"))


def default_config() -> dict[str, Any]:
    return {
        "schedule": DEFAULT_SCHEDULE,
        "retention": DEFAULT_RETENTION,
        "local_dir": str(_backup_root()),
        "offsite_rsync": "",
        "offsite_s3": "",
        "enabled": True,
    }


def load_config() -> dict[str, Any]:
    path = _cfg_path()
    cfg = default_config()
    if path.exists():
        try:
            raw = json.loads(path.read_text())
            if isinstance(raw, dict):
                cfg.update(raw)
        except (OSError, json.JSONDecodeError):
            pass
    cfg["retention"] = max(1, min(90, int(cfg.get("retention") or DEFAULT_RETENTION)))
    sched = str(cfg.get("schedule") or DEFAULT_SCHEDULE).lower()
    if sched not in {"daily", "weekly", "off"}:
        sched = DEFAULT_SCHEDULE
    cfg["schedule"] = sched
    cfg["local_dir"] = str(cfg.get("local_dir") or _backup_root()).rstrip("/") or str(
        _backup_root()
    )
    cfg["offsite_rsync"] = str(cfg.get("offsite_rsync") or "").strip()
    cfg["offsite_s3"] = str(cfg.get("offsite_s3") or "").strip()
    cfg["enabled"] = bool(cfg.get("enabled", True)) and sched != "off"
    return cfg


def save_config(cfg: dict[str, Any]) -> dict[str, Any]:
    merged = default_config()
    merged.update(cfg)
    out = default_config()
    out.update(
        {
            "schedule": str(merged.get("schedule") or DEFAULT_SCHEDULE).lower(),
            "retention": int(merged.get("retention") or DEFAULT_RETENTION),
            "local_dir": str(merged.get("local_dir") or _backup_root()).rstrip("/"),
            "offsite_rsync": str(merged.get("offsite_rsync") or "").strip(),
            "offsite_s3": str(merged.get("offsite_s3") or "").strip(),
            "enabled": True,
        }
    )
    if out["schedule"] not in {"daily", "weekly", "off"}:
        out["schedule"] = DEFAULT_SCHEDULE
    out["retention"] = max(1, min(90, out["retention"]))
    out["enabled"] = out["schedule"] != "off"
    path = _cfg_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2) + "\n")
    path.chmod(0o600)
    apply_schedule(out)
    return out


def write_status(update: dict[str, Any]) -> dict[str, Any]:
    path = _status_path()
    current: dict[str, Any] = {}
    if path.exists():
        try:
            current = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            current = {}
    current.update(update)
    current["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(current, indent=2) + "\n")
    path.chmod(0o600)
    return current


def load_status() -> dict[str, Any]:
    path = _status_path()
    if not path.exists():
        return {
            "last_ok": None,
            "last_path": None,
            "last_error": None,
            "last_verify": None,
            "next_run": None,
        }
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def _systemd_available() -> bool:
    return shutil.which("systemctl") is not None and Path("/etc/systemd/system").is_dir()


def apply_schedule(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Install or disable the systemd timer for scheduled backups."""
    cfg = cfg or load_config()
    result: dict[str, Any] = {"ok": True, "schedule": cfg["schedule"]}
    if not _systemd_available():
        result["ok"] = False
        result["error"] = "systemd not available"
        return result

    unit_dir = Path("/etc/systemd/system")
    service_path = unit_dir / SERVICE_UNIT
    timer_path = unit_dir / TIMER_UNIT

    if cfg["schedule"] == "off" or not cfg.get("enabled", True):
        subprocess.run(
            ["systemctl", "disable", "--now", TIMER_UNIT],
            capture_output=True,
            text=True,
        )
        result["disabled"] = True
        write_status({"next_run": None})
        return result

    on_calendar = "*-*-* 03:15:00" if cfg["schedule"] == "daily" else "Sun *-*-* 03:15:00"
    service_path.write_text(
        "\n".join(
            [
                "[Unit]",
                "Description=mrmpanel scheduled backup",
                "After=docker.service network-online.target",
                "",
                "[Service]",
                "Type=oneshot",
                "ExecStart=/usr/sbin/mrmpanel-backup --scheduled",
                "",
            ]
        )
    )
    timer_path.write_text(
        "\n".join(
            [
                "[Unit]",
                "Description=mrmpanel backup timer",
                "",
                "[Timer]",
                f"OnCalendar={on_calendar}",
                "Persistent=true",
                "RandomizedDelaySec=10m",
                "",
                "[Install]",
                "WantedBy=timers.target",
                "",
            ]
        )
    )
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, text=True)
    r = subprocess.run(
        ["systemctl", "enable", "--now", TIMER_UNIT],
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        result["ok"] = False
        result["error"] = (r.stderr or r.stdout or "enable failed").strip()
        return result
    next_run = timer_next_run()
    write_status({"next_run": next_run})
    result["next_run"] = next_run
    return result


def timer_next_run() -> str | None:
    if not _systemd_available():
        return None
    r = subprocess.run(
        ["systemctl", "list-timers", TIMER_UNIT, "--no-legend"],
        capture_output=True,
        text=True,
    )
    if r.returncode != 0 or not r.stdout.strip():
        return None
    parts = r.stdout.strip().split()
    if len(parts) >= 3:
        return " ".join(parts[:4])
    return r.stdout.strip()[:80]


def list_archives(directory: str | None = None) -> list[dict[str, Any]]:
    root = Path(directory or load_config()["local_dir"])
    if not root.is_dir():
        return []
    rows: list[dict[str, Any]] = []
    for path in sorted(root.glob("mrmpanel-*.tar.gz"), reverse=True):
        try:
            st = path.stat()
        except OSError:
            continue
        rows.append(
            {
                "path": str(path),
                "name": path.name,
                "size": st.st_size,
                "mtime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime)),
            }
        )
    return rows


def prune_retention(directory: str | None = None, keep: int | None = None) -> list[str]:
    keep = keep if keep is not None else int(load_config()["retention"])
    archives = list_archives(directory)
    removed: list[str] = []
    for item in archives[keep:]:
        path = Path(item["path"])
        try:
            path.unlink()
            removed.append(str(path))
        except OSError:
            pass
    return removed


def verify_archive(archive: str) -> dict[str, Any]:
    """Confirm a backup tarball contains the expected roots."""
    path = Path(archive)
    if not path.is_file():
        raise FileNotFoundError(f"Archive not found: {archive}")
    required = {"manifest.json", "data/"}
    found: set[str] = set()
    members: list[str] = []
    with tarfile.open(path, "r:gz") as tar:
        for member in tar.getmembers():
            name = member.name.lstrip("./")
            members.append(name)
            if name == "manifest.json":
                found.add("manifest.json")
            if name.startswith("data/") or name == "data":
                found.add("data/")
            if name.startswith("homes/") or name == "homes":
                found.add("homes/")
            if name.startswith("volumes/") or name == "volumes":
                found.add("volumes/")
    missing = sorted(required - found)
    ok = not missing
    detail = {
        "ok": ok,
        "path": str(path),
        "missing": missing,
        "has_homes": "homes/" in found,
        "has_traefik_volume": any(
            m.startswith("volumes/traefik") or m.endswith("traefik_letsencrypt.tar.gz")
            for m in members
        ),
        "member_count": len(members),
    }
    write_status(
        {
            "last_verify": detail,
            "last_verify_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    )
    return detail


def offsite_copy(archive: str, cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = cfg or load_config()
    results: dict[str, Any] = {"ok": True, "actions": []}
    path = Path(archive)
    if not path.is_file():
        return {"ok": False, "error": f"missing archive {archive}"}

    rsync_dest = cfg.get("offsite_rsync") or ""
    if rsync_dest:
        if not shutil.which("rsync"):
            results["ok"] = False
            results["actions"].append({"kind": "rsync", "ok": False, "error": "rsync missing"})
        else:
            dest = rsync_dest if rsync_dest.endswith("/") else rsync_dest + "/"
            r = subprocess.run(
                ["rsync", "-a", str(path), dest],
                capture_output=True,
                text=True,
                timeout=3600,
            )
            results["actions"].append(
                {
                    "kind": "rsync",
                    "ok": r.returncode == 0,
                    "dest": dest,
                    "error": (r.stderr or "").strip() if r.returncode else None,
                }
            )
            if r.returncode != 0:
                results["ok"] = False

    s3_dest = cfg.get("offsite_s3") or ""
    if s3_dest:
        if not shutil.which("aws"):
            results["ok"] = False
            results["actions"].append({"kind": "s3", "ok": False, "error": "aws cli missing"})
        else:
            uri = s3_dest.rstrip("/") + "/" + path.name
            r = subprocess.run(
                ["aws", "s3", "cp", str(path), uri],
                capture_output=True,
                text=True,
                timeout=3600,
            )
            results["actions"].append(
                {
                    "kind": "s3",
                    "ok": r.returncode == 0,
                    "dest": uri,
                    "error": (r.stderr or "").strip() if r.returncode else None,
                }
            )
            if r.returncode != 0:
                results["ok"] = False
    return results


def run_backup(scheduled: bool = False) -> dict[str, Any]:
    """Invoke mrmpanel-backup, verify, prune, and optionally copy offsite."""
    cfg = load_config()
    local_dir = Path(cfg["local_dir"])
    local_dir.mkdir(parents=True, exist_ok=True)
    binary = "/usr/sbin/mrmpanel-backup"
    if not Path(binary).is_file():
        install = get_settings().stacks_dir.parent
        candidate = install / "scripts" / "mrmpanel-backup.sh"
        binary = str(candidate) if candidate.is_file() else binary

    env = os.environ.copy()
    env["MRMPANEL_BACKUP_DIR"] = str(local_dir)
    write_status({"last_error": None, "running": True, "scheduled": scheduled})
    try:
        r = subprocess.run(
            [binary, str(local_dir) + "/"],
            capture_output=True,
            text=True,
            timeout=7200,
            env=env,
        )
        if r.returncode != 0:
            err = (r.stderr or r.stdout or "backup failed").strip()
            write_status({"running": False, "last_ok": False, "last_error": err})
            raise RuntimeError(err)
        lines = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip()]
        archive = lines[-1] if lines else ""
        if not archive or not Path(archive).is_file():
            archives = list_archives(str(local_dir))
            if not archives:
                raise RuntimeError("backup finished but archive path unknown")
            archive = archives[0]["path"]
        verify = verify_archive(archive)
        if not verify.get("ok"):
            write_status(
                {
                    "running": False,
                    "last_ok": False,
                    "last_path": archive,
                    "last_error": f"verify failed: missing {verify.get('missing')}",
                }
            )
            raise RuntimeError(f"Backup verify failed: {verify.get('missing')}")
        removed = prune_retention(str(local_dir), int(cfg["retention"]))
        offsite = offsite_copy(archive, cfg)
        status = write_status(
            {
                "running": False,
                "last_ok": True,
                "last_path": archive,
                "last_error": None if offsite.get("ok") else "offsite copy failed",
                "last_success_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "pruned": removed,
                "offsite": offsite,
                "next_run": timer_next_run(),
            }
        )
        return {
            "ok": True,
            "archive": archive,
            "verify": verify,
            "status": status,
            "offsite": offsite,
        }
    except Exception as exc:
        write_status({"running": False, "last_ok": False, "last_error": str(exc)})
        raise


def dashboard_card() -> dict[str, Any]:
    cfg = load_config()
    status = load_status()
    return {
        "config": cfg,
        "status": status,
        "archives": list_archives(cfg["local_dir"])[:5],
        "timer": TIMER_UNIT,
    }


def validate_local_dir(path_str: str) -> str:
    path = Path(path_str).expanduser().resolve()
    if path == Path("/"):
        raise ValueError("Backup directory cannot be /")
    banned = {"/bin", "/boot", "/dev", "/etc", "/lib", "/proc", "/root", "/sys", "/usr"}
    if str(path) in banned or any(str(path).startswith(b + "/") for b in banned):
        raise ValueError("Backup directory path is not allowed")
    path.mkdir(parents=True, exist_ok=True)
    return str(path)
