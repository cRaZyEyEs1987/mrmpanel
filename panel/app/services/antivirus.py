"""ClamAV antivirus service for server scanning and quarantine."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from ..config import get_settings
from . import safefs

_CLAMD_UNITS = ("clamav-daemon", "clamd@scan", "clamd")
_FRESHCLAM_UNITS = ("clamav-freshclam", "freshclam")
_QUICK_TIMER = "mrmpanel-avscan-quick.timer"
_FULL_TIMER = "mrmpanel-avscan-full.timer"
_WEEKDAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")
_WEEKDAY_LABELS = {
    "sun": "Sunday",
    "mon": "Monday",
    "tue": "Tuesday",
    "wed": "Wednesday",
    "thu": "Thursday",
    "fri": "Friday",
    "sat": "Saturday",
}
_WEEKDAY_CALENDAR = {
    "sun": "Sun",
    "mon": "Mon",
    "tue": "Tue",
    "wed": "Wed",
    "thu": "Thu",
    "fri": "Fri",
    "sat": "Sat",
}
_DEFAULT_SCHEDULE = {
    "quick": {"frequency": "daily", "weekday": "sun", "hour": 3, "minute": 0},
    "full": {"frequency": "weekly", "weekday": "sun", "hour": 3, "minute": 30},
}
_EXCLUDE_DIRS = (
    "node_modules",
    ".next",
    "vendor",
    ".git",
    ".cache",
    "__pycache__",
    ".venv",
    "venv",
)


def _quarantine_dir() -> Path:
    """Quarantine directory for infected files."""
    d = get_settings().data_dir / "quarantine"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _scans_dir() -> Path:
    """Scans history directory."""
    d = get_settings().data_dir / "scans"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _run(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def _unit_exists(unit: str) -> bool:
    try:
        proc = _run(
            ["systemctl", "show", unit, "--property=LoadState", "--no-page"],
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return "LoadState=loaded" in (proc.stdout or "")


def _unit_active(unit: str) -> bool:
    try:
        return _run(["systemctl", "is-active", "--quiet", unit], timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _unit_enabled(unit: str) -> bool:
    try:
        return _run(["systemctl", "is-enabled", "--quiet", unit], timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _first_unit(candidates: tuple[str, ...]) -> str | None:
    for unit in candidates:
        if _unit_exists(unit):
            return unit
    return None


def _binary_exists(name: str) -> bool:
    try:
        return _run(["bash", "-c", f"command -v {name}"], timeout=5).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def get_clamav_status() -> dict[str, Any]:
    """Check if ClamAV is installed, enabled, and running."""
    unit = _first_unit(_CLAMD_UNITS)
    updater_unit = _first_unit(_FRESHCLAM_UNITS)
    installed = bool(unit) or _binary_exists("clamscan") or _binary_exists("clamd")
    running = _unit_active(unit) if unit else False
    enabled = _unit_enabled(unit) if unit else False
    has_freshclam = bool(updater_unit) or _binary_exists("freshclam")
    return {
        "installed": installed,
        "running": running,
        "enabled": enabled,
        "status": "active" if running else "inactive",
        "unit": unit or "clamav-daemon",
        "database_updater": "freshclam" if has_freshclam else None,
        "schedule": get_schedule_view(running=running),
    }


def _pkg_mgr() -> str | None:
    if Path("/usr/bin/dnf").exists() or Path("/bin/dnf").exists():
        return "dnf"
    if Path("/usr/bin/apt-get").exists():
        return "apt"
    if Path("/usr/bin/yum").exists():
        return "yum"
    return None


def _set_clamd_option(text: str, key: str, value: str) -> str:
    pattern = rf"^[#\t ]*{re.escape(key)}\b.*$"
    replacement = f"{key} {value}"
    if re.search(pattern, text, flags=re.M):
        return re.sub(pattern, replacement, text, count=1, flags=re.M)
    return text.rstrip() + f"\n{replacement}\n"


def _prepare_rhel_clamd() -> None:
    """RHEL/Rocky ships clamd with Example + sockets commented out; it will not start."""
    cfg = Path("/etc/clamd.d/scan.conf")
    if not cfg.is_file():
        return
    text = cfg.read_text(encoding="utf-8", errors="replace")
    text = re.sub(r"^Example\b.*$", "#Example", text, flags=re.M)
    text = _set_clamd_option(text, "LocalSocket", "/run/clamd.scan/clamd.sock")
    text = _set_clamd_option(text, "LocalSocketGroup", "virusgroup")
    text = _set_clamd_option(text, "LocalSocketMode", "660")
    text = _set_clamd_option(text, "FixStaleSocket", "yes")
    text = _set_clamd_option(text, "PidFile", "/run/clamd.scan/clamd.pid")
    text = _set_clamd_option(text, "User", "clamscan")
    cfg.write_text(text, encoding="utf-8")
    Path("/run/clamd.scan").mkdir(mode=0o710, exist_ok=True)
    try:
        shutil.chown("/run/clamd.scan", user="clamscan", group="virusgroup")
    except (LookupError, PermissionError, OSError):
        pass


def _install_clamav() -> None:
    mgr = _pkg_mgr()
    if mgr == "apt":
        upd = _run(["apt-get", "update", "-y"], timeout=300)
        if upd.returncode != 0:
            raise RuntimeError((upd.stderr or upd.stdout or "apt-get update failed")[-800:])
        inst = _run(
            ["apt-get", "install", "-y", "clamav", "clamav-daemon", "clamav-freshclam"],
            timeout=300,
        )
        if inst.returncode != 0:
            raise RuntimeError((inst.stderr or inst.stdout or "apt-get install clamav failed")[-800:])
        return
    if mgr in {"dnf", "yum"}:
        cmd = "dnf" if mgr == "dnf" else "yum"
        inst = _run([cmd, "-y", "install", "clamav", "clamd", "clamav-update"], timeout=300)
        if inst.returncode != 0:
            raise RuntimeError((inst.stderr or inst.stdout or f"{cmd} install clamav failed")[-800:])
        _prepare_rhel_clamd()
        return
    raise RuntimeError("No supported package manager found (dnf/yum/apt)")


def _systemctl(*args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return _run(["systemctl", *args], timeout=timeout)


def set_clamav_enabled(enabled: bool) -> dict[str, Any]:
    """Install if needed, then enable+start or disable+stop ClamAV."""
    if enabled:
        status = get_clamav_status()
        if not status["installed"] or not _first_unit(_CLAMD_UNITS):
            _install_clamav()
        else:
            _prepare_rhel_clamd()
        unit = _first_unit(_CLAMD_UNITS)
        updater = _first_unit(_FRESHCLAM_UNITS)
        if updater:
            proc = _systemctl("enable", "--now", updater)
            if proc.returncode != 0:
                raise RuntimeError((proc.stderr or proc.stdout or f"failed to enable {updater}")[-800:])
        if _binary_exists("freshclam"):
            _run(["freshclam"], timeout=300)
        if not unit:
            raise RuntimeError("ClamAV installed but no systemd unit was found")
        proc = _systemctl("enable", "--now", unit)
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or proc.stdout or f"failed to enable {unit}")[-800:])
        apply_schedule(enabled=True)
        return get_clamav_status()

    unit = _first_unit(_CLAMD_UNITS)
    updater = _first_unit(_FRESHCLAM_UNITS)
    errors: list[str] = []
    for name in (unit, updater):
        if not name:
            continue
        proc = _systemctl("disable", "--now", name)
        if proc.returncode != 0:
            errors.append((proc.stderr or proc.stdout or f"failed to disable {name}").strip())
    if errors and not get_clamav_status()["running"]:
        pass
    elif errors:
        raise RuntimeError("; ".join(errors)[-800:])
    apply_schedule(enabled=False)
    return get_clamav_status()


def _existing_paths(paths: list[str]) -> list[str]:
    out: list[str] = []
    for raw in paths:
        p = Path(raw)
        if p.exists():
            out.append(str(p))
    return out


def _quick_paths() -> list[str]:
    paths = ["/tmp", "/var/tmp"]
    www = Path("/var/www")
    if www.exists():
        paths.append(str(www))
    home = Path("/home")
    if home.is_dir():
        for user_home in sorted(home.iterdir()):
            if not user_home.is_dir():
                continue
            for sub in ("domains", "mail"):
                candidate = user_home / sub
                if candidate.exists():
                    paths.append(str(candidate))
        if len(paths) == (2 + (1 if www.exists() else 0)):
            paths.append(str(home))
    return _existing_paths(paths)


def _full_paths() -> list[str]:
    return _existing_paths(["/home", "/var/www", "/tmp", "/var/tmp"])


def _exclude_args() -> list[str]:
    args: list[str] = []
    for name in _EXCLUDE_DIRS:
        args.extend(["--exclude-dir", name])
    return args


def _parse_infected(output: str) -> list[dict[str, str]]:
    infected: list[dict[str, str]] = []
    for line in output.splitlines():
        if not line.endswith(" FOUND"):
            continue
        body = line[: -len(" FOUND")]
        if ": " not in body:
            continue
        path, signature = body.rsplit(": ", 1)
        infected.append({"path": path, "signature": signature})
    return infected


def _schedule_path() -> Path:
    return get_settings().data_dir / "antivirus.json"


def _normalize_job(raw: Any, default: dict[str, Any]) -> dict[str, Any]:
    data = dict(default)
    if isinstance(raw, dict):
        data.update({k: raw[k] for k in default if k in raw})
    freq = str(data.get("frequency") or "off").lower()
    if freq not in {"off", "daily", "weekly"}:
        freq = default["frequency"]
    weekday = str(data.get("weekday") or "sun").lower()[:3]
    if weekday not in _WEEKDAY_CALENDAR:
        weekday = "sun"
    try:
        hour = int(data.get("hour", default["hour"]))
        minute = int(data.get("minute", default["minute"]))
    except (TypeError, ValueError):
        hour, minute = default["hour"], default["minute"]
    hour = max(0, min(23, hour))
    minute = max(0, min(59, minute))
    return {"frequency": freq, "weekday": weekday, "hour": hour, "minute": minute}


def load_schedule() -> dict[str, Any]:
    path = _schedule_path()
    raw: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text())
            if isinstance(loaded, dict):
                raw = loaded
        except (OSError, json.JSONDecodeError):
            raw = {}
    return {
        "quick": _normalize_job(raw.get("quick"), _DEFAULT_SCHEDULE["quick"]),
        "full": _normalize_job(raw.get("full"), _DEFAULT_SCHEDULE["full"]),
    }


def save_schedule(cfg: dict[str, Any]) -> dict[str, Any]:
    cleaned = {
        "quick": _normalize_job(cfg.get("quick"), _DEFAULT_SCHEDULE["quick"]),
        "full": _normalize_job(cfg.get("full"), _DEFAULT_SCHEDULE["full"]),
    }
    path = _schedule_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cleaned, indent=2) + "\n")
    return cleaned


def _job_label(job: dict[str, Any]) -> str:
    if job["frequency"] == "off":
        return "Off"
    stamp = f"{job['hour']:02d}:{job['minute']:02d}"
    if job["frequency"] == "daily":
        return f"Daily {stamp}"
    return f"{_WEEKDAY_LABELS[job['weekday']]} {stamp}"


def _job_calendar(job: dict[str, Any]) -> str | None:
    if job["frequency"] == "off":
        return None
    stamp = f"{job['hour']:02d}:{job['minute']:02d}:00"
    if job["frequency"] == "daily":
        return f"*-*-* {stamp}"
    return f"{_WEEKDAY_CALENDAR[job['weekday']]} *-*-* {stamp}"


def get_schedule_view(*, running: bool | None = None) -> dict[str, Any]:
    cfg = load_schedule()
    if running is None:
        running = bool(get_clamav_status().get("running"))
    any_on = any(cfg[kind]["frequency"] != "off" for kind in ("quick", "full"))
    return {
        "active": bool(running and any_on),
        "quick": _job_label(cfg["quick"]),
        "full": _job_label(cfg["full"]),
        "quick_job": cfg["quick"],
        "full_job": cfg["full"],
        "weekdays": [
            {"id": key, "label": _WEEKDAY_LABELS[key]} for key in _WEEKDAYS
        ],
    }


def apply_schedule(*, enabled: bool | None = None) -> dict[str, Any]:
    """Install scan timers from saved settings, only while ClamAV is enabled."""
    cfg = load_schedule()
    if enabled is None:
        enabled = bool(get_clamav_status().get("running"))
    unit_dir = Path("/etc/systemd/system")
    wrapper = Path("/usr/sbin/mrmpanel-avscan")
    result = {
        "ok": True,
        "enabled": enabled,
        "quick": _job_label(cfg["quick"]),
        "full": _job_label(cfg["full"]),
    }
    if not shutil.which("systemctl") or not unit_dir.is_dir():
        result["ok"] = False
        result["error"] = "systemd not available"
        return result

    if not enabled:
        for unit in (_QUICK_TIMER, _FULL_TIMER):
            subprocess.run(
                ["systemctl", "disable", "--now", unit],
                capture_output=True,
                text=True,
            )
        result["active"] = False
        return result

    src = get_settings().stacks_dir.parent / "scripts" / "mrmpanel-avscan.sh"
    if src.is_file():
        shutil.copyfile(src, wrapper)
        wrapper.chmod(0o755)

    if not wrapper.is_file():
        result["ok"] = False
        result["error"] = "mrmpanel-avscan helper is missing"
        return result

    jobs = (
        ("quick", cfg["quick"], "mrmpanel scheduled ClamAV quick scan"),
        ("full", cfg["full"], "mrmpanel scheduled ClamAV full scan"),
    )
    for kind, job, desc in jobs:
        calendar = _job_calendar(job)
        unit = f"mrmpanel-avscan-{kind}.timer"
        if not calendar:
            subprocess.run(
                ["systemctl", "disable", "--now", unit],
                capture_output=True,
                text=True,
            )
            continue
        service = unit_dir / f"mrmpanel-avscan-{kind}.service"
        timer = unit_dir / f"mrmpanel-avscan-{kind}.timer"
        service.write_text(
            "\n".join(
                [
                    "[Unit]",
                    f"Description={desc}",
                    "After=network-online.target",
                    "",
                    "[Service]",
                    "Type=oneshot",
                    "Nice=10",
                    "IOSchedulingClass=idle",
                    f"ExecStart={wrapper} --{kind}",
                    "",
                ]
            )
        )
        timer.write_text(
            "\n".join(
                [
                    "[Unit]",
                    f"Description={desc} timer",
                    "",
                    "[Timer]",
                    f"OnCalendar={calendar}",
                    "Persistent=true",
                    "RandomizedDelaySec=15m",
                    "",
                    "[Install]",
                    "WantedBy=timers.target",
                    "",
                ]
            )
        )
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, text=True)
    for kind, job, _desc in jobs:
        unit = f"mrmpanel-avscan-{kind}.timer"
        if job["frequency"] == "off":
            continue
        r = subprocess.run(
            ["systemctl", "enable", "--now", unit],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            result["ok"] = False
            result["error"] = (r.stderr or r.stdout or f"enable {unit} failed").strip()
            return result
    result["active"] = any(job["frequency"] != "off" for job in (cfg["quick"], cfg["full"]))
    return result


def update_schedule(quick: dict[str, Any], full: dict[str, Any]) -> dict[str, Any]:
    save_schedule({"quick": quick, "full": full})
    return apply_schedule()


def _parse_clock(value: str, default_hour: int, default_minute: int) -> tuple[int, int]:
    raw = (value or "").strip()
    if ":" in raw:
        hour_s, minute_s = raw.split(":", 1)
        try:
            return max(0, min(23, int(hour_s))), max(0, min(59, int(minute_s)))
        except ValueError:
            pass
    return default_hour, default_minute


def schedule_from_form(form: dict[str, str]) -> dict[str, Any]:
    defaults = load_schedule()
    out: dict[str, Any] = {}
    for kind in ("quick", "full"):
        hour, minute = _parse_clock(
            form.get(f"{kind}_time", ""),
            defaults[kind]["hour"],
            defaults[kind]["minute"],
        )
        out[kind] = {
            "frequency": form.get(f"{kind}_frequency", defaults[kind]["frequency"]),
            "weekday": form.get(f"{kind}_weekday", defaults[kind]["weekday"]),
            "hour": hour,
            "minute": minute,
        }
    return out


def sync_schedule() -> dict[str, Any]:
    """Match timers to the current ClamAV enable state (used on upgrade)."""
    return apply_schedule()


def run_scheduled_scan(scan_type: str) -> dict[str, Any]:
    """Run a scheduled scan only if ClamAV is currently enabled."""
    status = get_clamav_status()
    if not status.get("running"):
        return {"skipped": True, "reason": "ClamAV is disabled"}
    return start_scan(scan_type=scan_type, scheduled=True, quarantine=True)


def start_scan(
    *,
    scan_type: str = "full",
    paths: list[str] | None = None,
    scheduled: bool = False,
    quarantine: bool = False,
) -> dict[str, Any]:
    """
    Start a ClamAV scan.
    scan_type: "full" (all user sites) or "quick" (common malware locations)
    paths: Optional list of specific paths to scan
    """
    kind = "full" if scan_type == "full" else "quick"
    scan_id = f"scan_{int(time.time())}"
    targets = _existing_paths(paths) if paths else (_full_paths() if kind == "full" else _quick_paths())
    timeout = 14400 if kind == "full" else 1800
    infected: list[dict[str, str]] = []
    error: str | None = None
    if not shutil.which("clamscan"):
        error = "clamscan is not installed"
        output = ""
    elif not targets:
        error = "No scan paths found"
        output = ""
    else:
        cmd = ["clamscan", "-r", "-i", "--no-summary", *_exclude_args(), *targets]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            output = (proc.stdout or "") + "\n" + (proc.stderr or "")
            infected = _parse_infected(output)
        except subprocess.TimeoutExpired:
            error = "Scan timed out"
            output = ""
        except Exception as exc:
            error = str(exc)
            output = ""

    quarantined: list[dict[str, Any]] = []
    if quarantine and infected:
        for item in infected:
            q = quarantine_file(item["path"])
            quarantined.append({**item, "quarantine": q})

    scan_result = {
        "scan_id": scan_id,
        "timestamp": datetime.now().isoformat(),
        "scan_type": kind,
        "scheduled": scheduled,
        "paths": targets,
        "infected": infected,
        "quarantined": quarantined,
        "error": error,
    }
    (_scans_dir() / f"{scan_id}.json").write_text(json.dumps(scan_result, indent=2))
    return {
        "scan_id": scan_id,
        "status": "failed" if error else "completed",
        "timestamp": scan_result["timestamp"],
        "infected_files": len(infected),
        "scheduled": scheduled,
        "error": error,
    }


def list_scans(limit: int = 20) -> list[dict[str, Any]]:
    """List recent scans."""
    scans = []
    for scan_file in sorted(_scans_dir().glob("scan_*.json"), reverse=True)[:limit]:
        try:
            data = json.loads(scan_file.read_text())
            infected = data.get("infected", [])
            infected_count = len(infected) if isinstance(infected, list) else int(infected or 0)
            scans.append({
                "scan_id": data.get("scan_id"),
                "timestamp": data.get("timestamp"),
                "scan_type": data.get("scan_type"),
                "scheduled": bool(data.get("scheduled")),
                "infected": infected_count,
            })
        except Exception:
            pass
    return scans


def get_scan_details(scan_id: str) -> dict[str, Any] | None:
    """Get detailed results of a specific scan."""
    scan_file = _scans_dir() / f"{scan_id}.json"
    if not scan_file.exists():
        return None
    try:
        return json.loads(scan_file.read_text())
    except Exception:
        return None


def quarantine_file(file_path: str) -> dict[str, Any]:
    """Move an infected file to quarantine."""
    try:
        src = Path(file_path)
        if not src.exists():
            return {"error": "File not found"}

        qdir = _quarantine_dir()
        quarantine_name = f"{int(time.time())}_{src.name}"
        dst = qdir / quarantine_name

        try:
            src.relative_to(get_settings().home_root)
        except ValueError:
            src.rename(dst)
        else:
            # Inside a hosting home: do not let a swapped-in link redirect the move.
            # Copy then remove: site folders are separate mounts, so a rename fails.
            data = safefs.read_bytes(src)
            dst.touch(mode=0o600)
            dst.write_bytes(data)
            safefs.unlink(src)
        return {
            "status": "quarantined",
            "original_path": str(src),
            "quarantine_path": str(dst),
        }
    except Exception as e:
        return {"error": str(e)}


def list_quarantine() -> list[dict[str, Any]]:
    """List quarantined files."""
    files = []
    for qfile in _quarantine_dir().glob("*_*"):
        files.append({
            "name": qfile.name,
            "size": qfile.stat().st_size,
            "quarantined_at": datetime.fromtimestamp(
                qfile.stat().st_mtime
            ).isoformat(),
        })
    return sorted(files, key=lambda x: x["quarantined_at"], reverse=True)


def delete_quarantined_file(filename: str) -> dict[str, Any]:
    """Permanently delete a quarantined file."""
    try:
        qfile = _quarantine_dir() / filename
        if not qfile.exists() or ".." in filename:
            return {"error": "Invalid file"}
        qfile.unlink()
        return {"status": "deleted"}
    except Exception as e:
        return {"error": str(e)}
