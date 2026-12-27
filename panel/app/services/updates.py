"""Host OS package updates and mrmpanel release upgrade checks."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import httpx

from ..config import get_settings, load_features
from . import deploy_jobs

DEFAULT_MIRROR = "https://mrmpanel.hostingandstuff.online"
CACHE_TTL_SEC = 300
_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _cache_path() -> Path:
    d = get_settings().data_dir / "cache"
    d.mkdir(parents=True, exist_ok=True)
    return d / "updates.json"


def _read_cache() -> dict[str, Any] | None:
    path = _cache_path()
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    checked = float(data.get("checked_at") or 0)
    if time.time() - checked > CACHE_TTL_SEC:
        return None
    return data


def _write_cache(data: dict[str, Any]) -> None:
    data = {**data, "checked_at": time.time()}
    path = _cache_path()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    tmp.replace(path)


def _run(cmd: list[str], timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def parse_version(value: str) -> tuple[int, int, int] | None:
    m = _VERSION_RE.search(value or "")
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def version_newer(remote: str, local: str) -> bool:
    a = parse_version(remote)
    b = parse_version(local)
    if not a or not b:
        return False
    return a > b


def detect_pkg_mgr() -> str | None:
    if Path("/usr/bin/dnf").exists() or Path("/bin/dnf").exists():
        return "dnf"
    if Path("/usr/bin/yum").exists():
        return "yum"
    if Path("/usr/bin/apt-get").exists():
        return "apt"
    return None


def _os_id() -> str:
    path = Path("/etc/os-release")
    if not path.exists():
        return "linux"
    text = path.read_text()
    for key in ("PRETTY_NAME", "NAME"):
        m = re.search(rf'^{key}="?([^"\n]+)"?', text, re.M)
        if m:
            return m.group(1).strip()
    return "linux"


def check_os_updates() -> dict[str, Any]:
    mgr = detect_pkg_mgr()
    base = {
        "manager": mgr or "unknown",
        "os": _os_id(),
        "available": 0,
        "packages": [],
        "up_to_date": True,
        "error": None,
        "detail": "",
    }
    if not mgr:
        base["error"] = "No supported package manager (dnf/yum/apt)"
        base["detail"] = base["error"]
        return base
    try:
        if mgr in {"dnf", "yum"}:
            proc = _run([mgr, "check-update", "-q"], timeout=180)
            # dnf: 100 = updates available, 0 = none, other = error
            lines = [
                ln.strip()
                for ln in (proc.stdout or "").splitlines()
                if ln.strip() and not ln.startswith("Last metadata")
            ]
            # Filter header-ish lines
            pkgs = [
                ln.split()[0]
                for ln in lines
                if ln and not ln.startswith("Obsoleting") and " " in ln
            ]
            if proc.returncode == 100 or pkgs:
                base["available"] = len(pkgs) or max(1, len(lines))
                base["packages"] = pkgs[:40]
                base["up_to_date"] = False
                base["detail"] = f"{base['available']} package update(s) available"
            elif proc.returncode == 0:
                base["detail"] = "Host OS packages are up to date"
            else:
                err = (proc.stderr or proc.stdout or "").strip()
                base["error"] = err[-400:] or f"{mgr} check-update failed"
                base["detail"] = base["error"]
        else:
            _run(["apt-get", "update", "-qq"], timeout=180)
            proc = _run(
                ["apt", "list", "--upgradable"],
                timeout=120,
            )
            lines = [
                ln.strip()
                for ln in (proc.stdout or "").splitlines()
                if ln.strip() and not ln.startswith("Listing")
            ]
            pkgs = [ln.split("/", 1)[0] for ln in lines if "/" in ln]
            base["available"] = len(pkgs)
            base["packages"] = pkgs[:40]
            base["up_to_date"] = len(pkgs) == 0
            base["detail"] = (
                "Host OS packages are up to date"
                if base["up_to_date"]
                else f"{base['available']} package update(s) available"
            )
            if proc.returncode not in (0,):
                err = (proc.stderr or "").strip()
                if err and not pkgs:
                    base["error"] = err[-400:]
                    base["detail"] = base["error"]
    except (OSError, subprocess.SubprocessError) as exc:
        base["error"] = str(exc)
        base["detail"] = str(exc)
    return base


def mirror_url() -> str:
    return (
        os.environ.get("MRMPANEL_MIRROR")
        or DEFAULT_MIRROR
    ).rstrip("/")


GITHUB_REPO = "cRaZyEyEs1987/mrmpanel"


def installer_script_url(version: str = "") -> str:
    """URL of the bootstrap install.sh executed for in-panel upgrades.

    Defaults to the canonical copy in the GitHub repo — the mirror site's
    static copy no longer needs to be kept in sync for upgrades to work.
    MRMPANEL_INSTALLER_URL overrides fully (custom mirrors/forks).
    """
    override = os.environ.get("MRMPANEL_INSTALLER_URL", "").strip()
    if override:
        return override
    # The installer of a tagged release, never the development branch.
    ref = f"v{version}" if parse_version(version) else "main"
    return f"https://raw.githubusercontent.com/{GITHUB_REPO}/{ref}/install.sh"


def _fetch_github_version() -> str | None:
    """Latest version from GitHub releases (falling back to tags).

    This is the primary update channel: the public mirror no longer carries
    machine-readable version markup, while GitHub tags every release.
    """
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "mrmpanel-update-checker",
    }
    found: list[tuple[tuple[int, int, int], str]] = []
    with httpx.Client(timeout=15.0, follow_redirects=True, headers=headers) as client:
        try:
            r = client.get(f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest")
            if r.status_code == 200:
                tag = str(r.json().get("tag_name") or "").strip().lstrip("v")
                parsed = parse_version(tag)
                if parsed:
                    found.append((parsed, tag))
        except httpx.HTTPError:
            pass
        try:
            r = client.get(f"https://api.github.com/repos/{GITHUB_REPO}/tags?per_page=30")
            if r.status_code == 200:
                for item in r.json():
                    tag = str(item.get("name") or "").strip().lstrip("v")
                    parsed = parse_version(tag)
                    if parsed:
                        found.append((parsed, tag))
        except httpx.HTTPError:
            pass
    if not found:
        return None
    # Releases and tags can diverge: tags exist for every release while the
    # GitHub release-objects page is manual. Trust whichever is newer.
    found.sort()
    return found[-1][1]


def fetch_mirror_version() -> dict[str, Any]:
    """Detect the latest available mrmpanel version.

    Tries GitHub first, then falls back to scraping the legacy mirror page
    for installs pinned to a custom MRMPANEL_MIRROR.
    """
    out: dict[str, Any] = {
        "mirror": mirror_url(),
        "latest": None,
        "error": None,
    }
    try:
        latest = _fetch_github_version()
        if latest:
            out["latest"] = latest
            return out
    except Exception as exc:  # noqa: BLE001
        out["error"] = str(exc)

    url = f"{mirror_url()}/"
    try:
        with httpx.Client(timeout=15.0, follow_redirects=True) as client:
            r = client.get(url)
            r.raise_for_status()
            text = r.text
        m = re.search(
            r"Release\s*<strong>\s*([0-9]+\.[0-9]+\.[0-9]+)\s*</strong>",
            text,
            re.I,
        )
        if not m:
            m = re.search(r"\b([0-9]+\.[0-9]+\.[0-9]+)\b", text)
        if m:
            out["latest"] = m.group(1)
        elif not out["error"]:
            out["error"] = "Could not determine latest release version"
    except Exception as exc:  # noqa: BLE001
        if not out["error"]:
            out["error"] = str(exc)
    return out


def check_panel_updates() -> dict[str, Any]:
    features = load_features()
    current = str(features.get("version") or "").strip()
    remote = fetch_mirror_version()
    latest = remote.get("latest")
    newer = bool(latest and current and version_newer(str(latest), current))
    detail = ""
    if remote.get("error"):
        detail = str(remote["error"])
    elif not latest:
        detail = "Mirror version unknown"
    elif newer:
        detail = f"Update available: v{current} → v{latest}"
    else:
        detail = f"mrmpanel is current (v{current or '—'})"
    return {
        "current": current or None,
        "latest": latest,
        "mirror": remote.get("mirror"),
        "update_available": newer,
        "detail": detail,
        "error": remote.get("error"),
    }


_refresh_lock = threading.Lock()
_refreshing = False


def _refresh_cache() -> None:
    global _refreshing
    try:
        os_st = check_os_updates()
        panel_st = check_panel_updates()
        _write_cache(
            {
                "os": os_st,
                "panel": panel_st,
                "cached": False,
                "checked_at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
        )
    finally:
        with _refresh_lock:
            _refreshing = False


def updates_refreshing() -> bool:
    with _refresh_lock:
        return _refreshing


def _kick_refresh() -> bool:
    """Start a background cache rebuild unless one is already running."""
    global _refreshing
    with _refresh_lock:
        if _refreshing:
            return False
        _refreshing = True
    threading.Thread(target=_refresh_cache, daemon=True).start()
    return True


def updates_status(*, refresh: bool = False) -> dict[str, Any]:
    """Cached update state — never blocks the caller on package manager or
    network checks. A refresh request (or a missing cache) kicks off a
    background rebuild; the dashboard reloads itself when it finishes."""
    cached = _read_cache()
    if cached and not refresh:
        cached["cached"] = True
        cached["checking"] = updates_refreshing()
        return cached
    _kick_refresh()
    if cached:
        cached["cached"] = True
        cached["checking"] = True
        return cached
    return {
        "os": {
            "detail": "Checking for updates…",
            "up_to_date": True,
            "available": 0,
            "packages": [],
            "error": None,
        },
        "panel": {
            "detail": "Checking for updates…",
            "update_available": False,
            "error": None,
        },
        "cached": False,
        "checking": True,
        "checked_at_iso": None,
    }


def _feature_install_flags(features: dict[str, Any]) -> list[str]:
    flags: list[str] = []
    mapping = (
        ("web", "--web"),
        ("mail", "--mail"),
        ("mariadb", "--mariadb"),
        ("postgres", "--postgres"),
        ("dns", "--dns"),
    )
    for key, flag in mapping:
        if features.get(key):
            flags.append(flag)
    if not flags:
        flags.append("--web")
    flags.extend(["--force", "--non-interactive"])
    hostname = str(features.get("hostname") or "").strip()
    if hostname:
        flags.extend(["--hostname", hostname])
    return flags


def run_os_upgrade(progress: deploy_jobs.ProgressFn) -> dict[str, Any]:
    mgr = detect_pkg_mgr()
    if not mgr:
        raise RuntimeError("No supported package manager")
    progress("Starting host OS package upgrade…", 5)
    if mgr in {"dnf", "yum"}:
        cmd = [mgr, "-y", "upgrade"]
    else:
        progress("Refreshing apt indexes…", 10)
        upd = _run(["apt-get", "update", "-y"], timeout=300)
        if upd.returncode != 0:
            raise RuntimeError((upd.stderr or upd.stdout or "apt-get update failed")[-800:])
        cmd = [
            "env",
            "DEBIAN_FRONTEND=noninteractive",
            "apt-get",
            "-y",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            "upgrade",
        ]
    progress(f"Running: {' '.join(cmd)}", 10)
    log_dir = get_settings().data_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    raw_log = log_dir / f"os-upgrade-{int(time.time())}.log"
    lines: list[str] = []
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    with raw_log.open("w") as lf:
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.rstrip("\n")
            lf.write(line + "\n")
            lf.flush()
            if not line.strip():
                continue
            lines.append(line)
            # creep the bar forward so long transactions look alive;
            # exact completion is impossible to know mid-stream
            est = min(90, 10 + len(lines) // 15)
            progress(line[:240], est)
    try:
        proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    out = "\n".join(lines)
    if proc.returncode != 0:
        raise RuntimeError(out[-800:] or f"{mgr} upgrade failed")
    progress("Host OS upgrade finished", 100)
    # Invalidate cache
    try:
        _cache_path().unlink(missing_ok=True)
    except OSError:
        pass
    return {"ok": True, "manager": mgr, "log_tail": out[-1500:]}


def run_panel_upgrade(progress: deploy_jobs.ProgressFn) -> dict[str, Any]:
    features = load_features()
    mirror = mirror_url()
    flags = _feature_install_flags(features)
    data_dir = get_settings().data_dir
    secrets = data_dir / "secrets" / "admin_password"
    if not secrets.is_file():
        raise RuntimeError("Admin password file missing — cannot run non-interactive upgrade")

    target = _fetch_github_version()
    if not target and not os.environ.get("MRMPANEL_INSTALLER_URL"):
        raise RuntimeError("Could not find the latest release on GitHub. Try again later.")

    progress("Backing up panel before upgrade…", 5)
    backup = _run(["mrmpanel-backup"], timeout=600)
    if backup.returncode != 0:
        raise RuntimeError(
            (backup.stderr or backup.stdout or "mrmpanel-backup failed")[-800:]
        )
    backup_path = (backup.stdout or "").strip().splitlines()[-1] if backup.stdout else ""
    progress(f"Backup ready: {backup_path or 'ok'}", 30)

    log_dir = data_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "panel-upgrade.log"
    script = data_dir / "cache" / "panel-upgrade.sh"
    script.parent.mkdir(parents=True, exist_ok=True)
    flag_str = " ".join(shlex.quote(f) for f in flags)
    script.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"exec >>{shlex.quote(str(log_file))} 2>&1\n"
        "echo \"=== panel upgrade $(date -u +%Y-%m-%dT%H:%M:%SZ) ===\"\n"
        f"export MRMPANEL_MIRROR={shlex.quote(mirror)}\n"
        f"export MRMPANEL_ADMIN_PASSWORD=\"$(tr -d '\\n' < {shlex.quote(str(secrets))})\"\n"
        f"export MRMPANEL_VERSION={shlex.quote(target or 'latest')}\n"
        "sleep 2\n"
        f'curl -fsSL {shlex.quote(installer_script_url(target or ""))} | bash -s -- {flag_str}\n'
        "echo \"=== upgrade finished $(date -u +%Y-%m-%dT%H:%M:%SZ) ===\"\n"
    )
    script.chmod(0o700)
    progress("Launching upgrade outside the panel process (service will restart)…", 70)
    # Its own unit: restarting the panel service must not kill the upgrade.
    started = _run(
        ["systemd-run", "--collect", f"--unit=mrmpanel-upgrade-{int(time.time())}", "bash", str(script)],
        timeout=30,
    )
    if started.returncode != 0:
        raise RuntimeError((started.stderr or "systemd-run failed")[-500:])
    try:
        _cache_path().unlink(missing_ok=True)
    except OSError:
        pass
    progress(
        "Upgrade started — wait about a minute, then refresh. Log: "
        f"{log_file}",
        100,
    )
    return {
        "ok": True,
        "detached": True,
        "backup": backup_path,
        "log": str(log_file),
    }


def start_os_upgrade_job() -> dict[str, Any]:
    job = deploy_jobs.create_job("os_upgrade", {})

    def work(progress: deploy_jobs.ProgressFn) -> dict[str, Any]:
        return run_os_upgrade(progress)

    deploy_jobs.run_in_background(job["id"], work)
    return job


def start_panel_upgrade_job() -> dict[str, Any]:
    job = deploy_jobs.create_job("panel_upgrade", {})

    def work(progress: deploy_jobs.ProgressFn) -> dict[str, Any]:
        return run_panel_upgrade(progress)

    deploy_jobs.run_in_background(job["id"], work)
    return job
