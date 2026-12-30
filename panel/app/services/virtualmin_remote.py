"""Fetch backups straight from a Virtualmin server over SSH, and take uploads.

The panel signs in with its own key, which the admin adds to the old server, so
no password for that server is ever typed into or stored by the panel.
"""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

from . import virtualmin_import as vm

_HOST = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?")
_DOMAIN = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")
_UPLOAD_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.tar\.gz")
MAX_CHUNK = 16 * 1024 * 1024
_KEEP_FREE = 1024 * 1024 * 1024


def _dir() -> Path:
    path = vm.imports_dir() / ".ssh"
    path.mkdir(mode=0o700, exist_ok=True)
    return path


def public_key() -> str:
    key = _dir() / "id_ed25519"
    if not key.is_file():
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "mrmpanel-import", "-f", str(key)],
            check=True, capture_output=True,
        )
    return key.with_suffix(".pub").read_text().strip()


def _state_path() -> Path:
    return _dir() / "server.json"


def server() -> dict[str, Any]:
    """The connected server and its domains, or empty."""
    try:
        return json.loads(_state_path().read_text())
    except (OSError, ValueError):
        return {}


def disconnect() -> None:
    _state_path().unlink(missing_ok=True)


def _ssh_command(host: str, port: int, remote: str) -> list[str]:
    if not _HOST.fullmatch(host) or not 0 < port < 65536:
        raise ValueError("Enter the old server's hostname or IP address")
    public_key()
    return [
        "ssh", "-F", "/dev/null", "-i", str(_dir() / "id_ed25519"), "-p", str(port),
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=15",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", f"UserKnownHostsFile={_dir() / 'known_hosts'}",
        f"root@{host}", remote,
    ]


def _run(host: str, port: int, remote: str, timeout: int = 60) -> str:
    try:
        done = subprocess.run(
            _ssh_command(host, port, remote), capture_output=True, text=True,
            errors="replace", timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError("The old server did not answer in time") from exc
    if done.returncode != 0:
        detail = (done.stderr.strip().splitlines() or ["unknown error"])[-1]
        raise ValueError(f"Could not read from the old server: {detail[:200]}")
    return done.stdout


def connect(host: str, port: int = 22) -> dict[str, Any]:
    host = host.strip()
    listed = _run(host, port, "virtualmin list-domains --name-only --toplevel")
    state = {
        "host": host, "port": port,
        "domains": sorted(d for d in listed.lower().split() if _DOMAIN.fullmatch(d)),
    }
    _state_path().write_text(json.dumps(state))
    return state


def fetch(domain: str) -> Path:
    """Back the domain up on the old server and copy the file here."""
    state = server()
    if domain not in state.get("domains", []) or not _DOMAIN.fullmatch(domain):
        raise ValueError("Connect to the old server first")
    host, port = state["host"], int(state["port"])
    target = vm.imports_dir() / f"{domain}{vm.ARCHIVE_SUFFIX}"
    part = target.with_name(target.name + ".part")
    quoted = shlex.quote(domain)
    remote = (
        "d=$(mktemp -d /root/mrmpanel-export.XXXXXX) || exit 1; trap 'rm -rf \"$d\"' EXIT; "
        f"virtualmin backup-domain --domain {quoted} --all-features --newformat --dest \"$d/\" >&2 "
        f"&& cat \"$d\"/{quoted}.tar.gz"
    )
    try:
        with part.open("wb") as out:
            part.chmod(0o600)
            done = subprocess.run(
                _ssh_command(host, port, remote), stdout=out, stderr=subprocess.PIPE, timeout=6 * 3600,
            )
        if done.returncode != 0 or not part.stat().st_size:
            detail = done.stderr.decode("utf-8", "replace").strip().splitlines()
            raise ValueError(f"The backup on the old server failed: {(detail or ['no output'])[-1][:200]}")
        part.replace(target)
    finally:
        part.unlink(missing_ok=True)
    return target


def save_chunk(name: str, offset: int, data: bytes, last: bool) -> None:
    """One piece of a browser upload. Pieces keep slow uploads under proxy timeouts."""
    if not _UPLOAD_NAME.fullmatch(name):
        raise ValueError("Upload a .tar.gz backup with a simple file name")
    if len(data) > MAX_CHUNK:
        raise ValueError("Upload piece is too large")
    folder = vm.imports_dir()
    if shutil.disk_usage(folder).free < len(data) + _KEEP_FREE:
        raise ValueError("Not enough free disk space")
    target = folder / name
    part = folder / f"{name}.part"
    if offset == 0:
        part.unlink(missing_ok=True)
        part.touch(mode=0o600)
    if not part.is_file() or part.stat().st_size != offset:
        raise ValueError("Upload got out of step. Start it again.")
    with part.open("ab") as out:
        out.write(data)
    if last:
        try:
            vm.inspect(part)
        except Exception as exc:
            part.unlink(missing_ok=True)
            raise ValueError("That file is not a Virtualmin domain backup") from exc
        part.replace(target)
