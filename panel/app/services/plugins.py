from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from . import safefs
from .users import owner_ids, user_home

SAFE_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")


def _jail_path(username: str, rel: str) -> Path:
    """Resolve path strictly under the user's home. Reject escapes."""
    home = user_home(username).resolve()
    # Disallow absolute and .. components before resolve
    if rel.startswith("/") or ".." in Path(rel).parts:
        raise PermissionError("Path escapes home directory")
    target = (home / rel).resolve()
    if not str(target).startswith(str(home) + os.sep) and target != home:
        raise PermissionError("Path escapes home directory")
    return target


def plugins_root(username: str) -> Path:
    root = user_home(username) / "plugins"
    with safefs.open_dir(root, create=True, owner=owner_ids(username)):
        pass
    return root


def list_plugins(username: str) -> list[dict]:
    root = plugins_root(username)
    items = []
    for p in sorted(root.iterdir()):
        if p.is_dir():
            items.append({"name": p.name, "path": str(p.relative_to(user_home(username)))})
    return items


def install_plugin_stub(username: str, name: str) -> Path:
    if not SAFE_NAME.match(name):
        raise ValueError("Invalid plugin name")
    dest = _jail_path(username, f"plugins/{name}")
    ids = owner_ids(username)
    with safefs.open_dir(dest, create=True, owner=ids):
        pass
    readme = dest / "README.md"
    if not os.path.lexists(readme):
        safefs.write_text(
            readme,
            f"# Plugin {name}\n\nRuns only inside this user's home jail.\n",
            owner=ids,
        )
    entry = dest / "run.sh"
    if not os.path.lexists(entry):
        safefs.write_text(entry, "#!/bin/sh\necho \"plugin ok\"\n", owner=ids, mode=0o750)
    return dest


def run_plugin(username: str, name: str) -> str:
    if not SAFE_NAME.match(name):
        raise ValueError("Invalid plugin name")
    script = _jail_path(username, f"plugins/{name}/run.sh")
    if not script.exists():
        raise FileNotFoundError("Plugin run.sh not found")
    home = user_home(username)
    # Prefer bubblewrap if available; else run as user with cwd jailed
    if subprocess.run(["which", "bwrap"], capture_output=True).returncode == 0:
        cmd = [
            "bwrap",
            "--die-with-parent",
            "--unshare-pid",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/bin",
            "/bin",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/lib64",
            "/lib64",
            "--bind",
            str(home),
            str(home),
            "--chdir",
            str(script.parent),
            "--",
            "/bin/sh",
            str(script),
        ]
    else:
        cmd = ["/bin/sh", "-c", "cd \"$1\" && /bin/sh ./run.sh", "sh", str(script.parent)]
    # The script is the user's code: never run it with the panel's root identity.
    identity: dict = {}
    if os.geteuid() == 0:
        ids = owner_ids(username)
        if not ids:
            raise RuntimeError("Unknown system user")
        identity = {"user": ids[0], "group": ids[1], "extra_groups": []}
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, **identity)
    out = (r.stdout or "") + (r.stderr or "")
    if r.returncode != 0:
        raise RuntimeError(out or f"exit {r.returncode}")
    return out
