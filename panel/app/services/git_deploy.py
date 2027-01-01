"""Git deploy webhook service for automatic site redeploy on push."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from ..config import get_settings
from . import safefs, sites
from .users import owner_ids, site_file_owner, user_home

_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_REPO_RE = re.compile(r"^https?://[^\s/]+(/[^\s]*)?$|^git@[^\s:]+:[^\s]+$")


def validate_branch(branch: str) -> str:
    branch = (branch or "").strip()
    if not _BRANCH_RE.fullmatch(branch) or branch.startswith("-") or ".." in branch:
        raise ValueError(f"Invalid branch name: {branch!r}")
    return branch


def validate_repo_url(repo_url: str) -> str:
    repo_url = (repo_url or "").strip()
    if not _REPO_RE.fullmatch(repo_url):
        raise ValueError("Repository must be an https:// or git@host:path URL")
    return repo_url


def generate_deploy_secret() -> str:
    return secrets.token_hex(24)


def _run_git(
    args: list[str], username: str, cwd: str | None = None, timeout: int = 300
) -> subprocess.CompletedProcess[str]:
    """Run git as the site owner: the repository URL and contents are theirs, so
    git must not see root's SSH keys, config or files."""
    identity: dict[str, Any] = {}
    if os.geteuid() == 0:
        ids = owner_ids(username)
        if not ids:
            raise RuntimeError("Unknown system user")
        identity = {"user": ids[0], "group": ids[1], "extra_groups": []}
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(user_home(username)),
        "GIT_TERMINAL_PROMPT": "0",
    }
    return subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=cwd or "/",
        env=env,
        **identity,
    )


def _copy_tree_contents(
    src: Path, dst: Path, owner: tuple[int, int] | None = None
) -> list[str]:
    """Overlay src onto dst without following links on either side.

    Returns the relative paths of the files written (.git is left out: it does
    not belong in a web root).
    """
    written: list[str] = []
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        rel_dir = Path(dirpath).relative_to(src)
        dirnames[:] = [d for d in dirnames if d != ".git"]
        links = [d for d in dirnames if (Path(dirpath) / d).is_symlink()]
        with safefs.open_dir(dst / rel_dir, create=True, owner=owner) as parent:
            for name in [*dirnames, *filenames]:
                if name in links or name in filenames:
                    continue
                # A link or file where the repository has a folder: replace it.
                try:
                    mode = os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode
                except FileNotFoundError:
                    continue
                if not stat.S_ISDIR(mode):
                    os.unlink(name, dir_fd=parent)
            for name in [*filenames, *links]:
                source = Path(dirpath) / name
                try:
                    old = os.stat(name, dir_fd=parent, follow_symlinks=False)
                    if stat.S_ISDIR(old.st_mode):
                        continue
                    os.unlink(name, dir_fd=parent)
                except FileNotFoundError:
                    pass
                info = source.lstat()
                if stat.S_ISLNK(info.st_mode):
                    os.symlink(os.readlink(source), name, dir_fd=parent)
                elif stat.S_ISREG(info.st_mode):
                    handle = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
                    with os.fdopen(handle, "rb") as fh:
                        data = fh.read()
                    mode = 0o755 if info.st_mode & 0o111 else 0o644
                    safefs.write_bytes(dst / rel_dir / name, data, owner=owner, mode=mode)
                else:
                    continue
                written.append((rel_dir / name).as_posix())
    return written


def _remove_deleted_files(site_id: str, files_path: Path, written: list[str]) -> None:
    """Remove files the previous deploy wrote that are gone from the repository."""
    manifest = get_settings().data_dir / "deploy_manifests" / f"{site_id}.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    try:
        previous = json.loads(manifest.read_text())
    except (OSError, ValueError):
        previous = []
    for rel in set(previous) - set(written):
        if ".." in Path(rel).parts or rel.startswith("/"):
            continue
        try:
            safefs.unlink(files_path / rel, missing_ok=True)
        except OSError:
            pass
    manifest.write_text(json.dumps(sorted(written)))


def deploy_from_git_webhook(
    site_id: str,
    username: str,
    repo_url: str,
    branch: str = "main",
    commands: list[str] | None = None,
) -> dict[str, Any]:
    """Deploy a site by pulling from git and running build commands.

    The container is restarted afterwards so the new code takes effect —
    backgrounding a process inside docker exec does not survive the session.
    """
    site = sites.site_owned_by(site_id, username)
    if not site:
        raise ValueError("Site not found")

    repo_url = validate_repo_url(repo_url)
    branch = validate_branch(branch)

    files_path = sites.site_files_directory(site)
    if files_path is None:
        raise ValueError("Site files directory not found")

    container = str(site.get("container") or "").strip()
    if not container:
        raise ValueError("Site has no container")

    stage = Path(tempfile.mkdtemp(prefix="mrm-git-deploy-"))
    command_results: list[dict[str, Any]] = []
    try:
        ids = owner_ids(username)
        if ids and os.geteuid() == 0:
            os.chown(stage, *ids)
        clone_dir = stage / "clone"
        result = _run_git(
            ["clone", "--depth=1", "--branch", branch, "--", repo_url, str(clone_dir)],
            username,
        )
        if result.returncode != 0:
            raise RuntimeError(
                (result.stderr or result.stdout or "Clone failed").strip()[-500:]
            )
        file_ids = site_file_owner(str(site.get("stack") or ""), username)
        written = _copy_tree_contents(clone_dir, files_path, file_ids)
        _remove_deleted_files(site_id, files_path, written)
        if file_ids:
            safefs.chown_tree(files_path, *file_ids)

        # Determine default commands based on stack
        if not commands:
            stack = (site.get("stack") or "").strip().lower()
            if "node" in stack or "express" in stack or "next" in stack:
                commands = ["npm install", "npm run build --if-present"]
            elif "laravel" in stack:
                commands = [
                    "composer install --no-interaction",
                    "php artisan migrate --force",
                    "php artisan cache:clear",
                ]
            else:
                commands = []

        failures = 0
        for cmd in commands:
            result = subprocess.run(
                ["docker", "exec", container, "sh", "-c", cmd],
                capture_output=True,
                text=True,
                timeout=600,
            )
            output = ((result.stdout or "") + (result.stderr or "")).strip()[-400:]
            command_results.append({"command": cmd, "ok": result.returncode == 0, "output": output})
            if result.returncode != 0:
                failures += 1

        # Restart so the runtime picks up the new tree — unlike `npm start &`
        # inside docker exec, which dies with the exec session.
        restart = subprocess.run(
            ["docker", "restart", container],
            capture_output=True,
            text=True,
            timeout=120,
        )
        restarted = restart.returncode == 0

        return {
            "ok": failures == 0 and restarted,
            "site_id": site_id,
            "repo": repo_url,
            "branch": branch,
            "commands": command_results,
            "failed_commands": failures,
            "container_restarted": restarted,
            "message": (
                f"Deployed {branch} — {len(command_results) - failures}/{len(command_results)}"
                f" command(s) ok, container {'restarted' if restarted else 'restart FAILED'}"
            ),
        }
    finally:
        shutil.rmtree(stage, ignore_errors=True)
