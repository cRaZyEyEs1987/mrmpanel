"""Git deploy webhook service for automatic site redeploy on push."""

from __future__ import annotations

import re
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from . import sites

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


def _run_git(args: list[str], cwd: str | None = None, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=cwd,
    )


def _copy_tree_contents(src: Path, dst: Path) -> None:
    """Copy everything inside src into dst (overlay, untracked extras kept)."""
    for item in src.iterdir():
        target = dst / item.name
        if item.is_dir() and not item.is_symlink():
            target.mkdir(exist_ok=True)
            shutil.copytree(item, target, symlinks=True, dirs_exist_ok=True)
        else:
            shutil.copy2(item, target, follow_symlinks=False)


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
        if (files_path / ".git").exists():
            result = _run_git(["fetch", "origin", branch], cwd=str(files_path))
            if result.returncode != 0:
                raise RuntimeError(
                    (result.stderr or result.stdout or "Fetch failed").strip()[-500:]
                )
            result = _run_git(["reset", "--hard", f"origin/{branch}"], cwd=str(files_path))
            if result.returncode != 0:
                raise RuntimeError(
                    (result.stderr or result.stdout or "Reset failed").strip()[-500:]
                )
        else:
            # Clone into an empty staging dir first: git clone refuses a
            # non-empty target and files_path usually holds starter files.
            clone_dir = stage / "clone"
            result = _run_git(
                ["clone", "--depth=1", "--branch", branch, "--", repo_url, str(clone_dir)]
            )
            if result.returncode != 0:
                raise RuntimeError(
                    (result.stderr or result.stdout or "Clone failed").strip()[-500:]
                )
            files_path.mkdir(parents=True, exist_ok=True)
            _copy_tree_contents(clone_dir, files_path)

        # Git writes as root — hand the tree back to the site owner.
        subprocess.run(
            ["chown", "-R", f"{username}:{username}", str(files_path)],
            check=False,
            capture_output=True,
        )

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
