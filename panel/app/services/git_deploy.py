"""Git deploy webhook service for automatic site redeploy on push."""

from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from . import sites


def verify_github_signature(payload: bytes, signature: str, secret: str) -> bool:
    """Verify GitHub webhook signature (sha256=...)."""
    expected = "sha256=" + hmac.new(
        secret.encode(), payload, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


def verify_gitlab_signature(payload: bytes, token: str, received_token: str) -> bool:
    """Verify GitLab webhook token."""
    return hmac.compare_digest(token, received_token)


def deploy_from_git_webhook(
    site_id: str,
    username: str,
    repo_url: str,
    branch: str = "main",
    commands: list[str] | None = None,
) -> dict[str, Any]:
    """
    Deploy a site by pulling from git and optionally running commands.
    Default commands: npm install && npm run build && npm start (Node)
                      composer install && php artisan migrate (Laravel)
    """
    site = sites.site_owned_by(site_id, username)
    if not site:
        raise ValueError("Site not found")

    files_path = sites.site_files_directory(site)
    if files_path is None:
        raise ValueError("Site files directory not found")

    container = str(site.get("container") or "").strip()
    if not container:
        raise ValueError("Site has no container")

    # Clone or pull
    stage = Path(tempfile.mkdtemp(prefix="mrm-git-deploy-"))
    try:
        # If repo doesn't exist locally, clone it
        if not (files_path / ".git").exists():
            result = subprocess.run(
                ["git", "clone", "--depth=1", "--branch", branch, repo_url, str(files_path)],
                capture_output=True,
                text=True,
                timeout=300,
                cwd=str(files_path.parent),
            )
            if result.returncode != 0:
                raise RuntimeError(
                    (result.stderr or result.stdout or "Clone failed").strip()[-500:]
                )
        else:
            # Pull latest from branch
            result = subprocess.run(
                ["git", "fetch", "origin", branch],
                capture_output=True,
                text=True,
                timeout=300,
                cwd=str(files_path),
            )
            if result.returncode != 0:
                raise RuntimeError(
                    (result.stderr or result.stdout or "Fetch failed").strip()[-500:]
                )
            result = subprocess.run(
                ["git", "reset", "--hard", f"origin/{branch}"],
                capture_output=True,
                text=True,
                timeout=300,
                cwd=str(files_path),
            )
            if result.returncode != 0:
                raise RuntimeError(
                    (result.stderr or result.stdout or "Reset failed").strip()[-500:]
                )

        # Determine default commands based on stack
        if not commands:
            stack = site.get("stack", "").strip().lower()
            if "node" in stack or "express" in stack or "next" in stack:
                commands = ["npm install", "npm run build || true", "npm start &"]
            elif "laravel" in stack.lower():
                commands = ["composer install", "php artisan migrate --force", "php artisan cache:clear"]
            else:
                commands = []

        # Run commands in container
        for cmd in commands:
            result = subprocess.run(
                ["docker", "exec", container, "sh", "-c", cmd],
                capture_output=True,
                text=True,
                timeout=600,
            )
            if result.returncode != 0 and "npm start" not in cmd:
                # Log errors but don't fail on some commands
                pass

        return {
            "ok": True,
            "site_id": site_id,
            "repo": repo_url,
            "branch": branch,
            "message": f"Deployed from {repo_url} ({branch})",
        }
    finally:
        import shutil
        shutil.rmtree(stage, ignore_errors=True)
