"""Site ownership, restore and SSH key handling."""

from __future__ import annotations

import base64
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "panel"))


def _key(kind="ssh-ed25519"):
    blob = len(kind).to_bytes(4, "big") + kind.encode() + b"x" * 36
    return f"{kind} {base64.b64encode(blob).decode()} me@pc"


def test_clear_dir_keeps_version_control(tmp_path, monkeypatch):
    from app.config import get_settings
    from app.services import safefs, site_backups

    monkeypatch.setattr(get_settings(), "home_root", tmp_path)
    for name in (".git/HEAD", "sub/.git/HEAD", "sub/page.php", "index.php", "gone/x"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")

    safefs.clear_dir(tmp_path, keep=site_backups.VCS_DIR_NAMES)

    left = sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*") if p.is_file())
    assert left == [".git/HEAD", "sub/.git/HEAD"]


def test_php_runs_as_the_account(monkeypatch):
    from app.services import sites

    monkeypatch.setattr(sites, "owner_ids", lambda username: (1001, 1002))
    kwargs = {"image": "wordpress:php8.4-apache", "environment": {}}
    sites._run_as_owner(kwargs, {"Entrypoint": ["docker-entrypoint.sh"], "Cmd": ["apache2-foreground"]}, "bob")
    assert kwargs["environment"]["MRM_RUN_AS"] == "1001:1002"
    assert kwargs["entrypoint"][-1] == "www-data"
    assert kwargs["command"] == ["docker-entrypoint.sh", "apache2-foreground"]
    assert sites.web_user("webdevops/php-nginx:8.4", "bob") == ("application", "1001:1002")
    assert sites.web_user("node:24-alpine", "bob") is None


def test_only_a_clean_public_key_is_accepted():
    from app.services import users

    assert users.clean_public_key(f"  {_key()}  ") == _key()
    for bad in ('command="id" ' + _key(), _key() + "\n" + _key(), "ssh-ed25519 notbase64!",
                "-----BEGIN OPENSSH PRIVATE KEY-----", _key().replace("ssh-ed25519 ", "ssh-rsa ", 1)):
        with pytest.raises(ValueError):
            users.clean_public_key(bad)


def test_login_shell_runs_the_requested_command(tmp_path):
    out = subprocess.run(
        ["bash", str(ROOT / "scripts/mrmpanel-jail-shell"), "-c", "echo ran"],
        capture_output=True, text=True, env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
    )
    assert out.stdout.strip() == "ran"
