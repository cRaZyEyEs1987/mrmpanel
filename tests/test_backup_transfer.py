"""Remote backup delivery and scheduling."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "panel"))


@pytest.fixture()
def sb(tmp_path, monkeypatch):
    from app import config

    monkeypatch.setenv("MRMPANEL_DATA", str(tmp_path / "data"))
    config.get_settings.cache_clear()
    from app.services import site_backups

    yield site_backups
    config.get_settings.cache_clear()


@pytest.mark.parametrize(
    "host,username",
    [
        ("backup.example.com", "/etc/cron.d/"),
        ("backup.example.com", "../x"),
        ("backup.example.com", "-oProxyCommand=id"),
        ("host/../etc", "bob"),
        ("-bad", "bob"),
    ],
)
def test_ssh_target_rejects_local_paths_and_options(sb, monkeypatch, host, username):
    def never(*a, **k):
        raise AssertionError("must not run a command")

    monkeypatch.setattr(sb.subprocess, "run", never)
    with pytest.raises(ValueError):
        sb.push_archive_ssh(Path("a.tar.gz"), host=host, username=username, password="x")


def test_password_stays_off_the_command_line(sb, monkeypatch):
    seen = {}

    class Ok:
        returncode, stdout, stderr = 0, "", ""

    def fake(cmd, **kw):
        seen.update(cmd=cmd, env=kw.get("env"))
        return Ok()

    monkeypatch.setattr(sb.subprocess, "run", fake)
    monkeypatch.setattr(sb.shutil, "which", lambda name: "/usr/bin/" + name)
    sb.push_archive_ssh(Path("a.tar.gz"), host="h.example", username="bob", password="s3cret-value")
    assert "s3cret-value" not in seen["cmd"]
    assert seen["env"]["SSHPASS"] == "s3cret-value"


def test_each_account_gets_its_own_key(sb):
    first = sb.ssh_public_key("alice")
    assert first.startswith("ssh-ed25519 ")
    assert sb.ssh_public_key("alice") == first
    assert sb.ssh_public_key("bob").split()[1] != first.split()[1]


def test_saved_password_only_kept_for_same_destination(sb):
    base = {"daily": "1", "destination": "ssh", "host": "h.example", "username": "bob"}
    sb.save_schedule("alice", {**base, "password": "p"})
    sb.save_schedule("alice", base)
    assert sb.get_schedule("alice")["password"] == "p"
    sb.save_schedule("alice", {**base, "host": "other.example"})
    assert "password" not in sb.get_schedule("alice")
    sb.save_schedule("alice", {**base, "password": "p"})
    sb.save_schedule("alice", {**base, "use_key": "1"})
    assert "password" not in sb.get_schedule("alice")


def test_monthly_not_repeated_after_archive_expires(sb, monkeypatch):
    from app.services import users

    started = []
    monkeypatch.setattr(users, "list_hosting_users", lambda: [{"username": "alice"}])
    monkeypatch.setattr(sb, "list_backups", lambda u: [])
    monkeypatch.setattr(sb, "start_backup_job", lambda *a: started.append(a))
    sb.save_schedule("alice", {"monthly": "1"})
    sb._record_run("alice", "monthly")
    sb.run_due_schedules()
    assert not started
    monkeypatch.setattr(sb.time, "time", lambda: time.monotonic() + 10**10)
    sb.run_due_schedules()
    assert len(started) == 1


def test_operator_acl_skips_symlinks(sb, monkeypatch, tmp_path):
    from app.services import users

    site = tmp_path / "site"
    (site / "public").mkdir(parents=True)
    (site / "public" / "storage").symlink_to("/app/storage/app/public")
    (site / "etc").symlink_to("/etc")
    seen = []
    monkeypatch.setattr(users, "operator_user", lambda: "op")
    monkeypatch.setattr(users.shutil, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(users, "_run", lambda cmd, **k: seen.extend(cmd))
    users.grant_operator_access(site)
    assert str(site / "public") in seen
    assert str(site / "public" / "storage") not in seen and str(site / "etc") not in seen
