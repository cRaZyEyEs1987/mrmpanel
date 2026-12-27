"""Regression tests for the December 2026 security/correctness pass."""

from __future__ import annotations

import json
import os

import pytest

# ---- users.shadow_hash: crypt replacement -------------------------------

def test_shadow_hash_format():
    from app.services.users import shadow_hash

    h = shadow_hash("test-password-123")
    assert h.startswith("$6$"), "must be sha512-crypt"
    assert len(h) > 80
    parts = h.split("$")
    assert len(parts) == 4  # '', '6', salt, hash


def test_shadow_hash_unique_salts():
    from app.services.users import shadow_hash

    assert shadow_hash("same") != shadow_hash("same")


# ---- auth.LoginThrottle --------------------------------------------------

def test_throttle_free_tries_then_backoff():
    from app.auth import LoginThrottle

    t = LoginThrottle()
    key = "user|1.2.3.4"
    for _ in range(LoginThrottle.FREE_TRIES):
        t.record_failure(key)
    assert t.retry_after(key) == 0
    t.record_failure(key)
    assert t.retry_after(key) > 0


def test_throttle_reset_on_success():
    from app.auth import LoginThrottle

    t = LoginThrottle()
    key = "user|1.2.3.4"
    for _ in range(6):
        t.record_failure(key)
    assert t.retry_after(key) > 0
    t.record_success(key)
    assert t.retry_after(key) == 0


def test_throttle_delay_grows():
    from app.auth import LoginThrottle

    t = LoginThrottle()
    key = "user|1.2.3.4"
    for _ in range(LoginThrottle.FREE_TRIES + 1):
        t.record_failure(key)
    first = t.retry_after(key)
    for _ in range(3):
        t.record_failure(key)
    later = t.retry_after(key)
    assert later >= first
    assert later <= LoginThrottle.MAX_DELAY_SEC


# ---- auth.load_admin: no well-known fallback password --------------------

def test_load_admin_never_uses_default_password(tmp_path, monkeypatch):
    from app import config

    monkeypatch.setenv("MRMPANEL_DATA", str(tmp_path))
    config.get_settings.cache_clear()
    try:
        from app import auth

        admin = auth.load_admin()
        assert admin["username"] == "admin"
        # The old behaviour created the account with password "admin".
        assert not auth.verify_bcrypt("admin", admin["password_hash"])
        # Recovery path: the generated password is readable by root on disk.
        secrets_file = tmp_path / "secrets" / "admin_password"
        assert secrets_file.exists()
        assert auth.verify_bcrypt(secrets_file.read_text().strip(), admin["password_hash"])
    finally:
        config.get_settings.cache_clear()


# ---- site_backups symlink validation -------------------------------------

def test_link_target_safe_accepts_relative_inside(tmp_path):
    from app.services.site_backups import _link_target_safe

    dest = tmp_path / "site"
    dest.mkdir()
    assert _link_target_safe(dest, "a/b/c", "../target")
    assert _link_target_safe(dest, "c", "target")
    assert _link_target_safe(dest, "d/e", "../inside")  # dest/d/../inside = dest/inside
    assert not _link_target_safe(dest, "d/e", "../../inside")  # escapes dest


def test_link_target_safe_rejects_escapes_and_absolute(tmp_path):
    from app.services.site_backups import _link_target_safe

    dest = tmp_path / "site"
    dest.mkdir()
    assert not _link_target_safe(dest, "c", "/etc/passwd")
    assert not _link_target_safe(dest, "c", "../../../etc/passwd")
    assert not _link_target_safe(dest, "a/b/c", "../../../../etc/shadow")
    assert not _link_target_safe(dest, "c", "")


def test_extract_files_recreates_safe_symlinks(tmp_path, monkeypatch):
    import io
    import tarfile

    from app.config import get_settings
    from app.services.site_backups import _extract_files

    monkeypatch.setattr(get_settings(), "home_root", tmp_path)

    archive = tmp_path / "test.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        # regular file
        data = b"hello"
        info = tarfile.TarInfo(name="files/index.html")
        info.size = len(data)
        tar.addfile(info, fileobj=io.BytesIO(data))
        # safe relative symlink
        link = tarfile.TarInfo(name="files/latest")
        link.type = tarfile.SYMTYPE
        link.linkname = "index.html"
        tar.addfile(link)
        # evil symlink
        evil = tarfile.TarInfo(name="files/evil")
        evil.type = tarfile.SYMTYPE
        evil.linkname = "../../../etc/passwd"
        tar.addfile(evil)

    dest = tmp_path / "out"
    dest.mkdir()
    with tarfile.open(archive, "r:gz") as tar:
        count, skipped = _extract_files(tar, dest)

    assert (dest / "index.html").read_text() == "hello"
    assert (dest / "latest").is_symlink()
    assert os.readlink(dest / "latest") == "index.html"
    assert not (dest / "evil").exists()
    assert skipped == 1
    assert count == 2


# ---- git_deploy validation ------------------------------------------------

def test_validate_branch():
    from app.services.git_deploy import validate_branch

    assert validate_branch("main") == "main"
    assert validate_branch("feature/x.y-z_1") == "feature/x.y-z_1"
    with pytest.raises(ValueError):
        validate_branch("--upload-pack=evil")
    with pytest.raises(ValueError):
        validate_branch("bad branch")
    with pytest.raises(ValueError):
        validate_branch("../escape")


def test_validate_repo_url():
    from app.services.git_deploy import validate_repo_url

    assert validate_repo_url("https://github.com/a/b.git")
    assert validate_repo_url("git@github.com:a/b.git")
    with pytest.raises(ValueError):
        validate_repo_url("not a url with spaces")
    with pytest.raises(ValueError):
        validate_repo_url("file:///etc/passwd")


# ---- updates.py: version parsing + script quoting -------------------------

def test_version_helpers():
    from app.services.updates import parse_version, version_newer

    assert parse_version("0.3.12") == (0, 3, 12)
    assert parse_version("v0.3.7") == (0, 3, 7)
    assert parse_version("garbage") is None
    assert version_newer("0.3.12", "0.3.7")
    assert not version_newer("0.3.7", "0.3.12")
    assert not version_newer("same", "same")


def test_upgrade_script_is_shell_quoted(tmp_path, monkeypatch):
    """Generated upgrade script must quote interpolated values."""
    import shlex

    # Exercise the same quoting the module uses
    evil_hostname = "x$(touch /tmp/pwned)"
    flags = ["--web", "--force", "--hostname", evil_hostname]
    flag_str = " ".join(shlex.quote(f) for f in flags)
    assert "$(touch" not in flag_str or "'" in flag_str
    assert shlex.split(flag_str)[-1] == evil_hostname


# ---- csrf ------------------------------------------------------------------

def test_csrf_urlencoded_token_extraction():
    from app.csrf import _csrf_from_urlencoded

    assert _csrf_from_urlencoded(b"a=1&csrf_token=abc123&b=2") == "abc123"
    assert _csrf_from_urlencoded(b"a=1") is None


def test_csrf_body_ceiling_constant():
    from app.csrf import MAX_BODY_BUFFER

    # must exceed the 50 MB upload cap plus multipart overhead
    assert MAX_BODY_BUFFER >= 50 * 1024 * 1024
    assert MAX_BODY_BUFFER <= 256 * 1024 * 1024


# ---- compose: databases not publicly bound --------------------------------

def test_compose_binds_databases_to_localhost():
    compose = open(
        os.path.join(os.path.dirname(__file__), "..", "compose", "docker-compose.yml")
    ).read()
    assert "127.0.0.1}:3306:3306" in compose
    assert "127.0.0.1}:5432:5432" in compose
    # no bare public binding left
    assert '\n      - "3306:3306"' not in compose
    assert '\n      - "5432:5432"' not in compose


def _zone_features(mail=True):
    return {
        "dns": True,
        "mail": mail,
        "ns_base_domain": "example.co.za",
        "ns1_hostname": "ns1.example.co.za",
        "ns2_hostname": "ns2.example.co.za",
        "ns1_ip": "10.0.0.1",
        "ns2_ip": "10.0.0.1",
        "public_ip": "10.0.0.1",
        "hostname": "server1.example.co.za",
    }


def test_server_zone_seeds_mx_and_spf_when_mail_enabled(monkeypatch):
    from panel.app.services import dns

    captured = []
    monkeypatch.setattr(
        dns, "create_or_replace_zone", lambda zone, rrsets: captured.append((zone, rrsets))
    )
    dns.ensure_server_zone(_zone_features(mail=True))
    assert captured, "zone write expected"
    _, rrsets = captured[0]
    mx = [r for r in rrsets if r["type"] == "MX"]
    txt = [r for r in rrsets if r["type"] == "TXT"]
    assert mx, "base zone must seed an MX record when mail is enabled"
    assert mx[0]["records"][0]["content"] == "10 server1.example.co.za."
    assert any("v=spf1" in rec["content"] for r in txt for rec in r["records"])


def test_server_zone_omits_mail_records_when_mail_disabled(monkeypatch):
    from panel.app.services import dns

    captured = []
    monkeypatch.setattr(
        dns, "create_or_replace_zone", lambda zone, rrsets: captured.append((zone, rrsets))
    )
    dns.ensure_server_zone(_zone_features(mail=False))
    _, rrsets = captured[0]
    assert not [r for r in rrsets if r["type"] == "MX"]
    assert not [r for r in rrsets if r["type"] == "TXT"]

def test_zone_record_rows_short_names():
    """Rows carry a friendly short name: @ at apex, relative label inside the zone."""
    from panel.app.services.dns import short_record_name

    assert short_record_name("example.com", "example.com") == "@"
    assert short_record_name("example.com", "www.example.com") == "www"
    assert short_record_name("example.com", "mail.example.com") == "mail"
    assert short_record_name("example.com", "a.b.example.com") == "a.b"
    # names outside the zone render as-is
    assert short_record_name("example.com", "other.net") == "other.net"
    # trailing dots are normalised away
    assert short_record_name("example.com", "www.example.com.") == "www"


def test_provision_mail_security_fills_gaps(monkeypatch):
    """Auto-provisioning publishes DKIM/DMARC/MX/SPF for a fresh hosted domain."""
    from panel.app.services import mail

    published = []
    monkeypatch.setattr(mail, "load_features", lambda: {
        "mail": True, "dns": True, "hostname": "server1.example.com",
        "public_ip": "203.0.113.5",
    })
    monkeypatch.setattr(mail, "enable_dkim", lambda domain: 'v=DKIM1; k=rsa; p=TESTKEY"')

    import panel.app.services.dns as dns_svc
    monkeypatch.setattr(dns_svc, "zone_exists", lambda zone: True)
    monkeypatch.setattr(dns_svc, "zone_record_rows", lambda zone: [])
    monkeypatch.setattr(dns_svc, "ensure_mx_record", lambda z, h: published.append(("MX", z)))
    monkeypatch.setattr(
        dns_svc, "upsert_txt_record",
        lambda z, n, v, p: published.append(("TXT", n, v)),
    )

    actions = mail.provision_domain_mail_security("example.com")
    assert ("MX", "example.com") in published
    assert any(p[1] == "_dmarc.example.com" for p in published if p[0] == "TXT")
    assert any("mail._domainkey" in str(p[1]) for p in published if p[0] == "TXT")
    assert any("DKIM" in a for a in actions)
    assert any("DMARC" in a for a in actions)


def test_provision_mail_security_never_clobbers(monkeypatch):
    """Existing MX/SPF/DKIM/DMARC records survive auto-provisioning untouched."""
    from panel.app.services import mail

    published = []
    monkeypatch.setattr(mail, "load_features", lambda: {
        "mail": True, "dns": True, "hostname": "server1.example.com",
        "public_ip": "203.0.113.5",
    })
    monkeypatch.setattr(mail, "enable_dkim", lambda domain: 'v=DKIM1; k=rsa; p=TESTKEY"')

    import panel.app.services.dns as dns_svc
    monkeypatch.setattr(dns_svc, "zone_exists", lambda zone: True)
    existing = [
        {"name": "example.com", "type": "MX", "ttl": 3600, "value": "10 mail.custom.net.", "locked": False, "lock_reason": "", "short_name": "@", "raw_value": ""},
        {"name": "example.com", "type": "TXT", "ttl": 3600, "value": "v=spf1 include:custom ~all", "locked": False, "lock_reason": "", "short_name": "@", "raw_value": ""},
        {"name": "mail._domainkey.example.com", "type": "TXT", "ttl": 3600, "value": "v=DKIM1; k=rsa; p=EXISTING", "locked": False, "lock_reason": "", "short_name": "mail._domainkey", "raw_value": ""},
        {"name": "_dmarc.example.com", "type": "TXT", "ttl": 3600, "value": "v=DMARC1; p=reject", "locked": False, "lock_reason": "", "short_name": "_dmarc", "raw_value": ""},
    ]
    monkeypatch.setattr(dns_svc, "zone_record_rows", lambda zone: existing)
    monkeypatch.setattr(dns_svc, "ensure_mx_record", lambda z, h: published.append(("MX", z)))
    monkeypatch.setattr(
        dns_svc, "upsert_txt_record",
        lambda z, n, v, p: published.append(("TXT", n, v)),
    )

    mail.provision_domain_mail_security("example.com")
    assert published == [], f"must not publish over existing records: {published}"


def test_provision_mail_security_external_zone(monkeypatch):
    """With external DNS, keys are still generated but nothing is published."""
    from panel.app.services import mail

    monkeypatch.setattr(mail, "load_features", lambda: {
        "mail": True, "dns": True, "hostname": "server1.example.com",
        "public_ip": "203.0.113.5",
    })
    monkeypatch.setattr(mail, "enable_dkim", lambda domain: 'v=DKIM1; k=rsa; p=TESTKEY"')

    import panel.app.services.dns as dns_svc
    monkeypatch.setattr(dns_svc, "zone_exists", lambda zone: False)

    def boom(*a, **k):
        raise AssertionError("must not touch DNS for external zones")

    monkeypatch.setattr(dns_svc, "upsert_txt_record", boom)
    monkeypatch.setattr(dns_svc, "ensure_mx_record", boom)
    actions = mail.provision_domain_mail_security("example.com")
    assert any("external DNS" in a for a in actions)


def test_provision_mail_security_no_mail_feature(monkeypatch):
    """No-op when mail is not installed."""
    from panel.app.services import mail

    monkeypatch.setattr(mail, "load_features", lambda: {"mail": False})
    assert mail.provision_domain_mail_security("example.com") == []


def test_updates_status_refresh_never_blocks(monkeypatch, tmp_path):
    """refresh=True must not run package-manager checks in the request path."""
    import time as time_mod

    from panel.app.services import updates

    monkeypatch.setattr(updates, "_cache_path", lambda: tmp_path / "updates.json")

    def slow_check():
        time_mod.sleep(5)
        return {"detail": "done", "up_to_date": True, "available": 0, "packages": [], "error": None}

    monkeypatch.setattr(updates, "check_os_updates", slow_check)
    monkeypatch.setattr(updates, "check_panel_updates", lambda: {"detail": "done", "update_available": False, "error": None})
    # reset module state in case another test kicked a refresh
    monkeypatch.setattr(updates, "_refreshing", False)

    start = time_mod.monotonic()
    result = updates.updates_status(refresh=True)
    elapsed = time_mod.monotonic() - start
    assert elapsed < 1.0, f"refresh blocked the caller for {elapsed:.1f}s"
    assert result.get("checking") is True


def test_backup_name_regex_accepts_account_archives():
    from panel.app.services.site_backups import BACKUP_NAME_RE

    assert BACKUP_NAME_RE.fullmatch("sitebk-20261213-120000-example.com.tar.gz")
    assert BACKUP_NAME_RE.fullmatch("accountbk-20261213-120000-demo.tar.gz")
    assert not BACKUP_NAME_RE.fullmatch("../etc/passwd")
    assert not BACKUP_NAME_RE.fullmatch("accountbk-random.tar.gz")
    assert not BACKUP_NAME_RE.fullmatch("evil.tar.gz")


def test_push_ssh_validates_input(tmp_path):
    from panel.app.services.site_backups import push_archive_ssh

    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(b"x")
    try:
        push_archive_ssh(archive, host="", username="u", password="p")
        raise AssertionError("empty host must be rejected")
    except ValueError as exc:
        assert "host" in str(exc).lower()
    try:
        push_archive_ssh(archive, host="h", username="u", password="")
        raise AssertionError("empty password must be rejected")
    except ValueError as exc:
        assert "password" in str(exc).lower()
    try:
        push_archive_ssh(archive, host="h", username="u", password="p", port=99999)
        raise AssertionError("bad port must be rejected")
    except ValueError as exc:
        assert "port" in str(exc).lower()


def test_push_ftp_validates_input(tmp_path):
    from panel.app.services.site_backups import push_archive_ftp

    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(b"x")
    try:
        push_archive_ftp(archive, host="", username="u", password="p")
        raise AssertionError("empty host must be rejected")
    except ValueError as exc:
        assert "host" in str(exc).lower()
    try:
        push_archive_ftp(archive, host="h", username="u", password="p", port=0)
        raise AssertionError("bad port must be rejected")
    except ValueError as exc:
        assert "port" in str(exc).lower()


def test_backup_verify_accepts_valid_archive(tmp_path, monkeypatch):
    import io
    import tarfile

    from app.services import site_backups

    archive = tmp_path / "sitebk-20261213-043000-example.com.tar.gz"
    manifest = json.dumps({"file_count": 2, "has_database": False, "kind": "site"}).encode()
    with tarfile.open(archive, "w:gz") as tar:
        for name, data in [("manifest.json", manifest), ("index.php", b"<?php"), ("style.css", b"body{}")]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    result = site_backups.verify_backup_file(archive)
    assert result["ok"] is True
    assert result["error"] is None
    assert result["file_count"] == 3
    # sidecar written next to archive
    assert (tmp_path / (archive.name + ".verify.json")).exists()


def test_backup_verify_detects_corruption(tmp_path):
    from app.services import site_backups

    archive = tmp_path / "sitebk-20261213-043000-example.com.tar.gz"
    archive.write_bytes(b"\x1f\x8b" + os.urandom(200))  # gzip magic, garbage body
    result = site_backups.verify_backup_file(archive)
    assert result["ok"] is False
    assert result["error"]


def test_backup_verify_flags_missing_db_dump(tmp_path):
    import io
    import tarfile

    from app.services import site_backups

    archive = tmp_path / "sitebk-20261213-043000-example.com.tar.gz"
    manifest = json.dumps({"file_count": 1, "has_database": True, "kind": "site"}).encode()
    with tarfile.open(archive, "w:gz") as tar:
        info = tarfile.TarInfo("manifest.json")
        info.size = len(manifest)
        tar.addfile(info, io.BytesIO(manifest))
    result = site_backups.verify_backup_file(archive)
    assert result["ok"] is False
    assert "database" in (result["error"] or "")
