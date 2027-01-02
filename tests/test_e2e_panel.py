"""End-to-end smoke tests against the real ASGI app (no docker required)."""

from __future__ import annotations

import re

import pytest

pytest.importorskip("fastapi")


@pytest.fixture()
def client(tmp_path, monkeypatch):
    from app import config

    monkeypatch.setenv("MRMPANEL_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("MRMPANEL_FEATURES", str(tmp_path / "data" / "features.json"))
    config.get_settings.cache_clear()
    try:
        # fresh module state per test
        import sys

        for mod in list(sys.modules):
            if mod.startswith("app"):
                del sys.modules[mod]
        from fastapi.testclient import TestClient

        from app.main import app

        yield TestClient(app)
    finally:
        config.get_settings.cache_clear()


def _csrf(client) -> str:
    r = client.get("/login")
    m = re.search(r'name="csrf-token" content="([^"]+)"', r.text) or re.search(
        r'csrf_token" value="([^"]+)"', r.text
    )
    assert m, "login page must expose a csrf token"
    return m.group(1)


def test_login_page_renders(client):
    assert client.get("/login").status_code == 200


def test_login_wrong_password_rejected(client):
    token = _csrf(client)
    r = client.post(
        "/login", data={"username": "admin", "password": "wrong", "csrf_token": token}
    )
    assert r.status_code == 401


def test_login_correct_password_redirects(client, tmp_path):

    token = _csrf(client)
    # provision the admin account (happens on first authenticate attempt)
    client.post("/login", data={"username": "admin", "password": "x", "csrf_token": token})
    import sys

    main_mod = sys.modules["app.main"]
    secrets_file = main_mod.get_settings().data_dir / "secrets" / "admin_password"
    assert secrets_file.exists()
    pw = secrets_file.read_text().strip()
    r = client.post(
        "/login",
        data={"username": "admin", "password": pw, "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303


def test_login_throttle_locks_out(client):
    token = _csrf(client)
    for _ in range(5):
        client.post(
            "/login", data={"username": "admin", "password": "wrong", "csrf_token": token}
        )
    r = client.post(
        "/login", data={"username": "admin", "password": "wrong", "csrf_token": token}
    )
    assert r.status_code == 429


def test_post_without_csrf_rejected(client):
    client.get("/login")
    r = client.post("/login", data={"username": "admin", "password": "x"})
    assert r.status_code == 403


def test_legacy_webhook_retired(client):
    r = client.post("/webhook/git/someuser__example.com", content=b"{}")
    assert r.status_code == 403
    assert "retired" in r.json()["error"]


def test_webhook_rejects_bad_secret(client):
    r = client.post("/webhook/git/someuser__example.com/badsecret", content=b"{}")
    assert r.status_code in (403, 404)


def test_import_page_requires_admin(client):
    r = client.get("/import", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_import_page_for_admin(client):
    import sys

    token = _csrf(client)
    client.post("/login", data={"username": "admin", "password": "x", "csrf_token": token})
    data_dir = sys.modules["app.main"].get_settings().data_dir
    pw = (data_dir / "secrets" / "admin_password").read_text().strip()
    client.post("/login", data={"username": "admin", "password": pw, "csrf_token": token})
    (data_dir / "imports").mkdir(parents=True, exist_ok=True)
    (data_dir / "imports" / "example.com.tar.gz").write_bytes(b"x")
    r = client.get("/import")
    assert r.status_code == 200 and "example.com.tar.gz" in r.text
    token = re.search(r'name="csrf_token" value="([^"]+)"', r.text).group(1)
    r = client.post(
        "/import",
        data={"archive": "example.com.tar.gz", "password": "short", "csrf_token": token},
    )
    assert "at least 10 characters" in r.text


def _admin(client):
    import sys

    token = _csrf(client)
    client.post("/login", data={"username": "admin", "password": "x", "csrf_token": token})
    data_dir = sys.modules["app.main"].get_settings().data_dir
    pw = (data_dir / "secrets" / "admin_password").read_text().strip()
    client.post("/login", data={"username": "admin", "password": pw, "csrf_token": token})
    return data_dir


@pytest.mark.parametrize("mail", [False, True])
def test_mail_features_follow_the_install_choice(client, mail):
    """A server installed without mail shows no mail links, columns or limits."""
    import json

    data_dir = _admin(client)
    features = data_dir / "features.json"
    current = json.loads(features.read_text()) if features.exists() else {}
    features.write_text(json.dumps({**current, "web": True, "mail": mail, "mariadb": True}))
    pages = {path: client.get(path) for path in ("/", "/users", "/domains", "/settings", "/import")}
    for path, r in pages.items():
        assert r.status_code == 200, path
        assert ('href="/admin/spam"' in r.text) is mail, path
        assert ("Mail module off" not in r.text), path
        assert ("badge\">off" not in r.text), path
    assert ("Mailboxes" in pages["/users"].text) is mail
    assert ("<th>Mail</th>" in pages["/domains"].text) is mail
    assert ("mailboxes" in pages["/import"].text) is mail
    spam = client.get("/admin/spam")
    assert ("not selected during install" in spam.text) is (not mail)
