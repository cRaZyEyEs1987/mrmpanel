"""The welcome page must never replace an existing homepage."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "panel"))


@pytest.mark.parametrize("existing,expected", [([], True), ([{"domain": "example.com"}], False)])
def test_welcome_page_only_for_a_new_site(monkeypatch, tmp_path, existing, expected):
    from app.config import get_settings
    from app.services import sites, users, welcome_site

    monkeypatch.setattr(get_settings(), "home_root", tmp_path)
    (tmp_path / "index.html").write_text("mine")
    monkeypatch.setattr(users, "get_hosting_user", lambda u: {"username": u})
    monkeypatch.setattr(users, "ensure_domain_dir", lambda u, d: tmp_path)
    monkeypatch.setattr(sites, "list_sites_for_user", lambda u: existing)
    monkeypatch.setattr(sites, "deploy_site", lambda *a: None)
    welcome_site.ensure_welcome_site("server1.example.com")
    assert ((tmp_path / "index.html").read_text() != "mine") is expected
