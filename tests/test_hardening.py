"""A hosting user controls their home; root must not be led out of it."""

from __future__ import annotations

import pytest
from starlette.requests import Request

from app.config import get_settings
from app.services import adminer, mail, safefs, sites, users


@pytest.fixture
def homes(monkeypatch, tmp_path):
    root = tmp_path / "home"
    (root / "alice" / "domains" / "a.test").mkdir(parents=True)
    (tmp_path / "secret").write_text("root only")
    monkeypatch.setattr(get_settings(), "home_root", root)
    return root


def test_reading_and_writing_refuse_links(homes, tmp_path):
    link = homes / "alice" / "domains" / "a.test" / "x"
    link.symlink_to(tmp_path / "secret")
    with pytest.raises(safefs.UnsafePath):
        safefs.read_text(link)
    with pytest.raises(safefs.UnsafePath):
        safefs.write_text(link, "changed")
    assert (tmp_path / "secret").read_text() == "root only"


def test_linked_parent_folder_is_refused(homes, tmp_path):
    (homes / "alice" / "config").symlink_to(tmp_path)
    with pytest.raises(safefs.UnsafePath):
        safefs.write_text(homes / "alice" / "config" / "secret", "changed")
    assert (tmp_path / "secret").read_text() == "root only"


def test_paths_outside_the_homes_are_refused(homes, tmp_path):
    for path in (tmp_path / "secret", homes / "alice" / ".." / ".." / "secret"):
        with pytest.raises(safefs.UnsafePath):
            safefs.read_text(path)


def test_hard_link_is_not_written(homes, tmp_path):
    target = homes / "alice" / "domains" / "a.test" / "x"
    target.hardlink_to(tmp_path / "secret")
    with pytest.raises(safefs.UnsafePath):
        safefs.write_text(target, "changed")


def test_harden_sets_planted_links_aside(homes, tmp_path):
    site = homes / "alice" / "domains" / "a.test"
    site.rmdir()
    site.symlink_to("/")
    users.harden_home("alice")
    assert not site.is_symlink()
    assert (homes / "alice" / "backups").is_dir()


def test_container_is_never_given_a_linked_folder(homes):
    site = homes / "alice" / "domains" / "b.test"
    site.symlink_to("/")
    with pytest.raises(OSError):
        sites._build_mounts("alice", site, {})


@pytest.mark.parametrize("local", ["../victim.test/info", "a/b", "..", ".hidden", "a..b"])
def test_mailbox_names_cannot_be_paths(local):
    with pytest.raises(ValueError):
        mail.mailbox_address(local, "alice.test")


def _request(peer: str, forwarded: str) -> Request:
    headers = [(b"x-forwarded-for", forwarded.encode())]
    return Request({"type": "http", "headers": headers, "client": (peer, 1)})


def test_forwarded_address_only_from_the_proxy():
    from app.main import _client_ip

    assert _client_ip(_request("8.8.8.8", "1.1.1.1")) == "8.8.8.8"
    assert _client_ip(_request("172.18.0.2", "6.6.6.6, 1.1.1.1")) == "1.1.1.1"


def test_adminer_needs_a_signed_token():
    assert adminer.check_token(adminer.make_token(), 60)
    assert not adminer.check_token("forged", 60)
