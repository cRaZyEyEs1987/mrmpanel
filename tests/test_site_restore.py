"""Restoring must leave files usable by the application that owns them."""

from __future__ import annotations

import io
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "panel"))

import pytest  # noqa: E402

from app.config import get_settings  # noqa: E402
from app.services import safefs, site_backups, users  # noqa: E402


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "home_root", tmp_path)


def _archive(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, uid, is_dir in entries:
            info = tarfile.TarInfo(f"files/{name}")
            info.uid = info.gid = uid
            info.mode = 0o755 if is_dir else 0o644
            if is_dir:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = 1
                tar.addfile(info, io.BytesIO(b"x"))
    buf.seek(0)
    return tarfile.open(fileobj=buf)


def test_restore_keeps_allowed_owners_and_replaces_the_rest(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(safefs, "set_owner", lambda fd, name, owner: seen.__setitem__(name, owner))
    monkeypatch.setattr(safefs, "_fchown", lambda fd, owner: seen.__setitem__(Path(f"/proc/self/fd/{fd}").resolve().name, owner))
    tar = _archive([("web", 33, True), ("web/mine.txt", 1001, False), ("root.txt", 0, False), ("other.txt", 1234, False)])

    site_backups._extract_files(tar, tmp_path, "files/", (33, 33), ((1001, 1001), (33, 33)))

    assert seen == {"web": (33, 33), "mine.txt": (1001, 1001), "root.txt": (33, 33), "other.txt": (33, 33)}


def test_clear_dir_keeps_version_control(tmp_path):
    for name in (".git/HEAD", "sub/.git/HEAD", "sub/page.php", "index.php", "gone/x"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")

    safefs.clear_dir(tmp_path, keep=site_backups.VCS_DIR_NAMES)

    left = sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*") if p.is_file())
    assert left == [".git/HEAD", "sub/.git/HEAD"]


def test_wordpress_files_belong_to_the_web_user(monkeypatch):
    monkeypatch.setattr(users, "owner_ids", lambda username: (1001, 1001))
    assert users.site_file_owner("wordpress", "bob") == (33, 33)
    assert users.site_file_owner("static-nginx", "bob") == (1001, 1001)


def test_upgrade_repairs_only_wordpress_sites(monkeypatch, tmp_path):
    from app.services import sites

    rows = [{"domain": "wp.test", "stack": "wordpress"}, {"domain": "static.test", "stack": "static-nginx"}]
    changed = []
    monkeypatch.setattr(sites, "list_sites", lambda: rows)
    monkeypatch.setattr(sites, "site_files_directory", lambda site: tmp_path)
    monkeypatch.setattr(sites.safefs, "chown_tree", lambda path, uid, gid: changed.append((uid, gid)))

    assert sites.repair_wordpress_ownership() == ["wp.test"]
    assert changed == [(33, 33)]
