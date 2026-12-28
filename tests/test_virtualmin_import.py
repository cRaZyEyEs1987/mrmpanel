from __future__ import annotations

import io
import os
import tarfile

import pytest

from app.config import get_settings
from app.services import virtualmin_import as vm

HASH = "$6$saltsalt$abcdefabcdef"


def _archive(path, extra=()):
    files = {
        "./.backup/example.com_virtualmin": "dom=example.com\nuser=example\nphp_version=8.4\n",
        "./.backup/example.com_virtualmin_plan": "name=Default\n",
        "./.backup/example.com_mysql": "hosts=localhost\n",
        "./.backup/example.com_mysql_shop": "CREATE TABLE t (id int);\n",
        "./.backup/example.com_mail_users": (
            f"example:{HASH}:1:1::/home/example:/bin/bash:example@example.com:0:-\n\n"
            f"info@example.com:{HASH}:2:1::/home/example/homes/info:/dev/null:info@example.com:0:-\n"
        ),
        "./public_html/index.php": "<?php echo 1;",
        **dict(extra),
    }
    with tarfile.open(path, "w:gz") as tar:
        for name, body in files.items():
            data = body.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o4755
            tar.addfile(info, io.BytesIO(data))
    return path


def test_inspect_reports_contents_without_hashes(tmp_path):
    info = vm.inspect(_archive(tmp_path / "a.tar.gz"))
    assert info["domain"] == "example.com"
    assert info["databases"] == ["shop"]
    assert info["mailboxes"] == ["example@example.com", "info@example.com"]
    assert info["stack"] == "php-nginx-fpm"
    assert HASH not in str(vm.public_report(info))


def test_unsafe_member_names_are_ignored(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "home_root", tmp_path)
    for name in ("../x", "/etc/passwd", "public_html/../../x", "."):
        assert vm.safe_relative(name) is None
    archive = _archive(tmp_path / "a.tar.gz", [("./public_html/../../evil", "x")])
    with tarfile.open(archive) as tar:
        members = vm._members_under(tar, "public_html")
        assert [str(rel) for rel, _ in members] == ["index.php"]
        dest = tmp_path / "site"
        dest.mkdir()
        assert vm._copy_tree(tar, members, dest) == 1
    assert not os.stat(dest / "index.php").st_mode & 0o4000


def test_gnu_incremental_timestamp_prefix():
    assert str(vm.safe_relative("15314040465/./.backup/x")) == ".backup/x"
    assert vm.safe_relative("15314040465/./../x") is None


def test_not_a_virtualmin_backup(tmp_path):
    path = tmp_path / "b.tar.gz"
    with tarfile.open(path, "w:gz"):
        pass
    with pytest.raises(ValueError):
        vm.inspect(path)


def test_dump_and_env_rewrites():
    sql = vm.clean_dump(b"CREATE DATABASE `a`;\nUSE `a`;\nINSERT INTO t VALUES (1);\n")
    assert sql == b"INSERT INTO t VALUES (1);\n"
    db = {"host": "h", "port": "3306", "db_name": "n", "db_user": "u", "db_password": "p\\1"}
    out = vm.rewrite_env("APP=x\nDB_HOST=localhost\nDB_PASSWORD=old\n", db)
    assert out == "APP=x\nDB_HOST=h\nDB_PASSWORD=p\\1\n"


@pytest.mark.parametrize(
    "wordpress,php,db,htaccess,nginx,stack",
    [(True, 5, True, True, False, "wordpress"), (True, 5, True, False, True, "wordpress"),
     (False, 5, True, True, False, "php-apache-mysql"), (False, 0, False, True, False, "php-apache-mysql"),
     (False, 5, True, False, False, "php-nginx-fpm"), (False, 5, False, False, False, "php-apache"),
     (False, 0, False, False, False, "static-nginx"), (False, 5, True, True, True, "php-nginx-fpm"),
     (False, 5, False, False, True, "php-nginx-fpm"), (False, 0, False, True, True, "static-nginx")],
)
def test_stack_choice(wordpress, php, db, htaccess, nginx, stack):
    assert vm.pick_stack(wordpress, php, db, htaccess, nginx) == stack
