"""Per-site backups for hosting users (files + linked database)."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

from ..config import get_settings
from . import safefs, sites
from .users import (
    WEB_GID,
    WEB_UID,
    grant_operator_access,
    harden_home,
    owner_ids,
    site_file_owner,
    user_home,
)

FORMAT_VERSION = 1
DEFAULT_KEEP_PER_SITE = 5
MAX_KEEP_PER_SITE = 20
BACKUP_MAX_AGE_DAYS = 7
BACKUP_NAME_RE = re.compile(
    r"^(?:sitebk|accountbk)-\d{8}-\d{6}-[a-z0-9][a-z0-9_.-]{0,80}\.tar\.gz$"
)
VCS_DIR_NAMES = frozenset({".git", ".svn", ".hg"})
# Build caches / deps — recreated on next start for Node stacks; keeps archives small.
EXCLUDE_DIR_NAMES = frozenset(
    {
        "node_modules",
        ".next",
        ".nuxt",
        ".output",
        ".cache",
        "__pycache__",
        ".git",
        ".svn",
        ".hg",
    }
)


def backups_dir(username: str) -> Path:
    """The account's backup folder: readable by the user, writable only by root."""
    home = user_home(username)
    path = home / "backups"
    if home.is_dir():
        harden_home(username)
    else:
        path.mkdir(parents=True, exist_ok=True)
    return path


def _remove_archive(path: Path) -> None:
    with safefs.unlocked(path.parent):
        safefs.unlink(path)
        safefs.unlink(verify_sidecar_path(path), missing_ok=True)


def _publish_archive(username: str, dest: Path) -> None:
    """Hand a new archive to its account: readable, not editable."""
    ids = owner_ids(username)
    if os.geteuid() == 0 and ids:
        with safefs.open_file(dest) as fd:
            os.fchown(fd, 0, ids[1])
            os.fchmod(fd, 0o640)
    else:
        dest.chmod(0o600)


def _site_entries(files_path: Path, tar: tarfile.TarFile, prefix: str) -> int:
    """Add a site tree to the archive without ever following a link."""
    count = 0
    for rel_root, dirs, files, fd in safefs.walk(files_path):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIR_NAMES]
        for name in [*dirs, *files]:
            rel = f"{rel_root}/{name}" if rel_root else name
            if _should_exclude(Path(rel)):
                continue
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            info = tarfile.TarInfo(name=f"{prefix}/{rel}")
            info.mtime = int(st.st_mtime)
            info.mode = stat.S_IMODE(st.st_mode)
            info.uid, info.gid = st.st_uid, st.st_gid
            if stat.S_ISDIR(st.st_mode):
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif stat.S_ISLNK(st.st_mode):
                info.type = tarfile.SYMTYPE
                info.linkname = os.readlink(name, dir_fd=fd)
                tar.addfile(info)
                count += 1
            elif stat.S_ISREG(st.st_mode):
                handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                with os.fdopen(handle, "rb") as fh:
                    info.size = os.fstat(fh.fileno()).st_size
                    tar.addfile(info, fileobj=fh)
                count += 1
    return count


def _count_entries(files_path: Path) -> int:
    total = 0
    for rel_root, dirs, files, fd in safefs.walk(files_path):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIR_NAMES]
        for name in [*dirs, *files]:
            if _should_exclude(Path(rel_root) / name):
                continue
            mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
            total += stat.S_ISREG(mode) or stat.S_ISLNK(mode)
    return total


def _safe_slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9._-]+", "-", (value or "").strip().lower())
    slug = slug.strip(".-") or "site"
    return slug[:80]


def _archive_path(username: str, name: str) -> Path:
    if not BACKUP_NAME_RE.fullmatch(name):
        raise ValueError("Invalid backup name")
    root = backups_dir(username).resolve()
    path = (root / name).resolve()
    path.relative_to(root)
    return path


def list_backups(username: str, site_id: str | None = None) -> list[dict[str, Any]]:
    root = backups_dir(username)
    rows: list[dict[str, Any]] = []
    globbed = list(root.glob("sitebk-*.tar.gz")) + list(root.glob("accountbk-*.tar.gz"))
    for path in sorted(globbed, key=lambda p: p.name, reverse=True):
        if not BACKUP_NAME_RE.fullmatch(path.name):
            continue
        try:
            meta = _read_manifest(path)
        except Exception:
            meta = {}
        if site_id and meta.get("site_id") != site_id:
            continue
        try:
            st = path.stat()
        except OSError:
            continue
        rows.append(
            {
                "name": path.name,
                "path": str(path),
                "size": st.st_size,
                "mtime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime)),
                "site_id": meta.get("site_id"),
                "domain": meta.get("domain"),
                "stack": meta.get("stack"),
                "has_database": bool(meta.get("has_database")),
                "db_engine": meta.get("db_engine"),
                "created_at": meta.get("created_at")
                or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime)),
                "kind": meta.get("kind") or "site",
                "site_count": len(meta.get("sites") or []) if meta.get("kind") == "account" else None,
                "verify": _read_sidecar(path) or None,
                "age_days": max(0, int((time.time() - st.st_mtime) // 86400)),
                "expires_in_days": max(0, BACKUP_MAX_AGE_DAYS - int((time.time() - st.st_mtime) // 86400)),
            }
        )
    return rows


def _read_manifest(archive: Path) -> dict[str, Any]:
    with tarfile.open(archive, "r:gz") as tar:
        member = tar.getmember("manifest.json")
        raw = tar.extractfile(member)
        if raw is None:
            return {}
        data = json.loads(raw.read().decode("utf-8"))
        return data if isinstance(data, dict) else {}


def _should_exclude(rel: Path) -> bool:
    parts = rel.parts
    if not parts:
        return False
    for part in parts:
        if part in EXCLUDE_DIR_NAMES:
            return True
    return False


def _mariadb_container() -> str:
    for name in ("mrmpanel-mariadb", "compose-mariadb-1", "mariadb"):
        r = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", name],
            capture_output=True,
            text=True,
        )
        if r.returncode == 0 and r.stdout.strip() == "true":
            return name
    raise RuntimeError("MariaDB container is not running")


def _postgres_container() -> str:
    for name in ("mrmpanel-postgres", "compose-postgres-1", "postgres"):
        r = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", name],
            capture_output=True,
            text=True,
        )
        if r.returncode == 0 and r.stdout.strip() == "true":
            return name
    raise RuntimeError("PostgreSQL container is not running")


def _dump_database(db_info: dict[str, Any], dest: Path) -> str:
    engine = str(db_info.get("engine") or "").strip().lower()
    db_name = str(db_info.get("db_name") or "").strip()
    if not db_name or not all(ch.isalnum() or ch == "_" for ch in db_name):
        raise ValueError("Unsafe database name")
    if engine == "mariadb":
        root_pw = (
            get_settings().data_dir / "secrets" / "mariadb_root_password"
        ).read_text().strip()
        cname = _mariadb_container()
        with dest.open("wb") as out:
            r = subprocess.run(
                [
                    "docker",
                    "exec",
                    "-e",
                    "MYSQL_PWD",
                    cname,
                    "mariadb-dump",
                    "-uroot",
                    "--single-transaction",
                    "--routines",
                    "--databases",
                    db_name,
                ],
                stdout=out,
                stderr=subprocess.PIPE,
                env={**os.environ, "MYSQL_PWD": root_pw},
            )
        if r.returncode != 0:
            raise RuntimeError(
                (r.stderr or b"mariadb-dump failed").decode("utf-8", "replace")[-500:]
            )
        return "database.sql"
    if engine == "postgres":
        cname = _postgres_container()
        with dest.open("wb") as out:
            r = subprocess.run(
                [
                    "docker",
                    "exec",
                    cname,
                    "pg_dump",
                    "-U",
                    "mrmpanel",
                    "-d",
                    db_name,
                    "--clean",
                    "--if-exists",
                    "--no-owner",
                    "--no-acl",
                ],
                stdout=out,
                stderr=subprocess.PIPE,
            )
        if r.returncode != 0:
            raise RuntimeError(
                (r.stderr or b"pg_dump failed").decode("utf-8", "replace")[-500:]
            )
        return "database.sql"
    raise ValueError(f"Unsupported database engine: {engine}")


_DEFINER_RE = re.compile(rb"DEFINER=`(?:[^`]|``)*`@`(?:[^`]|``)*`")


def _strip_definers(sql: bytes) -> bytes:
    """Dumps made as root name root as the definer, which a site login cannot set."""
    return b"".join(
        line if line.startswith(b"INSERT ") else _DEFINER_RE.sub(b"", line)
        for line in sql.splitlines(keepends=True)
    )


def _import_database(db_info: dict[str, Any], dump_path: Path) -> None:
    """Load a dump using the site's own database login, so the SQL can only
    reach what that site can already reach."""
    engine = str(db_info.get("engine") or "").strip().lower()
    db_name = str(db_info.get("db_name") or "").strip()
    db_user = str(db_info.get("db_user") or "").strip()
    password = str(db_info.get("db_password") or "")
    for ident in (db_name, db_user):
        if not ident or not all(ch.isalnum() or ch == "_" for ch in ident):
            raise ValueError("Unsafe database name")
    sql = dump_path.read_bytes()
    env = {**os.environ}
    if engine == "mariadb":
        env["MYSQL_PWD"] = password
        # --sandbox disables client commands such as "system".
        cmd = ["docker", "exec", "-i", "-e", "MYSQL_PWD", _mariadb_container(),
               "mariadb", "--sandbox", f"-u{db_user}", db_name]
        sql = _strip_definers(sql)
    elif engine == "postgres":
        env["PGPASSWORD"] = password
        cmd = ["docker", "exec", "-i", "-e", "PGPASSWORD", _postgres_container(),
               "psql", "-U", db_user, "-d", db_name, "-v", "ON_ERROR_STOP=1"]
    else:
        raise ValueError(f"Unsupported database engine: {engine}")
    r = subprocess.run(cmd, input=sql, capture_output=True, env=env)
    if r.returncode != 0:
        raise RuntimeError(
            (r.stderr or b"database restore failed").decode("utf-8", "replace")[-500:]
        )


def _verify_path(username: str) -> str:
    return username.strip()


def verify_sidecar_path(archive: Path) -> Path:
    return archive.parent / (archive.name + ".verify.json")


def _read_sidecar(archive: Path) -> dict[str, Any]:
    try:
        data = json.loads(verify_sidecar_path(archive).read_text())
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def verify_backup_file(archive: Path) -> dict[str, Any]:
    """Prove a backup is restorable as far as the archive itself is concerned:
    every byte of the gzip stream is read (catches corruption/truncation),
    the manifest must parse, and the manifest's declared file count is checked
    against what the archive actually contains. Result is cached in a
    sidecar file next to the archive."""
    result: dict[str, Any] = {
        "ok": False,
        "verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "file_count": 0,
        "error": None,
    }
    try:
        files = 0
        manifest: dict[str, Any] | None = None
        has_db_dump = False
        names: set[str] = set()
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:  # iterating reads every entry header
                names.add(member.name)
                if member.isfile():
                    files += 1
                    if member.name.endswith("database.sql") or member.name.endswith("/database.sql"):
                        has_db_dump = True
                    if member.name == "manifest.json":
                        raw = tar.extractfile(member)
                        parsed = json.loads(raw.read().decode("utf-8")) if raw else {}
                        manifest = parsed if isinstance(parsed, dict) else {}
                    else:
                        # read file data end-to-end so corrupt gzip bodies fail here
                        fobj = tar.extractfile(member)
                        if fobj is not None:
                            while fobj.read(1024 * 1024):
                                pass
        if manifest is None:
            result["error"] = "manifest.json missing"
        elif not isinstance(manifest, dict):
            result["error"] = "manifest is not valid JSON"
        else:
            declared = manifest.get("file_count")
            if isinstance(declared, int) and declared > files:
                result["error"] = f"manifest expects {declared} files, archive holds {files}"
            elif manifest.get("has_database") and not has_db_dump:
                result["error"] = "database backup declared but no database.sql inside"
            elif manifest.get("kind") == "account":
                failed = []
                for sd in manifest.get("sites") or []:
                    if not isinstance(sd, dict):
                        continue
                    slug = _safe_slug(str(sd.get("domain") or sd.get("site_id") or "site"))
                    if sd.get("db_error"):
                        failed.append(f"{sd.get('domain')}: database dump failed")
                    elif sd.get("has_database") and f"sites/{slug}/database.sql" not in names:
                        failed.append(f"{sd.get('domain')}: database dump missing")
                if failed:
                    result["error"] = "; ".join(failed)
                else:
                    result["ok"] = True
            else:
                result["ok"] = True
            result["file_count"] = files
    except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
        result["error"] = f"archive unreadable: {exc}"
    try:
        verify_sidecar_path(archive).write_text(json.dumps(result, indent=2))
    except OSError:
        pass
    return result


def verify_backup(username: str, name: str) -> dict[str, Any]:
    return verify_backup_file(_archive_path(username, name))


def sweep_expired_backups(max_age_days: int = BACKUP_MAX_AGE_DAYS) -> list[str]:
    """Delete backups older than max_age_days across every hosting user.
    Never deletes the newest remaining archive of a group (per site for site
    backups; per user for account backups) so an account is never left with
    no backup at all. Returns human-readable notes."""
    from .users import list_hosting_users

    notes: list[str] = []
    for meta in list_hosting_users():
        username = str(meta.get("username") or "")
        if not username:
            continue
        rows = list_backups(username)
        newest_by_group: dict[str, str] = {}
        for row in rows:  # rows are newest-first by name (timestamped)
            group = "account" if row.get("kind") == "account" else f"site:{row.get('site_id') or row['name']}"
            newest_by_group.setdefault(group, row["name"])
        for row in rows:
            path = Path(row["path"])
            try:
                age = time.time() - path.stat().st_mtime
            except OSError:
                continue
            if age <= max_age_days * 86400:
                continue
            if newest_by_group.get("account" if row.get("kind") == "account" else f"site:{row.get('site_id') or row['name']}") == row["name"]:
                notes.append(f"{username}: kept {row['name']} (only backup left for its group)")
                continue
            try:
                _remove_archive(path)
                notes.append(f"{username}: expired {row['name']} removed")
            except OSError as exc:
                notes.append(f"{username}: could not remove {row['name']}: {exc}")
    return notes


def prune_site_backups(
    username: str, site_id: str, keep: int = DEFAULT_KEEP_PER_SITE
) -> list[str]:
    keep = max(1, min(MAX_KEEP_PER_SITE, int(keep)))
    items = list_backups(username, site_id=site_id)
    removed: list[str] = []
    for item in items[keep:]:
        try:
            _remove_archive(Path(item["path"]))
            removed.append(item["name"])
        except OSError:
            pass
    return removed


def create_backup(username: str, site_id: str) -> dict[str, Any]:
    site = sites.site_owned_by(site_id, username)
    if not site:
        raise ValueError("Site not found")
    files_path = sites.site_files_directory(site)
    if files_path is None:
        raise ValueError("Site files directory not found")

    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    domain = str(site.get("domain") or site_id)
    name = f"sitebk-{stamp}-{_safe_slug(domain)}.tar.gz"
    dest = backups_dir(username) / name

    db_info = site.get("db") if isinstance(site.get("db"), dict) else None
    has_db = bool(db_info and db_info.get("db_name") and db_info.get("engine"))

    stage = Path(tempfile.mkdtemp(prefix="mrm-sitebk-"))
    try:
        manifest = {
            "format": FORMAT_VERSION,
            "kind": "site",
            "site_id": site_id,
            "domain": domain,
            "username": username,
            "stack": site.get("stack"),
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "has_database": has_db,
            "db_engine": (db_info or {}).get("engine") if has_db else None,
            "db_name": (db_info or {}).get("db_name") if has_db else None,
            "excludes": sorted(EXCLUDE_DIR_NAMES),
        }
        dump_name = None
        if has_db:
            dump_path = stage / "database.sql"
            dump_name = _dump_database(db_info or {}, dump_path)
            manifest["database_file"] = dump_name

        # Count first so the manifest can record it.
        file_count = _count_entries(files_path)
        manifest["file_count"] = file_count

        with tarfile.open(dest, "x:gz") as tar:
            man_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
            info = tarfile.TarInfo(name="manifest.json")
            info.size = len(man_bytes)
            info.mtime = int(time.time())
            tar.addfile(info, fileobj=io.BytesIO(man_bytes))
            _site_entries(files_path, tar, "files")
            if has_db and dump_name:
                tar.add(stage / "database.sql", arcname=dump_name)

        _publish_archive(username, dest)
        grant_operator_access(dest, recursive=False)
        pruned = prune_site_backups(username, site_id)
        verify = verify_backup_file(dest)
        st = dest.stat()
        return {
            "ok": True,
            "name": name,
            "path": str(dest),
            "size": st.st_size,
            "site_id": site_id,
            "domain": domain,
            "has_database": has_db,
            "file_count": file_count,
            "pruned": pruned,
            "created_at": manifest["created_at"],
            "verify": verify,
        }
    except Exception:
        if dest.exists():
            _remove_archive(dest)
        raise
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def get_backup_file(username: str, name: str) -> Path:
    path = _archive_path(username, name)
    if not path.is_file():
        raise FileNotFoundError("Backup not found")
    return path


def delete_backup(username: str, name: str) -> None:
    path = _archive_path(username, name)
    if not path.is_file():
        raise FileNotFoundError("Backup not found")
    _remove_archive(path)


def _stop_site_container(site: dict[str, Any]) -> None:
    cname = str(site.get("container") or "")
    if not cname:
        return
    subprocess.run(
        ["docker", "stop", cname],
        capture_output=True,
        text=True,
        timeout=120,
    )


def _start_site_container(site: dict[str, Any]) -> None:
    cname = str(site.get("container") or "")
    if not cname:
        return
    r = subprocess.run(
        ["docker", "start", cname],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout or "docker start failed").strip()[-500:])


def _link_target_safe(dest: Path, rel: str, linkname: str) -> bool:
    """True if recreating this symlink cannot escape dest.

    The check is lexical on purpose: every symlink we recreate must point
    somewhere inside the tree using normalized relative resolution. Since no
    absolute or escaping links are ever recreated, chained links cannot
    escape either.
    """
    if not linkname or linkname.startswith("/"):
        return False
    link_dir = os.path.dirname(os.path.join(str(dest), rel))
    final = os.path.normpath(os.path.join(link_dir, linkname))
    root = os.path.normpath(str(dest))
    return final == root or final.startswith(root + os.sep)


def _extract_files(
    tar: tarfile.TarFile,
    dest: Path,
    prefix: str = "files/",
    owner: tuple[int, int] | None = None,
    allowed: tuple[tuple[int, int], ...] = (),
) -> tuple[int, int]:
    """Extract members under prefix into dest. Returns (files_written, links_skipped).

    An entry keeps its recorded owner only if that is one of ``allowed``;
    anything else (root, another account, older backups) gets ``owner``.
    """
    count = 0
    links_skipped = 0
    for member in tar.getmembers():
        name = member.name.lstrip("./")
        if not name.startswith(prefix):
            continue
        rel = name[len(prefix) :].rstrip("/")
        parts = Path(rel).parts
        if not rel or rel.startswith("/") or ".." in parts:
            continue
        target = dest.joinpath(*parts)
        recorded = (member.uid, member.gid)
        wanted = recorded if recorded in allowed else owner
        try:
            if member.isdir():
                with safefs.open_dir(target.parent, create=True, owner=owner) as parent:
                    with safefs.open_dir(target, create=True, owner=owner):
                        pass
                    if wanted:
                        safefs.set_owner(parent, target.name, wanted)
                continue
            with safefs.open_dir(target.parent, create=True, owner=owner) as parent:
                if member.issym():
                    # Recreate symlinks only when relative and inside the tree.
                    if _link_target_safe(dest, rel, member.linkname or ""):
                        try:
                            os.unlink(target.name, dir_fd=parent)
                        except FileNotFoundError:
                            pass
                        os.symlink(member.linkname, target.name, dir_fd=parent)
                        if wanted:
                            safefs.set_owner(parent, target.name, wanted)
                        count += 1
                    else:
                        links_skipped += 1
                    continue
            if not member.isfile():
                # Devices, fifos and hard links are never recreated.
                continue
            source = tar.extractfile(member)
            if source is None:
                continue
            safefs.write_bytes(target, source.read(), owner=wanted, mode=member.mode & 0o777 or 0o644)
            count += 1
        except safefs.UnsafePath:
            links_skipped += 1
    return count, links_skipped


def _restore_one(
    tar: tarfile.TarFile,
    stage: Path,
    username: str,
    site: dict[str, Any],
    prefix: str,
    dump_member: str | None,
) -> tuple[int, int]:
    """Restore one site. The database goes first: if it fails, files are untouched."""
    files_path = sites.site_files_directory(site)
    if files_path is None:
        raise ValueError("Site files directory not found")
    dump_path = None
    if dump_member:
        raw = tar.extractfile(tar.getmember(dump_member))
        if raw is None:
            raise RuntimeError("Database dump missing from archive")
        dump_path = stage / "database.sql"
        dump_path.write_bytes(raw.read())

    _stop_site_container(site)
    try:
        if dump_path:
            _import_database(site.get("db") or {}, dump_path)
        # Version control folders are not in backups, so a restore must not delete them.
        safefs.clear_dir(files_path, keep=VCS_DIR_NAMES)
        ids = site_file_owner(str(site.get("stack") or ""), username)
        allowed = tuple(i for i in (owner_ids(username), (WEB_UID, WEB_GID)) if i)
        result = _extract_files(tar, files_path, prefix, ids, allowed)
        if ids:
            safefs.chown_dir(files_path, ids)  # the top folder is not in the archive
        grant_operator_access(files_path, recursive=True)
    finally:
        _start_site_container(site)
    return result


def _check_database_match(site: dict[str, Any], engine: str) -> None:
    db_info = site.get("db") if isinstance(site.get("db"), dict) else None
    if not db_info or not db_info.get("db_name"):
        raise ValueError("Backup includes a database but this site has no linked database")
    if engine != str(db_info.get("engine") or ""):
        raise ValueError("Database engine mismatch between backup and live site")


def restore_backup(username: str, name: str) -> dict[str, Any]:
    path = get_backup_file(username, name)
    # Only archives the panel wrote: a user must not be able to edit them.
    if path.lstat().st_uid != os.geteuid():
        raise ValueError(
            "This backup is editable by the account, so it cannot be restored from the panel. "
            "Create a new backup."
        )
    meta = _read_manifest(path)
    kind = meta.get("kind")
    if kind not in {"site", "account"} or int(meta.get("format") or 0) != FORMAT_VERSION:
        raise ValueError("Unsupported backup format")
    if meta.get("username") and meta.get("username") != username:
        raise ValueError("Backup does not belong to this account")

    # Read the whole archive before anything live is touched.
    check = verify_backup_file(path)
    if not check.get("ok"):
        raise ValueError(f"Backup failed verification, nothing was changed: {check.get('error')}")

    plan: list[tuple[dict[str, Any], str, str | None]] = []
    skipped: list[str] = []
    if kind == "site":
        site = sites.site_owned_by(str(meta.get("site_id") or ""), username)
        if not site:
            raise ValueError(
                "Site from this backup is no longer deployed. Redeploy the site first, then restore."
            )
        dump = None
        if meta.get("has_database"):
            _check_database_match(site, str(meta.get("db_engine") or ""))
            dump = str(meta.get("database_file") or "database.sql")
        plan.append((site, "files/", dump))
    else:
        for entry in meta.get("sites") or []:
            site = sites.site_owned_by(str(entry.get("site_id") or ""), username)
            if not site:
                skipped.append(str(entry.get("domain") or entry.get("site_id")))
                continue
            slug = _safe_slug(str(entry.get("domain") or entry.get("site_id") or "site"))
            dump = None
            if entry.get("has_database"):
                _check_database_match(site, str(entry.get("db_engine") or ""))
                dump = f"sites/{slug}/database.sql"
            plan.append((site, f"sites/{slug}/files/", dump))
        if not plan:
            raise ValueError("None of the sites in this backup are deployed any more")

    stage = Path(tempfile.mkdtemp(prefix="mrm-sitebk-restore-"))
    try:
        files = links = 0
        with tarfile.open(path, "r:gz") as tar:
            for site, prefix, dump in plan:
                done, bad = _restore_one(tar, stage, username, site, prefix, dump)
                files += done
                links += bad
        return {
            "ok": True,
            "name": name,
            "site_id": plan[0][0].get("id"),
            "domain": ", ".join(str(s.get("domain")) for s, _p, _d in plan),
            "files_restored": files,
            "database_restored": any(d for _s, _p, d in plan),
            "unsafe_links_skipped": links,
            "sites_skipped": skipped,
        }
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def create_account_backup(username: str, schedule: str = "") -> dict[str, Any]:
    """Archive every site (files + database) owned by the account, plus the
    mailbox definitions of its domains, into one tar.gz in the account's
    backups folder. Mail message stores are not included — they can be huge
    and are the server's responsibility, not the site's."""
    user_sites = sites.list_sites_for_user(username)
    if not user_sites:
        raise ValueError("This account has no sites to back up")

    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    name = f"accountbk-{stamp}-{_safe_slug(username)}.tar.gz"
    dest = backups_dir(username) / name
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    stage = Path(tempfile.mkdtemp(prefix="mrm-accountbk-"))
    try:
        manifest: dict[str, Any] = {
            "format": FORMAT_VERSION,
            "kind": "account",
            "schedule": schedule or "manual",
            "username": username,
            "created_at": created_at,
            "sites": [],
            "mailboxes": [],
            "notes": [
                "Mail account definitions are included; message stores are not.",
                "Build caches (node_modules etc.) are excluded and rebuild on next start.",
            ],
        }

        with tarfile.open(dest, "x:gz") as tar:
            for site in user_sites:
                domain = str(site.get("domain") or site.get("id") or "site")
                slug = _safe_slug(domain)
                files_path = sites.site_files_directory(site)
                site_entry: dict[str, Any] = {
                    "domain": domain,
                    "site_id": site.get("id"),
                    "stack": site.get("stack"),
                    "has_database": False,
                }
                db_info = site.get("db") if isinstance(site.get("db"), dict) else None
                has_db = bool(db_info and db_info.get("db_name") and db_info.get("engine"))
                file_count = 0

                if files_path is not None:
                    file_count = _site_entries(files_path, tar, f"sites/{slug}/files")

                if has_db:
                    dump_path = stage / f"db-{slug}.sql"
                    try:
                        _dump_database(db_info or {}, dump_path)
                        tar.add(dump_path, arcname=f"sites/{slug}/database.sql")
                        site_entry["has_database"] = True
                        site_entry["db_engine"] = (db_info or {}).get("engine")
                        site_entry["db_name"] = (db_info or {}).get("db_name")
                    except Exception as exc:  # noqa: BLE001
                        site_entry["db_error"] = str(exc)
                site_entry["file_count"] = file_count
                manifest["sites"].append(site_entry)

            # mailbox definitions for domains this account owns
            try:
                from . import mail as mail_svc

                owned = set(sites.user_domains(username))
                for box in mail_svc.list_mailboxes():
                    domain_part = box.split("@", 1)[-1].lower()
                    if domain_part in owned:
                        manifest["mailboxes"].append(box)
            except Exception:  # noqa: BLE001
                pass

            man_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
            info = tarfile.TarInfo(name="manifest.json")
            info.size = len(man_bytes)
            info.mtime = int(time.time())
            tar.addfile(info, fileobj=io.BytesIO(man_bytes))

        _publish_archive(username, dest)
        st = dest.stat()
        verify = verify_backup_file(dest)
        return {
            "ok": True,
            "name": name,
            "path": str(dest),
            "size": st.st_size,
            "kind": "account",
            "site_count": len(manifest["sites"]),
            "created_at": created_at,
            "verify": verify,
        }
    except Exception:
        if dest.exists():
            _remove_archive(dest)
        raise
    finally:
        shutil.rmtree(stage, ignore_errors=True)


_REMOTE_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._@-]*$")
_REMOTE_HOST_RE = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:.]+\])$")


def _check_ssh_target(host: str, username: str) -> None:
    """Reject values scp would read as an option or a local path. The panel runs
    as root, so a "/" before the colon would copy to this server's filesystem."""
    if not _REMOTE_HOST_RE.match(host):
        raise ValueError("Invalid SSH host")
    if not _REMOTE_USER_RE.match(username):
        raise ValueError("Invalid SSH username")


def _ssh_key_path(owner: str) -> Path:
    if not re.match(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$", owner or ""):
        raise ValueError("Invalid account name")
    return get_settings().data_dir / "backup_keys" / owner / "id_ed25519"


def ssh_public_key(owner: str) -> str:
    """Return the account's backup public key, creating the key pair on first use.
    Each account has its own pair so one tenant cannot use another's access."""
    key = _ssh_key_path(owner)
    pub = key.with_name(key.name + ".pub")
    if not key.is_file() or not pub.is_file():
        key.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        key.unlink(missing_ok=True)
        pub.unlink(missing_ok=True)
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
             f"mrmpanel-backup-{owner}", "-f", str(key)],
            check=True, capture_output=True, text=True, timeout=30,
        )
    return pub.read_text().strip()


def push_archive_ssh(
    archive: Path,
    *,
    host: str,
    port: int = 22,
    username: str,
    password: str = "",
    remote_path: str = "",
    key_owner: str = "",
) -> dict[str, Any]:
    """Copy one archive to a remote host over SSH (scp). Uses the password when
    given (needs sshpass), otherwise the account's own backup key."""
    host = (host or "").strip()
    username = (username or "").strip()
    if not host or not username:
        raise ValueError("SSH host and username are required")
    try:
        port = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid SSH port") from exc
    if not (1 <= port <= 65535):
        raise ValueError("Invalid SSH port")
    _check_ssh_target(host, username)
    if not shutil.which("scp"):
        raise RuntimeError("scp is not installed on this server")
    remote_dir = (remote_path or "").strip().rstrip("/")
    target = f"{username}@{host}:{remote_dir + '/' if remote_dir else ''}"
    # -F /dev/null: never pick up root's SSH aliases or identities.
    opts = [
        "-F", "/dev/null",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=15",
        "-P", str(port),
    ]
    env = None
    if password:
        if not shutil.which("sshpass"):
            raise RuntimeError("sshpass is not installed on this server")
        # Password goes through the environment so it never shows up in `ps`.
        cmd = ["sshpass", "-e", "scp", "-o", "PubkeyAuthentication=no", *opts]
        env = {**os.environ, "SSHPASS": password}
    else:
        if not key_owner:
            raise ValueError("SSH password is required")
        ssh_public_key(key_owner)
        cmd = [
            "scp", "-i", str(_ssh_key_path(key_owner)),
            "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", *opts,
        ]
    cmd += [str(archive), target]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600, env=env)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "scp failed").strip()
        if password:
            detail = detail.replace(password, "***")
        raise RuntimeError(detail[-400:])
    return {"ok": True, "dest": f"{username}@{host}:{remote_dir or '~'}/{archive.name}"}


def push_archive_ftp(
    archive: Path,
    *,
    host: str,
    port: int = 21,
    username: str,
    password: str,
    remote_path: str = "",
    use_tls: bool = True,
) -> dict[str, Any]:
    """Copy one archive to a remote FTP/FTPS server. Credentials are used for
    this transfer only and never stored."""
    import ftplib

    host = (host or "").strip()
    username = (username or "").strip()
    if not host or not username:
        raise ValueError("FTP host and username are required")
    try:
        port = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid FTP port") from exc
    if not (1 <= port <= 65535):
        raise ValueError("Invalid FTP port")

    cls = ftplib.FTP_TLS if use_tls else ftplib.FTP
    try:
        conn = cls()
        conn.connect(host, port, timeout=20)
        conn.login(username, password)
        if use_tls:
            conn.prot_p()
        remote_dir = (remote_path or "").strip().strip("/")
        if remote_dir:
            for part in remote_dir.split("/"):
                if not part:
                    continue
                try:
                    conn.mkd(part)
                except ftplib.error_perm:
                    pass  # exists already
                conn.cwd(part)
        with open(archive, "rb") as fh:
            conn.storbinary(f"STOR {archive.name}", fh)
        try:
            conn.quit()
        except Exception:  # noqa: BLE001
            pass
    except ftplib.all_errors as exc:
        raise RuntimeError(f"FTP upload failed: {exc}") from exc
    scheme = "ftps" if use_tls else "ftp"
    return {"ok": True, "dest": f"{scheme}://{username}@{host}:{port}/{remote_path.strip('/') + '/' if remote_path.strip() else ''}{archive.name}"}



# ---------------------------------------------------------------------------
# Background backup jobs + schedules
# ---------------------------------------------------------------------------
import threading as _threading

_JOB_FILE = "backup_jobs.json"


def _jobs_path() -> Path:
    p = get_settings().data_dir / _JOB_FILE
    return p


def _load_jobs() -> list[dict[str, Any]]:
    try:
        data = json.loads(_jobs_path().read_text())
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_jobs(jobs: list[dict[str, Any]]) -> None:
    try:
        _jobs_path().write_text(json.dumps(jobs[-100:], indent=2))
    except OSError:
        pass


def list_backup_jobs(username: str = "") -> list[dict[str, Any]]:
    jobs = _load_jobs()
    if username:
        jobs = [j for j in jobs if j.get("username") == username]
    return sorted(jobs, key=lambda j: j.get("started") or "", reverse=True)[:50]


def start_backup_job(username: str, kind: str, runner, label: str) -> dict[str, Any]:
    """Launch a backup creation in a background thread; returns the job."""
    job = {
        "id": time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + username,
        "username": username,
        "kind": kind,
        "label": label,
        "status": "running",
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "finished": None,
        "message": None,
    }
    jobs = _load_jobs()
    jobs.append(job)
    _save_jobs(jobs)

    def _run() -> None:
        try:
            result = runner()
            v = result.get("verify") if isinstance(result, dict) else None
            if isinstance(v, dict) and not v.get("ok"):
                job["status"] = "failed"
                job["message"] = (result.get("name") or "backup") + " — verification failed: " + str(v.get("error") or "unknown")
            else:
                job["status"] = "done"
                job["message"] = result.get("name") if isinstance(result, dict) else "done"
                if isinstance(v, dict) and v.get("ok"):
                    job["verified"] = True
        except Exception as exc:  # noqa: BLE001
            job["status"] = "failed"
            job["message"] = str(exc)
        job["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        all_jobs = _load_jobs()
        for i, j in enumerate(all_jobs):
            if j.get("id") == job["id"]:
                all_jobs[i] = job
                break
        _save_jobs(all_jobs)

    _threading.Thread(target=_run, daemon=True).start()
    return job


def _schedules_path() -> Path:
    d = get_settings().data_dir / "backup_schedules"
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_schedule(username: str) -> dict[str, Any]:
    try:
        data = json.loads((_schedules_path() / f"{username}.json").read_text())
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_schedule(username: str, sched: dict[str, Any]) -> None:
    clean = {k: bool(sched.get(k)) for k in ("daily", "weekly", "monthly")}
    clean["enabled"] = any(clean.values())
    dest = str(sched.get("destination") or "local")
    clean["destination"] = dest if dest in {"local", "ssh", "ftp"} else "local"
    for key in ("host", "port", "username", "password", "path"):
        val = str(sched.get(key) or "").strip()
        if val:
            clean[key] = val
    # The form never shows a saved password, so blank means "keep it" - but only
    # for the same destination, so it is never sent to a different server.
    old = get_schedule(username)
    same = all(old.get(k) == clean.get(k) for k in ("destination", "host", "port", "username"))
    if "password" not in clean and same and old.get("password") and not sched.get("use_key"):
        clean["password"] = old["password"]
    if sched.get("use_key"):
        clean.pop("password", None)
    path = _schedules_path() / f"{username}.json"
    path.write_text(json.dumps(clean, indent=2))
    try:
        path.chmod(0o600)  # may hold remote credentials
    except OSError:
        pass


def _last_runs_path(username: str) -> Path:
    d = get_settings().data_dir / "backup_schedule_state"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{username}.json"


def _last_runs(username: str) -> dict[str, float]:
    try:
        data = json.loads(_last_runs_path(username).read_text())
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _record_run(username: str, kind: str) -> None:
    data = _last_runs(username)
    data[kind] = time.time()
    _last_runs_path(username).write_text(json.dumps(data))


def run_due_schedules() -> list[str]:
    """Create full-account backups for users whose schedules are due.
    Last-run times are stored separately because archives expire after
    BACKUP_MAX_AGE_DAYS, which is shorter than the monthly period."""
    from .users import list_hosting_users

    notes: list[str] = []
    now = time.time()
    periods = {"daily": 86400, "weekly": 7 * 86400, "monthly": 30 * 86400}
    for meta in list_hosting_users():
        username = str(meta.get("username") or "")
        if not username:
            continue
        sched = get_schedule(username)
        for kind, period in periods.items():
            if not sched.get(kind):
                continue
            rows = list_backups(username)
            newest = float(_last_runs(username).get(kind) or 0.0)
            for row in rows:
                try:
                    mfest = _read_manifest(Path(row["path"]))
                except Exception:
                    continue
                if mfest.get("schedule") != kind:
                    continue
                try:
                    newest = max(newest, Path(row["path"]).stat().st_mtime)
                except OSError:
                    pass
            if now - newest < period:
                continue
            try:
                def _run_scheduled(u=username, k=kind, sc=sched):
                    result = create_account_backup(u, schedule=k)
                    _record_run(u, k)
                    dest = str(sc.get("destination") or "local")
                    if dest in {"ssh", "ftp"} and sc.get("host"):
                        archive = Path(str(result.get("path") or ""))
                        try:
                            port = int(sc.get("port") or (22 if dest == "ssh" else 21))
                        except ValueError:
                            port = 22 if dest == "ssh" else 21
                        extra = {"key_owner": u} if dest == "ssh" else {}
                        push = (
                            push_archive_ssh if dest == "ssh" else push_archive_ftp
                        )(
                            archive,
                            **extra,
                            host=str(sc.get("host")),
                            port=port,
                            username=str(sc.get("username") or ""),
                            password=str(sc.get("password") or ""),
                            remote_path=str(sc.get("path") or ""),
                        )
                        result["name"] = str(result.get("name")) + " → " + str(push.get("dest"))
                    return result

                start_backup_job(
                    username,
                    f"scheduled-{kind}",
                    _run_scheduled,
                    f"scheduled {kind} account backup",
                )
                notes.append(f"{username}: {kind} backup started")
            except Exception as exc:  # noqa: BLE001
                notes.append(f"{username}: {kind} backup failed to start: {exc}")
    return notes
