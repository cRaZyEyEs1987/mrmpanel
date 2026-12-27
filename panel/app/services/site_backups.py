"""Per-site backups for hosting users (files + linked database)."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

from ..config import get_settings
from . import sites
from .users import grant_operator_access, user_home

FORMAT_VERSION = 1
DEFAULT_KEEP_PER_SITE = 5
MAX_KEEP_PER_SITE = 20
BACKUP_MAX_AGE_DAYS = 7
BACKUP_NAME_RE = re.compile(
    r"^(?:sitebk|accountbk)-\d{8}-\d{6}-[a-z0-9][a-z0-9_.-]{0,80}\.tar\.gz$"
)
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
    path = user_home(username) / "backups"
    path.mkdir(parents=True, exist_ok=True)
    try:
        shutil.chown(path, user=username, group=username)
    except (LookupError, OSError, PermissionError):
        pass
    grant_operator_access(path, recursive=False)
    return path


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
                    cname,
                    "mariadb-dump",
                    "-uroot",
                    f"-p{root_pw}",
                    "--single-transaction",
                    "--routines",
                    "--databases",
                    db_name,
                ],
                stdout=out,
                stderr=subprocess.PIPE,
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


def _import_database(db_info: dict[str, Any], dump_path: Path) -> None:
    engine = str(db_info.get("engine") or "").strip().lower()
    db_name = str(db_info.get("db_name") or "").strip()
    if not db_name or not all(ch.isalnum() or ch == "_" for ch in db_name):
        raise ValueError("Unsafe database name")
    sql = dump_path.read_bytes()
    if engine == "mariadb":
        root_pw = (
            get_settings().data_dir / "secrets" / "mariadb_root_password"
        ).read_text().strip()
        cname = _mariadb_container()
        r = subprocess.run(
            [
                "docker",
                "exec",
                "-i",
                cname,
                "mariadb",
                "-uroot",
                f"-p{root_pw}",
            ],
            input=sql,
            capture_output=True,
        )
        if r.returncode != 0:
            raise RuntimeError(
                (r.stderr or b"mariadb restore failed").decode("utf-8", "replace")[-500:]
            )
        return
    if engine == "postgres":
        cname = _postgres_container()
        r = subprocess.run(
            [
                "docker",
                "exec",
                "-i",
                cname,
                "psql",
                "-U",
                "mrmpanel",
                "-d",
                db_name,
                "-v",
                "ON_ERROR_STOP=1",
            ],
            input=sql,
            capture_output=True,
        )
        if r.returncode != 0:
            raise RuntimeError(
                (r.stderr or b"postgres restore failed").decode("utf-8", "replace")[-500:]
            )
        return
    raise ValueError(f"Unsupported database engine: {engine}")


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
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:  # iterating reads every entry header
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
                sites_missing = [
                    str(sd.get("site_id"))
                    for sd in (manifest.get("sites") or [])
                    if isinstance(sd, dict) and sd.get("has_database") and has_db_dump is False
                ]
                if sites_missing:
                    result["error"] = "database dump missing for account sites"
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
                path.unlink()
                verify_sidecar_path(path).unlink(missing_ok=True)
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
            Path(item["path"]).unlink()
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

        # Build file list first so the manifest can record counts.
        file_entries: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(files_path, followlinks=False):
            root = Path(dirpath)
            # Prune excluded directories in-place so we never descend into them.
            dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIR_NAMES]
            rel_root = root.relative_to(files_path) if root != files_path else Path(".")
            if rel_root != Path(".") and _should_exclude(rel_root):
                dirnames[:] = []
                continue
            if rel_root != Path("."):
                file_entries.append(root)
            for fname in filenames:
                path = root / fname
                rel = path.relative_to(files_path)
                if _should_exclude(rel):
                    continue
                if path.is_file() or path.is_symlink():
                    file_entries.append(path)
        file_count = sum(1 for p in file_entries if p.is_file() or p.is_symlink())
        manifest["file_count"] = file_count

        with tarfile.open(dest, "w:gz") as tar:
            man_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
            info = tarfile.TarInfo(name="manifest.json")
            info.size = len(man_bytes)
            info.mtime = int(time.time())
            tar.addfile(info, fileobj=io.BytesIO(man_bytes))
            for path in file_entries:
                rel = path.relative_to(files_path)
                arc = f"files/{rel.as_posix()}"
                if path.is_dir():
                    di = tarfile.TarInfo(name=arc)
                    di.type = tarfile.DIRTYPE
                    di.mode = 0o755
                    tar.addfile(di)
                else:
                    tar.add(path, arcname=arc, recursive=False)
            if has_db and dump_name:
                tar.add(stage / "database.sql", arcname=dump_name)

        try:
            shutil.chown(dest, user=username, group=username)
        except (LookupError, OSError, PermissionError):
            pass
        dest.chmod(0o600)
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
            dest.unlink(missing_ok=True)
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
    path.unlink()
    verify_sidecar_path(path).unlink(missing_ok=True)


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


def _clear_directory(path: Path) -> None:
    for child in path.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink(missing_ok=True)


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


def _extract_files(tar: tarfile.TarFile, dest: Path) -> tuple[int, int]:
    """Extract files/ members into dest. Returns (files_written, links_skipped)."""
    count = 0
    links_skipped = 0
    for member in tar.getmembers():
        name = member.name.lstrip("./")
        if name == "files" or not name.startswith("files/"):
            continue
        rel = name[len("files/") :]
        if not rel or ".." in Path(rel).parts:
            continue
        target = (dest / rel).resolve()
        target.relative_to(dest.resolve())
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if member.issym():
            # Recreate symlinks as symlinks — but only if the target is
            # relative and stays inside the restore tree.
            if _link_target_safe(dest.resolve(), rel, member.linkname or ""):
                target.unlink(missing_ok=True)
                os.symlink(member.linkname, target)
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
        with target.open("wb") as out:
            shutil.copyfileobj(source, out)
        count += 1
    return count, links_skipped


def restore_backup(username: str, name: str) -> dict[str, Any]:
    path = get_backup_file(username, name)
    meta = _read_manifest(path)
    if meta.get("kind") != "site" or int(meta.get("format") or 0) != FORMAT_VERSION:
        raise ValueError("Unsupported backup format")
    if meta.get("username") and meta.get("username") != username:
        raise ValueError("Backup does not belong to this account")
    site_id = str(meta.get("site_id") or "")
    site = sites.site_owned_by(site_id, username)
    if not site:
        raise ValueError(
            "Site from this backup is no longer deployed. Redeploy the site first, then restore."
        )
    files_path = sites.site_files_directory(site)
    if files_path is None:
        raise ValueError("Site files directory not found")

    db_info = site.get("db") if isinstance(site.get("db"), dict) else None
    wants_db = bool(meta.get("has_database"))
    if wants_db:
        if not db_info or not db_info.get("db_name"):
            raise ValueError(
                "Backup includes a database but this site has no linked database"
            )
        if str(meta.get("db_engine") or "") != str(db_info.get("engine") or ""):
            raise ValueError("Database engine mismatch between backup and live site")

    stage = Path(tempfile.mkdtemp(prefix="mrm-sitebk-restore-"))
    stopped = False
    try:
        _stop_site_container(site)
        stopped = True
        with tarfile.open(path, "r:gz") as tar:
            _clear_directory(files_path)
            file_count, links_skipped = _extract_files(tar, files_path)
            if wants_db:
                dump_member = str(meta.get("database_file") or "database.sql")
                member = tar.getmember(dump_member)
                raw = tar.extractfile(member)
                if raw is None:
                    raise RuntimeError("Database dump missing from archive")
                dump_path = stage / "database.sql"
                dump_path.write_bytes(raw.read())
                _import_database(db_info or {}, dump_path)

        # Fix ownership after restore
        subprocess.run(
            ["chown", "-R", f"{username}:{username}", str(files_path)],
            check=False,
            capture_output=True,
        )
        grant_operator_access(files_path, recursive=True)
        _start_site_container(site)
        stopped = False
        return {
            "ok": True,
            "name": name,
            "site_id": site_id,
            "domain": site.get("domain"),
            "files_restored": file_count,
            "database_restored": wants_db,
            "unsafe_links_skipped": links_skipped,
        }
    finally:
        if stopped:
            try:
                _start_site_container(site)
            except Exception:
                pass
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

        with tarfile.open(dest, "w:gz") as tar:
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
                    entries: list[Path] = []
                    for dirpath, dirnames, filenames in os.walk(files_path, followlinks=False):
                        root = Path(dirpath)
                        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIR_NAMES]
                        rel_root = root.relative_to(files_path) if root != files_path else Path(".")
                        if rel_root != Path(".") and _should_exclude(rel_root):
                            dirnames[:] = []
                            continue
                        if rel_root != Path("."):
                            entries.append(root)
                        for fname in filenames:
                            path = root / fname
                            rel = path.relative_to(files_path)
                            if _should_exclude(rel):
                                continue
                            if path.is_file() or path.is_symlink():
                                entries.append(path)
                    for path in entries:
                        rel = path.relative_to(files_path)
                        arc = f"sites/{slug}/files/{rel.as_posix()}"
                        if path.is_dir():
                            di = tarfile.TarInfo(name=arc)
                            di.type = tarfile.DIRTYPE
                            di.mode = 0o755
                            tar.addfile(di)
                        else:
                            tar.add(path, arcname=arc, recursive=False)
                            file_count += 1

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

        try:
            shutil.chown(dest, user=username, group=username)
        except (LookupError, OSError, PermissionError):
            pass
        dest.chmod(0o600)
        grant_operator_access(dest, recursive=False)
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
            dest.unlink(missing_ok=True)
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
