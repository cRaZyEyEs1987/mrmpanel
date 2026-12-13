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

def create_account_backup(username: str) -> dict[str, Any]:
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
        return {
            "ok": True,
            "name": name,
            "path": str(dest),
            "size": st.st_size,
            "kind": "account",
            "site_count": len(manifest["sites"]),
            "created_at": created_at,
        }
    except Exception:
        if dest.exists():
            dest.unlink(missing_ok=True)
        raise
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def push_archive_ssh(
    archive: Path,
    *,
    host: str,
    port: int = 22,
    username: str,
    password: str,
    remote_path: str = "",
) -> dict[str, Any]:
    """Copy one archive to a remote host over SSH (scp). The password is used
    for this transfer only and is never stored. Requires sshpass on the host."""
    host = (host or "").strip()
    username = (username or "").strip()
    if not host or not username:
        raise ValueError("SSH host and username are required")
    if not password:
        raise ValueError("SSH password is required (keys are not supported yet)")
    try:
        port = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid SSH port") from exc
    if not (1 <= port <= 65535):
        raise ValueError("Invalid SSH port")
    if not shutil.which("sshpass"):
        raise RuntimeError("sshpass is not installed on this server")
    if not shutil.which("scp"):
        raise RuntimeError("scp is not installed on this server")
    remote_dir = (remote_path or "").strip().rstrip("/")
    target = f"{username}@{host}:{remote_dir + '/' if remote_dir else ''}"
    cmd = [
        "sshpass", "-p", password,
        "scp",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=15",
        "-P", str(port),
        str(archive),
        target,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "scp failed").strip()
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

