"""Import a Virtualmin per-domain backup (``<domain>.tar.gz``).

Brought over: website files, MariaDB databases, mailboxes (with their passwords),
their mail and mail aliases, and optionally DNS records. Not brought over:
certificates, cron jobs and PHP settings. The report lists what needs attention.

The archive is untrusted input: nothing is extracted by name, links are skipped,
and every file is written through ``safefs``.
"""

from __future__ import annotations

import gzip
import os
import pwd
import re
import secrets
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from ..config import get_settings, load_features
from . import safefs
from . import virtualmin_extras as extras

ARCHIVE_SUFFIX = ".tar.gz"
_CHUNK = 1024 * 1024
_SCAN_LIMIT = 512 * 1024


def imports_dir() -> Path:
    path = get_settings().data_dir / "imports"
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def list_archives() -> list[dict[str, Any]]:
    return [
        {"name": p.name, "size_mb": round(p.stat().st_size / 1048576, 1)}
        for p in sorted(imports_dir().glob(f"*{ARCHIVE_SUFFIX}"))
        if p.is_file() and not p.is_symlink()
    ]


def archive_path(name: str) -> Path:
    path = imports_dir() / Path(name).name
    if path.name != name or not name.endswith(ARCHIVE_SUFFIX) or not path.is_file() or path.is_symlink():
        raise ValueError("Backup not found in the imports folder")
    return path


def parse_settings(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            out[key.strip()] = value.strip()
    return out


def parse_mail_users(text: str, domain: str) -> list[dict[str, str]]:
    """``name:hash:uid:gid::home:shell:address:…`` per line."""
    users: list[dict[str, str]] = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 8:
            continue
        address = parts[7].strip().lower()
        if not address.endswith(f"@{domain}"):
            continue
        users.append({"address": address, "hash": parts[1], "home": parts[5], "name": parts[0]})
    return users


def maildir_prefix(home: str) -> tuple[str, ...]:
    """Where a mailbox's mail is inside the backup.

    Extra users live in ``…/homes/<name>``; the domain owner is the home itself.
    """
    _, extra, name = home.rpartition("/homes/")
    return ("homes", *PurePosixPath(name).parts, "Maildir") if extra else ("Maildir",)


def safe_relative(name: str) -> PurePosixPath | None:
    """Archive member name as a relative path, or None if it is not safe."""
    # Python reads the timestamp of GNU incremental archives as a folder name.
    path = PurePosixPath(re.sub(r"^[0-7]{11}/(?=\./)", "", name))
    parts = [p for p in path.parts if p != "."]
    if path.is_absolute() or not parts or ".." in parts:
        return None
    return PurePosixPath(*parts)


def inspect(archive: Path) -> dict[str, Any]:
    """Read one backup and say what is in it, without writing anything."""
    meta: dict[str, bytes] = {}
    files = php = 0
    wordpress = htaccess = False
    links = 0
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            rel = safe_relative(member.name)
            if rel is None:
                continue
            if rel.parts[0] == ".backup" and member.isfile() and len(rel.parts) == 2:
                if member.size <= _SCAN_LIMIT:
                    meta[rel.parts[1]] = tar.extractfile(member).read()
                else:
                    meta[rel.parts[1]] = b""
            elif rel.parts[0] == "public_html" and len(rel.parts) > 1:
                if member.issym() or member.islnk():
                    links += 1
                elif member.isfile():
                    files += 1
                    php += rel.suffix.lower() == ".php"
                    htaccess = htaccess or rel.name == ".htaccess"
                    if rel.parts[1:] == ("wp-config.php",):
                        wordpress = True

    own = next((n for n in meta if n.endswith("_virtualmin")
                and parse_settings(meta[n].decode("utf-8", "replace")).get("dom")), None)
    if not own:
        raise ValueError("This is not a Virtualmin domain backup (no domain settings inside)")
    settings = parse_settings(meta[own].decode("utf-8", "replace"))
    domain = settings["dom"].lower()
    prefix = f"{domain}_"
    databases = sorted(
        n[len(prefix) + len("mysql_"):] for n in meta if n.startswith(f"{prefix}mysql_")
    )
    postgres = sorted(
        n[len(prefix) + len("postgres_"):] for n in meta if n.startswith(f"{prefix}postgres_")
    )
    nginx = settings.get("virtualmin-nginx") == "1"
    read = lambda key: meta.get(prefix + key, b"").decode("utf-8", "replace")  # noqa: E731
    mail_users = parse_mail_users(read("mail_users"), domain)
    return {
        "domain": domain,
        "user": settings.get("user") or domain.split(".")[0],
        "php_version": settings.get("php_version") or "",
        "files": files,
        "links_skipped": links,
        "wordpress": wordpress,
        "htaccess": htaccess,
        "web_server": "nginx" if nginx else "apache",
        "stack": pick_stack(wordpress, php, bool(databases), htaccess, nginx),
        "databases": databases,
        "postgres": postgres,
        "db_user": settings.get("mysql_user") or settings.get("user") or "",
        "mailboxes": [u["address"] for u in mail_users],
        "aliases": extras.parse_aliases(read("mail_aliases"), mail_users),
        "old_ips": sorted(extras.clean_ips(
            [settings.get(k) or "" for k in ("ip", "ip6", "dns_ip")]
        )),
        "_dns": read("dns") or read("dns_records"),
        "_mail_users": mail_users,
    }


def public_report(info: dict[str, Any]) -> dict[str, Any]:
    """Everything from inspect() except password hashes."""
    return {k: v for k, v in info.items() if not k.startswith("_")}


def pick_stack(
    wordpress: bool, php_files: int, has_database: bool, htaccess: bool, nginx: bool
) -> str:
    if wordpress:
        return "wordpress"
    if nginx:
        # The old server never read .htaccess, so it must not start applying now.
        return "php-nginx-fpm" if php_files else "static-nginx"
    if htaccess:
        # Only Apache reads .htaccess, including its rules that block access.
        return "php-apache-mysql"
    if php_files:
        # The plain Apache image has no MySQL driver; the nginx one does.
        return "php-nginx-fpm" if has_database else "php-apache"
    return "static-nginx"


WORDPRESS_HTACCESS = """# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^index\\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
"""


def _free_username(wanted: str) -> str:
    base = re.sub(r"[^a-z0-9_]", "_", wanted.lower()).strip("_")[:28] or "imported"
    if not base[0].isalpha():
        base = f"u_{base}"[:28]
    base = base.ljust(3, "0")
    for n in range(1, 100):
        name = base if n == 1 else f"{base}_{n}"
        try:
            pwd.getpwnam(name)
        except KeyError:
            return name
    raise ValueError("Could not find a free username")


def _copy_tree(tar: tarfile.TarFile, members: list[tuple[PurePosixPath, tarfile.TarInfo]], dest: Path) -> int:
    count = 0
    for rel, member in members:
        target = dest / rel
        if member.isdir():
            with safefs.open_dir(target, create=True):
                pass
            continue
        if not member.isfile():
            continue
        with safefs.open_dir(target.parent, create=True):
            pass
        source = tar.extractfile(member)
        # Permissions come from us, never from the archive (no setuid bits).
        mode = 0o755 if member.mode & 0o100 else 0o644
        with safefs.open_file(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode) as fd:
            while chunk := source.read(_CHUNK):
                os.write(fd, chunk)
        count += 1
    return count


def _members_under(tar: tarfile.TarFile, *prefix: str) -> list[tuple[PurePosixPath, tarfile.TarInfo]]:
    out = []
    for member in tar.getmembers():
        rel = safe_relative(member.name)
        if rel and len(rel.parts) > len(prefix) and rel.parts[: len(prefix)] == prefix:
            out.append((PurePosixPath(*rel.parts[len(prefix):]), member))
    return out


def clean_dump(sql: bytes) -> bytes:
    """Drop statements that would switch away from the new database."""
    if sql[:2] == b"\x1f\x8b":
        sql = gzip.decompress(sql)
    return b"".join(
        line for line in sql.splitlines(keepends=True)
        if not line.startswith((b"CREATE DATABASE", b"USE `"))
    )


def rewrite_env(text: str, db: dict[str, str]) -> str:
    values = {
        "DB_HOST": db["host"], "DB_PORT": db["port"], "DB_DATABASE": db["db_name"],
        "DB_USERNAME": db["db_user"], "DB_PASSWORD": db["db_password"],
    }
    for key, value in values.items():
        text = re.sub(rf"^{key}=.*$", lambda _m, k=key, v=value: f"{k}={v}", text, flags=re.M)
    return text


def _point_site_at_database(
    site_dir: Path, db: dict[str, str], old_names: list[str], report: list[str]
) -> None:
    from .sites import _materialize_wp_config_db

    done = []
    if safefs.is_file(site_dir / "wp-config.php"):
        _materialize_wp_config_db(site_dir / "wp-config.php", db, db["host"])
        done.append("wp-config.php")
    if safefs.is_file(site_dir / ".env"):
        env_file = site_dir / ".env"
        safefs.write_text(env_file, rewrite_env(safefs.read_text(env_file), db))
        done.append(".env")
    if done:
        report.append(f"Database settings updated in {', '.join(done)}")
        return
    hits = []
    for root, _dirs, names, _fd in safefs.walk(site_dir):
        for name in names:
            path = site_dir / root / name
            if path.suffix.lower() not in {".php", ".ini", ".json", ".inc", ".conf"}:
                continue
            try:
                text = safefs.read_bytes(path, max_bytes=_SCAN_LIMIT)
            except (OSError, ValueError):
                continue
            if any(n.encode() in text for n in old_names if len(n) > 2) and b"localhost" in text:
                hits.append(str(path.relative_to(site_dir)))
    where = ", ".join(hits[:10]) if hits else "the site's own configuration"
    report.append(
        f"ACTION: enter the new database details in {where}. "
        f"Host {db['host']}, database {db['db_name']}, user {db['db_user']}; "
        "the password is under Databases in the panel."
    )


def _set_mail_hash(address: str, hashed: str) -> bool:
    """Keep the old mailbox password by writing its hash into the account list."""
    match = re.fullmatch(r"\$(\w+)\$[^:|\s]+", hashed or "")
    if not match:
        return False
    scheme = {"6": "SHA512-CRYPT", "5": "SHA256-CRYPT", "1": "MD5-CRYPT"}.get(match.group(1), "CRYPT")
    path = get_settings().data_dir / "mail" / "config" / "postfix-accounts.cf"
    lines = path.read_text().splitlines()
    for i, line in enumerate(lines):
        fields = line.split("|")
        if fields[0].strip().lower() == address:
            fields[1:2] = [f"{{{scheme}}}{hashed}"]
            lines[i] = "|".join(fields)
            tmp = path.with_suffix(".tmp")
            tmp.write_text("\n".join(lines) + "\n")
            tmp.chmod(path.stat().st_mode & 0o777)
            tmp.replace(path)
            return True
    return False


def _import_mailboxes(
    tar: tarfile.TarFile, info: dict[str, Any], username: str,
    progress: Callable[..., None], report: list[str],
) -> None:
    from . import mail

    for user in info["_mail_users"]:
        address = user["address"]
        progress(f"Mailbox {address}", 80)
        try:
            maildir = mail.add_mailbox(address, secrets.token_urlsafe(24), username=username)
            count = 0
            if maildir is not None:
                count = _copy_tree(tar, _members_under(tar, *maildir_prefix(user["home"])), maildir)
            kept = _set_mail_hash(address, user["hash"])
            report.append(
                f"Mailbox {address}: {count} mail files, "
                + ("password kept" if kept else "ACTION: set a new password")
            )
        except Exception as exc:  # noqa: BLE001 — one mailbox must not stop the rest
            report.append(f"ACTION: mailbox {address} was not imported: {exc}")
    for line in mail.repair_mailbox_permissions():
        progress(line, 85)


def run_import(
    archive: Path,
    *,
    username: str = "",
    password: str = "",
    plan_id: str | None = None,
    progress: Callable[..., None] | None = None,
    copy_dns: bool = False,
    old_ip: str = "",
) -> dict[str, Any]:
    from . import databases, domains, plans, site_backups, sites, users
    from .stacks import default_version, get_stack, stack_versions

    say = progress or (lambda *_a, **_k: None)
    features = load_features()
    if not features.get("web"):
        raise RuntimeError("Web feature is not installed")
    say("Reading the backup…", 5)
    info = inspect(archive)
    domain = domains.normalize_domain(info["domain"])
    if any(str(s.get("domain", "")).lower() == domain for s in sites.list_sites()):
        raise ValueError(f"A site for {domain} already exists")
    if info["databases"] and not features.get("mariadb"):
        raise RuntimeError("This backup has a database, but MariaDB is not installed")

    report: list[str] = []
    panel_password = ""
    if username:
        if not users.get_hosting_user(username):
            raise ValueError(f"Hosting user not found: {username}")
    else:
        username = _free_username(info["user"])
        panel_password = password or secrets.token_urlsafe(14)
        say(f"Creating hosting user {username}…", 10)
        users.create_hosting_user(username, panel_password, domain, plan_id=plan_id)
    plans.assert_can_add_site(username)
    if not domains.get_domain(domain):
        say(f"Adding {domain}…", 15)
        domains.add_domain(domain, username, allow_delegation=True)

    say("Copying website files…", 30)
    site_dir = users.ensure_domain_dir(username, domain)
    if any(site_dir.iterdir()):
        raise ValueError(f"{site_dir} is not empty")

    with tarfile.open(archive, "r:gz") as tar:
        copied = _copy_tree(tar, _members_under(tar, "public_html"), site_dir)
        report.append(f"Website: {copied} files")
        if info["links_skipped"]:
            report.append(f"ACTION: {info['links_skipped']} links in public_html were skipped")

        first_db: dict[str, str] | None = None
        for i, old_name in enumerate(info["databases"]):
            say(f"Importing database {old_name}…", 50)
            db = databases.create_database("mariadb", username[:12])
            databases.register_database(db, username)
            sql = clean_dump(tar.extractfile(_db_member(tar, domain, old_name)).read())
            with tempfile.NamedTemporaryFile(suffix=".sql") as tmp:
                tmp.write(sql)
                tmp.flush()
                try:
                    site_backups._import_database(db, Path(tmp.name))
                    report.append(f"Database {old_name} → {db['db_name']}")
                except RuntimeError as exc:
                    report.append(f"ACTION: database {old_name} did not import: {exc}")
            if i == 0:
                first_db = db
            else:
                report.append(f"ACTION: point the site at {db['db_name']} where it used {old_name}")
        for name in info["postgres"]:
            report.append(f"ACTION: PostgreSQL database {name} is not imported")

        safefs.chown_tree(site_dir, *users.owner_ids(username))
        if first_db:
            _point_site_at_database(site_dir, first_db, [info["databases"][0], info["db_user"]], report)
            safefs.chown_tree(site_dir, *users.owner_ids(username))

        # nginx servers have no .htaccess, and WordPress on Apache needs one for its links.
        if info["stack"] == "wordpress" and not safefs.is_file(site_dir / ".htaccess"):
            safefs.write_text(
                site_dir / ".htaccess", WORDPRESS_HTACCESS, owner=users.owner_ids(username)
            )
        if info["web_server"] == "nginx":
            report.append(
                "ACTION: custom nginx rules (redirects, blocked folders) are not copied. "
                f"Check .backup/{domain}_virtualmin-nginx inside the backup"
            )

        if info["stack"] == "wordpress":
            safefs.chown_tree(site_dir, *users.site_file_owner("wordpress", username))

        say("Starting the site…", 65)
        stack = get_stack(info["stack"])
        versions = stack_versions(stack)
        version = None
        if versions:
            version = info["php_version"] if info["php_version"] in versions else default_version(stack)
            if info["php_version"] and version != info["php_version"]:
                report.append(f"PHP {info['php_version']} is not available; using {version}")
        site_id = f"{username}__{domain}"
        container, cname, image = sites._run_container(
            username=username, domain=domain, stack=stack, stack_id=stack["id"],
            version=version, domain_dir=site_dir, db_info=first_db,
            site_id=site_id, progress=progress,
        )
        users.grant_operator_access(site_dir)
        sites._save_site({
            "id": site_id, "username": username, "domain": domain, "stack": stack["id"],
            "version": version, "container": cname, "container_id": container.id,
            "image": image, "db": first_db, "path": str(site_dir),
            "url": sites._public_site_url(domain), "source": "virtualmin",
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })
        if info["_mail_users"]:
            if features.get("mail"):
                _import_mailboxes(tar, info, username, say, report)
            else:
                report.append("ACTION: mail is not installed, so mailboxes were skipped")

    if features.get("web") and features.get("mail"):
        from . import adminer, webmail

        for sync in (webmail.sync_routes, adminer.sync_routes):
            try:
                sync()
            except Exception as exc:  # noqa: BLE001
                report.append(f"Route warning: {exc}")

    if first_db:  # listed under the site, so not a second time on its own
        db_id = f"{first_db['engine']}__{first_db['db_name']}"
        (databases._registry_dir() / f"{db_id}.json").unlink(missing_ok=True)

    old_ips = set(info["old_ips"]) | extras.clean_ips([old_ip])
    if info["aliases"]:
        if features.get("mail"):
            say("Adding mail aliases…", 88)
            extras.import_aliases(info["aliases"], domain, info["mailboxes"], report)
        else:
            report.append("ACTION: mail is not installed, so mail aliases were skipped")
    if not copy_dns:
        report.append("DNS records were not copied")
    elif info["_dns"]:
        say("Copying DNS records…", 92)
        extras.import_dns(info["_dns"], domain, old_ips, report)
    else:
        report.append("No DNS records in this backup")
    report.append("ACTION: cron jobs are not imported")
    report.append("ACTION: point DNS at this server, then renew the certificate from the site page")
    say("Import finished", 100)
    return {
        "domain": domain, "username": username, "panel_password": panel_password,
        "stack": info["stack"], "report": report,
    }


def _db_member(tar: tarfile.TarFile, domain: str, name: str) -> tarfile.TarInfo:
    wanted = PurePosixPath(".backup") / f"{domain}_mysql_{name}"
    for member in tar.getmembers():
        if safe_relative(member.name) == wanted and member.isfile():
            return member
    raise ValueError(f"Database dump for {name} is missing from the backup")
