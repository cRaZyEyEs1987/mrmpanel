from __future__ import annotations

import base64
import binascii
import contextlib
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

from ..config import get_settings, load_features
from . import safefs

HOME_SUBDIRS = ("domains", "config", "mail", "plugins", "logs", "backups")
JAIL_SHELL = "/usr/local/bin/mrmpanel-jail-shell"


def _run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def shadow_hash(password: str) -> str:
    """sha512-crypt hash for /etc/shadow.

    The stdlib crypt module was removed in Python 3.13, so use openssl
    (already a hard dependency of the installer). The password is passed
    over stdin so it never appears in the process list.
    """
    proc = subprocess.run(
        ["openssl", "passwd", "-6", "-stdin"],
        input=password + "\n",
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def operator_user() -> str:
    """Return the non-root sudo account allowed to manage all hosting homes."""
    username = str(load_features().get("operator_user") or "").strip()
    if not username or username == "root":
        return ""
    try:
        pwd.getpwnam(username)
    except KeyError:
        return ""
    return username


def grant_operator_access(path: Path, recursive: bool = True) -> None:
    """Grant the installer account access without changing owner/mode semantics."""
    _grant_access(operator_user(), path, recursive)


def grant_user_access(username: str, path: Path) -> None:
    """Let an account edit everything in its site, including files a container creates."""
    _grant_access(username, path, True)


def _grant_access(username: str | None, path: Path, recursive: bool) -> None:
    if not username or not path.exists() or not shutil.which("setfacl"):
        return

    # Walk manually instead of setfacl -R so .ssh trees can be skipped:
    # ACL entries inflate the group-write mask, which makes sshd StrictModes
    # refuse authorized_keys and locks users out of key-based SSH.
    def _walk(target: Path) -> tuple[list[Path], list[Path]]:
        dirs: list[Path] = []
        files: list[Path] = []
        # setfacl follows links: a tenant's link could point anywhere, and a
        # container-only one (Laravel's public/storage) makes setfacl fail.
        if target.is_symlink():
            return dirs, files
        if target.is_file():
            files.append(target)
            return dirs, files
        if not target.is_dir():
            return dirs, files
        dirs.append(target)
        if recursive:
            for root, names, filenames in os.walk(target):
                names[:] = [n for n in names if n != ".ssh"]
                for name in names:
                    if not (Path(root) / name).is_symlink():
                        dirs.append(Path(root) / name)
                for name in filenames:
                    if not (Path(root) / name).is_symlink():
                        files.append(Path(root) / name)
        else:
            for child in target.iterdir():
                if child.name == ".ssh" or child.is_symlink():
                    continue
                files.append(child)
        return dirs, files

    directories, plain_files = _walk(path)
    # ACLs cannot be changed while a folder is locked against renames.
    homes = get_settings().home_root
    locks = [d for d in directories if d.parent.parent == homes]
    with contextlib.ExitStack() as stack:
        for directory in locks:
            stack.enter_context(safefs.unlocked(directory))
        _apply_acl(username, directories, plain_files)


def _apply_acl(username: str, directories: list[Path], plain_files: list[Path]) -> None:
    targets = directories + plain_files
    for start in range(0, len(targets), 200):
        batch = targets[start : start + 200]
        _run(["setfacl", "-P", "-m", f"u:{username}:rwX", *map(str, batch)])
    # Default ACLs make access persistent for files and directories created later.
    for start in range(0, len(directories), 200):
        batch = directories[start : start + 200]
        _run(["setfacl", "-P", "-m", f"d:u:{username}:rwx", *map(str, batch)])


SSH_KEY_TYPES = (
    "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
)


def clean_public_key(text: str) -> str:
    """One public key line without options, or ValueError."""
    parts = (text or "").strip().split()
    if "PRIVATE KEY" in (text or ""):
        raise ValueError("That is a private key. Paste the public one (the .pub file).")
    if len((text or "").strip().splitlines()) != 1 or len(parts) < 2 or parts[0] not in SSH_KEY_TYPES:
        raise ValueError("Paste one public key line, starting with ssh-ed25519 or ssh-rsa")
    try:
        blob = base64.b64decode(parts[1], validate=True)
        size = int.from_bytes(blob[:4], "big")
        if blob[4 : 4 + size].decode() != parts[0] or len(blob) <= 4 + size:
            raise ValueError
    except (ValueError, binascii.Error) as exc:
        raise ValueError("That key is damaged. Copy the whole line again.") from exc
    comment = re.sub(r"[^A-Za-z0-9@._+ -]", "", " ".join(parts[2:]))[:80]
    return " ".join(filter(None, [parts[0], parts[1], comment]))


def _as_user(username: str, script: str, data: str = "") -> str:
    """Run a fixed shell script as the account, so a link it planted cannot reach further."""
    ids = owner_ids(username)
    if not ids:
        raise ValueError("Unknown system user")
    home = str(user_home(username))
    identity = {"user": ids[0], "group": ids[1], "extra_groups": []} if os.geteuid() == 0 else {}
    r = subprocess.run(
        ["/bin/sh", "-c", script], input=data, capture_output=True, text=True, timeout=20,
        cwd=home, env={"HOME": home, "PATH": "/usr/bin:/bin"}, **identity,
    )
    if r.returncode != 0:
        raise RuntimeError((r.stderr or "could not update SSH keys").strip()[-300:])
    return r.stdout


def list_ssh_keys(username: str) -> list[str]:
    text = _as_user(username, "cat .ssh/authorized_keys 2>/dev/null || true")
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def _write_ssh_keys(username: str, keys: list[str]) -> None:
    _as_user(
        username,
        "umask 077 && mkdir -p .ssh && chmod 700 .ssh && cat > .ssh/authorized_keys.new"
        " && mv .ssh/authorized_keys.new .ssh/authorized_keys",
        "".join(f"{k}\n" for k in keys),
    )


def add_ssh_key(username: str, text: str) -> None:
    key = clean_public_key(text)
    keys = list_ssh_keys(username)
    if any(key.split()[1] in existing.split() for existing in keys):
        raise ValueError("That key is already added")
    _write_ssh_keys(username, [*keys, key])


def remove_ssh_key(username: str, key: str) -> None:
    _write_ssh_keys(username, [k for k in list_ssh_keys(username) if k != key])


def _user_meta_path(username: str) -> Path:
    return get_settings().data_dir / "users" / f"{username}.json"


def get_hosting_user(username: str) -> dict | None:
    path = _user_meta_path(username)
    if not path.exists():
        return None
    return json.loads(path.read_text())


def save_hosting_user(meta: dict) -> None:
    path = _user_meta_path(meta["username"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(meta, indent=2))
    path.chmod(0o600)


def verify_panel_password(meta: dict, password: str) -> bool:
    from ..auth import verify_bcrypt

    ph = meta.get("panel_password_hash")
    if not ph:
        return False
    return verify_bcrypt(password, ph)


def set_panel_password(username: str, password: str) -> None:
    from ..auth import hash_password

    meta = get_hosting_user(username)
    if not meta:
        raise ValueError("User not found")
    meta["panel_password_hash"] = hash_password(password)
    save_hosting_user(meta)
    # Keep OS login in sync when possible
    try:
        hashed = shadow_hash(password)
        _run(["usermod", "-p", hashed, username])
    except Exception:
        pass


def list_hosting_users() -> list[dict]:
    users = []
    marker = get_settings().data_dir / "users"
    marker.mkdir(parents=True, exist_ok=True)
    for p in sorted(marker.glob("*.json")):
        data = json.loads(p.read_text())
        # Never expose password hash to templates accidentally — strip in copies for list
        safe = {
            k: v
            for k, v in data.items()
            if k not in {"panel_password_hash", "totp_secret", "totp_pending_secret"}
        }
        users.append(safe)
    return users


def create_hosting_user(
    username: str,
    password: str,
    display_name: str = "",
    plan_id: str | None = None,
) -> dict:
    from ..auth import hash_password
    from . import plans as plans_svc

    if not re.fullmatch(r"[a-z][a-z0-9_]{2,31}", username):
        raise ValueError("Username must be 3–32 chars: lowercase, digit, underscore")
    try:
        pwd.getpwnam(username)
        raise ValueError(f"OS user {username} already exists")
    except KeyError:
        pass

    plans_svc.ensure_plans()
    chosen = (plan_id or plans_svc.DEFAULT_PLAN_ID).strip().lower()
    if not plans_svc.get_plan(chosen):
        raise ValueError(f"Unknown plan: {chosen}")

    home = get_settings().home_root / username
    hashed = shadow_hash(password)
    shell = JAIL_SHELL if Path(JAIL_SHELL).exists() else "/bin/bash"
    _run(["useradd", "-m", "-d", str(home), "-s", shell, "-p", hashed, username])

    for sub in HOME_SUBDIRS:
        (home / sub).mkdir(parents=True, exist_ok=True)

    php_ini = home / "config" / "php.ini"
    if not php_ini.exists():
        php_ini.write_text(
            "; mrmpanel per-user PHP overrides\n"
            "memory_limit = 256M\n"
            "upload_max_filesize = 64M\n"
        )

    _run(["chown", "-R", f"{username}:{username}", str(home)])
    os.chmod(home, 0o750)
    grant_operator_access(home)
    if load_features().get("mail"):
        from .mail import ensure_vmail_home_access

        ensure_vmail_home_access(username)
    _ensure_sshd_match(username)
    _write_user_bashrc(home, username)

    harden_home(username)

    meta = {
        "username": username,
        "display_name": display_name or username,
        "home": str(home),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mail_enabled": bool(load_features().get("mail")),
        "plan_id": chosen,
        "panel_password_hash": hash_password(password),
    }
    save_hosting_user(meta)
    safe = {k: v for k, v in meta.items() if k != "panel_password_hash"}
    return safe


def deletion_inventory(username: str) -> dict[str, Any]:
    """Everything a hosting account owns, for the delete confirmation page."""
    from . import databases as databases_svc
    from . import domains as domains_svc
    from . import mail as mail_svc
    from . import sites as sites_svc

    username = (username or "").strip()
    site_list = sites_svc.list_sites_for_user(username)
    domain_list = domains_svc.list_domains_for_user(username)
    domain_names = [d["domain"] for d in domain_list if d.get("domain")]
    try:
        db_list = databases_svc.list_databases(username)
    except Exception:
        db_list = []
    mailbox_list: list[str] = []
    if domain_names and load_features().get("mail"):
        try:
            mailbox_list = mail_svc.list_mailboxes_for_domains(domain_names)
        except Exception:
            mailbox_list = []
    return {
        "sites": site_list,
        "domains": domain_list,
        "databases": db_list,
        "mailboxes": mailbox_list,
        "empty": not (site_list or domain_list or db_list or mailbox_list),
    }


def delete_hosting_user(
    username: str,
    remove_home: bool = False,
    cascade: bool = False,
) -> list[str]:
    """Delete a hosting account. With cascade=True the account's sites,
    databases, mailboxes and domain assignments are destroyed first and a
    list of human-readable notes about the cascade is returned."""
    from . import databases as databases_svc
    from . import domains as domains_svc
    from . import mail as mail_svc
    from . import sites as sites_svc

    username = (username or "").strip()
    if not username or not get_hosting_user(username):
        raise ValueError("User not found")

    notes: list[str] = []
    if cascade:
        inv = deletion_inventory(username)
        for site in inv["sites"]:
            try:
                sites_svc.delete_site(str(site.get("id") or ""), delete_db=True)
                notes.append(f"Deleted site {site.get('domain') or site.get('id')} (files, container, database)")
            except Exception as exc:  # noqa: BLE001
                notes.append(f"Site {site.get('domain') or site.get('id')}: {exc}")
        site_db_names = {
            str((s.get("db") or {}).get("db_name"))
            for s in inv["sites"]
            if isinstance(s.get("db"), dict) and (s.get("db") or {}).get("db_name")
        }
        for db in inv["databases"]:
            if str(db.get("db_name") or "") in site_db_names:
                continue  # removed with the site already
            try:
                databases_svc.delete_database(db)
                notes.append(f"Deleted {db.get('engine')} database {db.get('db_name')}")
            except Exception as exc:  # noqa: BLE001
                notes.append(f"Database {db.get('db_name')}: {exc}")
        for box in inv["mailboxes"]:
            try:
                mail_svc.delete_mailbox(box)
                notes.append(f"Deleted mailbox {box}")
            except Exception as exc:  # noqa: BLE001
                notes.append(f"Mailbox {box}: {exc}")
        for dom in inv["domains"]:
            try:
                domains_svc.delete_domain(str(dom.get("domain") or ""))
                notes.append(f"Removed domain {dom.get('domain')}")
            except Exception as exc:  # noqa: BLE001
                notes.append(f"Domain {dom.get('domain')}: {exc}")

    inv = deletion_inventory(username)
    blockers: list[str] = []
    if inv["sites"]:
        blockers.append(f"{len(inv['sites'])} site(s)")
    if inv["domains"]:
        blockers.append(f"{len(inv['domains'])} domain(s)")
    if inv["mailboxes"]:
        blockers.append(f"{len(inv['mailboxes'])} mailbox(es)")
    if blockers:
        raise ValueError(
            f"Cannot delete {username} while they still have "
            + ", ".join(blockers)
            + ". Delete those first."
            + ((" Cascade problems: " + "; ".join(notes)) if notes else "")
        )

    path = _user_meta_path(username)
    if path.exists():
        path.unlink()
    unlock_home(username)
    _remove_sshd_match(username)
    if remove_home:
        _run(["userdel", "-r", username])
    else:
        _run(["userdel", username])


def _sshd_dropin_dir() -> Path:
    d = Path("/etc/ssh/sshd_config.d")
    d.mkdir(parents=True, exist_ok=True)
    return d


def _ensure_sshd_match(username: str) -> None:
    content = f"""# mrmpanel restrictions for {username}
Match User {username}
    AllowTcpForwarding no
    X11Forwarding no
    PermitTunnel no
    AllowAgentForwarding no
    AcceptEnv LANG LC_*
"""
    dropin = _sshd_dropin_dir() / f"zz-mrmpanel-{username}.conf"
    try:
        dropin.write_text(content)
        subprocess.run(["sshd", "-t"], check=False, capture_output=True)
        subprocess.run(["systemctl", "reload", "sshd"], check=False, capture_output=True)
    except Exception:
        alt = get_settings().data_dir / "ssh" / f"{username}.conf"
        alt.parent.mkdir(parents=True, exist_ok=True)
        alt.write_text(content)


def _remove_sshd_match(username: str) -> None:
    dropin = _sshd_dropin_dir() / f"zz-mrmpanel-{username}.conf"
    if dropin.exists():
        dropin.unlink()
    alt = get_settings().data_dir / "ssh" / f"{username}.conf"
    if alt.exists():
        alt.unlink()
    subprocess.run(["systemctl", "reload", "sshd"], check=False, capture_output=True)


def _write_user_bashrc(home: Path, username: str) -> None:
    jail_rc = Path("/etc/mrmpanel/bashrc-jail")
    bashrc = home / ".bashrc"
    snippet = f"""
# mrmpanel home jail helpers
export HOME={home}
cd "$HOME" 2>/dev/null || true
if [[ -f /etc/mrmpanel/bashrc-jail ]]; then
  source /etc/mrmpanel/bashrc-jail
fi
"""
    existing = bashrc.read_text() if bashrc.exists() else ""
    if "mrmpanel home jail" not in existing:
        bashrc.write_text(existing + snippet)
        try:
            pw = pwd.getpwnam(username)
            os.chown(bashrc, pw.pw_uid, pw.pw_gid)
        except KeyError:
            pass
    _ = jail_rc  # installed by install.sh


def user_home(username: str) -> Path:
    return get_settings().home_root / username


def owner_ids(username: str) -> tuple[int, int] | None:
    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        return None
    return pw.pw_uid, pw.pw_gid


# Folders whose contents Docker mounts or root reads back. The user keeps full
# access to what is inside, but cannot rename or replace the folders.
LOCKED_SUBDIRS = ("domains", "config", "backups")


def _set_aside(parent_fd: int, name: str) -> None:
    """Move a planted link (or stray file) out of the way, keeping it visible."""
    safe = f"{name}.unsafe-{int(time.time())}"
    os.rename(name, safe, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)


def _require_real_dir(parent_fd: int, name: str) -> None:
    try:
        info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        os.mkdir(name, 0o755, dir_fd=parent_fd)
        return
    if not stat.S_ISDIR(info.st_mode):
        _set_aside(parent_fd, name)
        os.mkdir(name, 0o755, dir_fd=parent_fd)


# Containers run tenant code, some of it as root, inside these folders. Without
# nosuid a site could leave a root-owned setuid program for its user to run.
NOSUID_SUBDIRS = ("domains", "config")


def _is_nosuid_mount(path: Path) -> bool:
    found = False
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        # The last mount listed for a point is the visible one.
        if fields[4].encode().decode("unicode_escape") == str(path):
            found = "nosuid" in fields[5].split(",")
    return found


def _strip_privileges(path: Path) -> None:
    """Remove setuid, setgid and file capabilities already left in a folder."""
    for _rel, _dirs, files, fd in safefs.walk(path):
        for name in files:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                continue
            handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            try:
                mode = os.fstat(handle).st_mode
                if mode & (stat.S_ISUID | stat.S_ISGID):
                    os.fchmod(handle, stat.S_IMODE(mode) & ~(stat.S_ISUID | stat.S_ISGID))
                if "security.capability" in os.listxattr(handle):
                    os.removexattr(handle, "security.capability")
            finally:
                os.close(handle)


def _mount_nosuid(path: Path) -> None:
    if os.geteuid() != 0 or _is_nosuid_mount(path):
        return
    for command in (
        ["mount", "--bind", str(path), str(path)],
        ["mount", "-o", "remount,bind,nosuid,nodev", str(path)],
    ):
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode != 0:
            # Fail closed: no site is started on an unprotected folder.
            raise OSError(f"Could not protect {path}: {result.stderr.strip()}")
    _strip_privileges(path)


def harden_home(username: str) -> None:
    """Make the mounted folders of a hosting home safe for root to use.

    Idempotent. Runs for new accounts, on panel start and before mounting.
    """
    ids = owner_ids(username)
    home = user_home(username)
    if not home.is_dir():
        return
    root = os.geteuid() == 0
    changed: list[Path] = []
    with safefs.open_dir(home) as home_fd:
        for sub in LOCKED_SUBDIRS:
            _require_real_dir(home_fd, sub)
            # Backups stay readable to the owner but not writable.
            group = ids[1] if ids and sub == "backups" else 0
            mode = 0o750 if sub == "backups" else 0o755
            with safefs.open_dir(home / sub) as fd:
                links = [
                    name
                    for name in os.listdir(fd)
                    if stat.S_ISLNK(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode)
                ]
                info = os.fstat(fd)
                # An ACL shows its mask in the group bits, so only compare ownership.
                wrong = bool(root and ids) and (info.st_uid, info.st_gid) != (0, group)
                if links or wrong:
                    safefs.set_append_only(fd, False)
                    for name in links:
                        _set_aside(fd, name)
                    if wrong:
                        os.fchown(fd, 0, group)
                        os.fchmod(fd, mode)
                        changed.append(home / sub)
                safefs.set_append_only(fd, True)
                # The user could have renamed it while it was unlocked.
                seen = os.stat(sub, dir_fd=home_fd, follow_symlinks=False)
                if (seen.st_dev, seen.st_ino) != (info.st_dev, info.st_ino):
                    raise safefs.UnsafePath(f"{home / sub} changed while being secured")
    for sub in NOSUID_SUBDIRS:
        _mount_nosuid(home / sub)
    for directory in changed:
        if directory.name != "config":
            grant_operator_access(directory, recursive=False)


def unlock_home(username: str) -> None:
    """Drop the locks, so the account's home can be removed."""
    home = user_home(username)
    if not home.is_dir():
        return
    if os.geteuid() == 0:
        for sub in NOSUID_SUBDIRS:
            path = home / sub
            if path.is_dir() and not path.is_symlink():
                _strip_privileges(path)
                if _is_nosuid_mount(path):
                    subprocess.run(["umount", "-l", str(path)], check=False, capture_output=True)
    names = [*LOCKED_SUBDIRS, *(p.name for p in home.iterdir() if "@" in p.name)]
    for name in names:
        try:
            with safefs.open_dir(home / name) as fd:
                safefs.set_append_only(fd, False)
        except OSError:
            pass


def harden_all_homes() -> list[str]:
    notes: list[str] = []
    for account in list_hosting_users():
        username = str(account.get("username") or "")
        try:
            harden_home(username)
        except OSError as exc:
            notes.append(f"{username}: {exc}")
    return notes


def ensure_domain_dir(username: str, domain: str) -> Path:
    if not domain or "/" in domain or domain in {".", ".."}:
        raise ValueError("Invalid domain")
    path = user_home(username) / "domains" / domain
    ids = owner_ids(username)
    harden_home(username)
    with safefs.open_dir(path, create=True):
        pass
    if ids:
        safefs.chown_tree(path, *ids)
    grant_operator_access(path)
    return path
