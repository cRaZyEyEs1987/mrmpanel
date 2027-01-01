from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

import dns.exception
import dns.resolver

from ..config import get_settings, load_features
from . import safefs


def mail_config_dir() -> Path:
    d = get_settings().data_dir / "mail" / "config"
    d.mkdir(parents=True, exist_ok=True)
    return d


def dismissed_path(username: str | None = None) -> Path:
    if username:
        d = get_settings().data_dir / "dismissed" / "users"
        d.mkdir(parents=True, exist_ok=True)
        return d / f"{username}.json"
    return get_settings().data_dir / "dismissed" / "mail_warnings.json"


def load_dismissed(username: str | None = None) -> dict[str, bool]:
    p = dismissed_path(username)
    if p.exists():
        return json.loads(p.read_text())
    return {}


def dismiss_warning(key: str, username: str | None = None) -> None:
    data = load_dismissed(username)
    data[key] = True
    path = dismissed_path(username)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))


def dns_guidance(domain: str) -> dict[str, Any]:
    features = load_features()
    ip = features.get("public_ip") or "YOUR.SERVER.IP"
    hostname = features.get("hostname") or "mail.example.com"
    ns1 = features.get("ns1_hostname") or ""
    ns2 = features.get("ns2_hostname") or ""
    ns1_ip = features.get("ns1_ip") or ip
    ns2_ip = features.get("ns2_ip") or ip
    dmarc_policy = features.get("mail_dmarc_policy") or "quarantine"
    out: dict[str, Any] = {
        "domain": domain,
        "a_record": f"{domain}. IN A {ip}",
        "mx": f"{domain}. IN MX 10 {hostname}.",
        "spf": f'{domain}. IN TXT "v=spf1 mx a:{hostname} ip4:{ip} ~all"',
        "dmarc": (
            f'_dmarc.{domain}. IN TXT "v=DMARC1; p={dmarc_policy}; pct=100; '
            f'rua=mailto:dmarc@{domain}"'
        ),
        "dkim_note": "Enable DKIM for this domain to generate the DKIM TXT record.",
        "ptr_note": f"PTR for {ip} should resolve to {hostname} (server-wide; ask your admin if unsure).",
    }
    if features.get("dns") and ns1 and ns2:
        out["ns"] = [
            f"{domain}. IN NS {ns1}.",
            f"{domain}. IN NS {ns2}.",
        ]
        out["ns_glue"] = [
            f"{ns1}. IN A {ns1_ip}",
            f"{ns2}. IN A {ns2_ip}",
        ]
        for extra in features.get("extra_nameservers") or []:
            out["ns"].append(f"{domain}. IN NS {extra['host']}.")
            out["ns_glue"].append(f"{extra['host']}. IN A {extra['ip']}")
        out["ns_note"] = (
            f"At the registrar, set this domain’s nameservers to {ns1} and {ns2} "
            f"(glue/host records → {ns1_ip} / {ns2_ip}). "
            "mrmpanel creates the zone automatically when you deploy a site."
        )
    return out


def mail_status() -> dict[str, Any]:
    """Admin-level mail warnings (server-wide)."""
    features = load_features()
    dismissed = load_dismissed()
    if not features.get("mail"):
        return {
            "installed": False,
            "message": "Mail module was not selected during install.",
            "warnings": [],
        }
    warnings = []
    dkim_marker = mail_config_dir() / "opendkim"
    if not dkim_marker.exists() and not dismissed.get("dkim"):
        warnings.append(
            {
                "key": "dkim",
                "level": "warning",
                "title": "DKIM not configured",
                "detail": "Install DKIM for better deliverability. You can ignore this warning.",
                "domain": None,
            }
        )
    if not dismissed.get("dmarc"):
        warnings.append(
            {
                "key": "dmarc",
                "level": "info",
                "title": "Add DMARC DNS record",
                "detail": "Publish a DMARC TXT record (panel shows an example). Can be ignored.",
                "domain": None,
            }
        )
    if not dismissed.get("spf"):
        warnings.append(
            {
                "key": "spf",
                "level": "info",
                "title": "Confirm SPF + MX",
                "detail": "SPF and MX should point to this server. Defaults are suggested per domain.",
                "domain": None,
            }
        )
    return {"installed": True, "warnings": warnings, "dismissed": dismissed}


def _points_here(domain: str, public_ip: str) -> bool:
    """True when the domain's A record is this server. Unknown counts as no."""
    if not public_ip:
        return False
    try:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = 3
        return public_ip in {str(answer) for answer in resolver.resolve(domain, "A")}
    except (dns.exception.DNSException, OSError):
        return False


def user_domain_warnings(username: str, domains: list[str]) -> dict[str, Any]:
    """Warnings scoped to a hosting user's own domains/subdomains only."""
    features = load_features()
    dismissed = load_dismissed(username)
    warnings: list[dict[str, Any]] = []
    if not domains:
        return {"installed": bool(features.get("mail")), "warnings": warnings}

    # Only remind about records that are really missing.
    audit: dict[str, Any] = {}
    if features.get("mail"):
        try:
            audit = {row["domain"]: row for row in mail_security_audit(domains)}
        except Exception:  # noqa: BLE001 - a failed lookup must not break the page
            audit = {}
    public_ip = str(features.get("public_ip") or "")

    for domain in domains:
        a_key = f"{domain}:a"
        if not dismissed.get(a_key) and not _points_here(domain, public_ip):
            ip = features.get("public_ip") or "YOUR.SERVER.IP"
            warnings.append(
                {
                    "key": a_key,
                    "level": "info",
                    "title": f"DNS A record — {domain}",
                    "detail": f"Point {domain} to {ip} so the site and TLS can work.",
                    "domain": domain,
                }
            )
        if features.get("mail"):
            for kind, title, detail in (
                (
                    "spf",
                    f"SPF / MX — {domain}",
                    f"Publish SPF and MX for {domain} (see Mail → DNS for this domain).",
                ),
                (
                    "dmarc",
                    f"DMARC — {domain}",
                    f"Add a DMARC TXT record for {domain}. You can ignore this.",
                ),
                (
                    "dkim",
                    f"DKIM — {domain}",
                    f"Enable DKIM for {domain} in Mail if you send mail from this domain.",
                ),
            ):
                key = f"{domain}:{kind}"
                dkim_ok = (mail_config_dir() / "opendkim" / domain).exists()
                if kind == "dkim" and dkim_ok:
                    continue
                row = audit.get(domain) or {}
                if kind == "spf" and row and row["spf"]["valid"] and row["mx"]["valid"]:
                    continue
                if kind == "dmarc" and row and row["dmarc"]["valid"]:
                    continue
                if not dismissed.get(key):
                    warnings.append(
                        {
                            "key": key,
                            "level": "warning" if kind == "dkim" else "info",
                            "title": title,
                            "detail": detail,
                            "domain": domain,
                        }
                    )
    return {"installed": bool(features.get("mail")), "warnings": warnings}


def list_mailboxes_for_domains(domains: list[str]) -> list[str]:
    owned = set(d.lower() for d in domains)
    # Also allow parent apex if user owns a subdomain? Only exact domain part of email.
    out = []
    for email in list_mailboxes():
        if "@" not in email:
            continue
        edomain = email.split("@", 1)[1].lower()
        if edomain in owned:
            out.append(email)
    return out


def email_domain_allowed(email: str, domains: list[str]) -> bool:
    if "@" not in email:
        return False
    edomain = email.split("@", 1)[1].lower()
    return edomain in {d.lower() for d in domains}


def _mail_container() -> str:
    for name in ("mrmpanel-mail", "compose-mail-1", "mail"):
        r = subprocess.run(
            ["docker", "inspect", name], capture_output=True, text=True
        )
        if r.returncode == 0:
            return name
    raise RuntimeError("Mail container not running")


# docker-mailserver default vmail identity (also set in compose)
VMAIL_UID = 5000
VMAIL_GID = 5000


def mailbox_address(local_part: str, domain: str) -> str:
    local = local_part.strip().lower()
    mail_domain = domain.strip().rstrip(".").lower()
    if not re.fullmatch(r"[a-z0-9!#$%&'*+=?^_`{|}~-]+(\.[a-z0-9!#$%&'*+=?^_`{|}~-]+)*", local):
        raise ValueError("Invalid mailbox name")
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", mail_domain):
        raise ValueError("Invalid mailbox domain")
    return f"{local}@{mail_domain}"


def _require_address(email: str) -> str:
    local, _, domain = (email or "").strip().lower().partition("@")
    return mailbox_address(local, domain)


def _require_owner(email: str, username: str) -> None:
    """A hosting user may only touch mailboxes on a domain assigned to them."""
    from .domains import get_domain

    meta = get_domain(email.split("@", 1)[1])
    if not meta or meta.get("username") != username:
        raise ValueError("Mailbox is not owned by this account")


def mailbox_maildir(username: str, email: str) -> Path:
    """Host path: /home/<user>/<emailaddress>/maildir"""
    return get_settings().home_root / username / email.strip().lower() / "maildir"


def dms_mailbox_path(email: str) -> Path:
    """Path inside the mail data volume (domain/localpart) that DMS expects."""
    local, domain = email.strip().lower().split("@", 1)
    return get_settings().data_dir / "mail" / "data" / domain / local


def resolve_mailbox_owner(email: str, username: str | None = None) -> str | None:
    """Hosting user that owns this mailbox (explicit, or from managed domain)."""
    if username:
        return username
    if "@" not in email:
        return None
    domain = email.strip().lower().split("@", 1)[1]
    from .domains import get_domain

    managed = get_domain(domain)
    return str(managed["username"]) if managed and managed.get("username") else None


def _lock_mailbox_root(username: str, email: str) -> Path:
    """Create /home/<user>/<email>/maildir so the user cannot swap it for a link
    to someone else's mail. They can read it, not change it."""
    home = get_settings().home_root / username
    root = home / email
    with safefs.open_dir(home) as home_fd:
        try:
            info = os.stat(email, dir_fd=home_fd, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode):
                os.rename(email, f"{email}.unsafe", src_dir_fd=home_fd, dst_dir_fd=home_fd)
        except FileNotFoundError:
            pass
    with safefs.open_dir(root, create=True) as fd:
        for name in os.listdir(fd):
            if stat.S_ISLNK(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                with safefs.unlocked(root):
                    os.unlink(name, dir_fd=fd)
    for sub in ("cur", "new", "tmp"):
        with safefs.open_dir(root / "maildir" / sub, create=True):
            pass
    with safefs.open_dir(root) as fd:
        safefs.set_append_only(fd, True)
    return root


def _secure_mailbox(username: str, root: Path) -> None:
    """vmail owns the mail; the hosting user gets read access through ACLs."""
    with safefs.unlocked(root):
        safefs.chown_tree(root, VMAIL_UID, VMAIL_GID)
        for _rel, dirs, files, fd in safefs.walk(root):
            for name in dirs + files:
                if stat.S_ISLNK(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                    os.unlink(name, dir_fd=fd)
        # -P: never follow a link, -R: whole tree. X: traverse folders only.
        for extra in ([], ["-d"]):
            subprocess.run(
                ["setfacl", "-R", "-P", *extra, "-m", f"u:{username}:rX", str(root)],
                check=False,
                capture_output=True,
                text=True,
            )


def ensure_vmail_home_access(username: str) -> None:
    """Allow docker-mailserver (uid 5000) to traverse /home/<user> to maildirs.

    Hosting homes are mode 750 / other::--- so Dovecot cannot reach
    /home/<user>/<email>/maildir unless an ACL grants execute on the home.
    Read is intentionally withheld — only path traversal is required.
    """
    home = get_settings().home_root / username
    if not home.is_dir():
        return
    subprocess.run(
        ["setfacl", "-m", f"u:{VMAIL_UID}:--x", str(home)],
        check=False,
        capture_output=True,
        text=True,
    )


def repair_mailbox_permissions() -> list[str]:
    """Re-apply vmail ownership and home traverse ACLs for all known mailboxes."""
    fixed: list[str] = []
    from .users import list_hosting_users

    for account in list_hosting_users():
        username = str(account.get("username") or "")
        if not username:
            continue
        ensure_vmail_home_access(username)
        home = get_settings().home_root / username
        if not home.is_dir():
            continue
        for mailbox_root in list(home.iterdir()):
            if "@" not in mailbox_root.name or not (mailbox_root / "maildir").exists():
                continue
            try:
                email = _require_address(mailbox_root.name)
                _secure_mailbox(username, _lock_mailbox_root(username, email))
                fixed.append(email)
            except (OSError, ValueError):
                continue
    return fixed


def prepare_user_maildir(username: str, email: str) -> Path:
    """
    Create /home/<user>/<email>/maildir and point DMS storage at it via symlink:
    /var/lib/mrmpanel/mail/data/<domain>/<local> -> that maildir
    """
    email = _require_address(email)

    home = get_settings().home_root / username
    if not home.is_dir():
        raise RuntimeError(f"Hosting user home missing: {home}")

    ensure_vmail_home_access(username)

    mailbox_root = _lock_mailbox_root(username, email)
    maildir = mailbox_root / "maildir"

    dms_path = dms_mailbox_path(email)
    dms_path.parent.mkdir(parents=True, exist_ok=True)

    if dms_path.is_symlink():
        dms_path.unlink()
    elif dms_path.is_dir():
        # Move any existing DMS mail into the user maildir, then replace with symlink
        for sub in ("cur", "new", "tmp"):
            src = dms_path / sub
            if src.is_dir():
                with safefs.open_dir(maildir / sub) as dst_fd:
                    for item in src.iterdir():
                        os.rename(item, item.name, dst_dir_fd=dst_fd)
        # Remove leftover empty tree
        shutil.rmtree(dms_path, ignore_errors=True)
    elif dms_path.exists():
        dms_path.unlink()

    dms_path.symlink_to(maildir)

    _secure_mailbox(username, mailbox_root)

    meta = get_settings().data_dir / "mail" / "mailbox-homes.json"
    data: dict[str, str] = {}
    if meta.exists():
        try:
            data = json.loads(meta.read_text())
        except json.JSONDecodeError:
            data = {}
    data[email] = str(maildir)
    meta.parent.mkdir(parents=True, exist_ok=True)
    meta.write_text(json.dumps(data, indent=2))
    return maildir


def list_aliases(domains: list[str]) -> list[dict[str, str]]:
    path = get_settings().data_dir / "mail" / "config" / "postfix-virtual.cf"
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        alias, _, targets = line.strip().partition(" ")
        if email_domain_allowed(alias, domains):
            out.extend(
                {"alias": alias, "target": t.strip()} for t in targets.split(",") if t.strip()
            )
    return sorted(out, key=lambda a: (a["alias"], a["target"]))


def _alias_command(action: str, alias: str, target: str, username: str | None) -> None:
    if not load_features().get("mail"):
        raise RuntimeError("Mail not installed")
    alias, target = _require_address(alias), _require_address(target)
    if username:
        _require_owner(alias, username)
    result = subprocess.run(
        ["docker", "exec", _mail_container(), "setup", "alias", action, alias, target],
        capture_output=True, text=True, timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError("The mail server did not accept the alias")


def add_alias(alias: str, target: str, *, username: str | None = None) -> None:
    _alias_command("add", alias, target, username)


def delete_alias(alias: str, target: str, *, username: str | None = None) -> None:
    _alias_command("del", alias, target, username)


def add_mailbox(email: str, password: str, username: str | None = None) -> Path | None:
    if not load_features().get("mail"):
        raise RuntimeError("Mail not installed")
    email = _require_address(email)
    if username:
        _require_owner(email, username)
    owner = resolve_mailbox_owner(email, username)
    if owner:
        from . import plans as plans_svc

        plans_svc.assert_can_add_mailbox(owner)
    maildir: Path | None = None
    if owner:
        maildir = prepare_user_maildir(owner, email)

    c = _mail_container()
    # The password goes over stdin so it never shows in the process list.
    subprocess.run(
        ["docker", "exec", "-i", c, "setup", "email", "add", email],
        input=f"{password}\n{password}\n",  # it asks twice
        check=True,
        capture_output=True,
        text=True,
    )

    # DMS may recreate a real directory — re-assert symlink layout if we own it
    if owner and maildir is not None:
        prepare_user_maildir(owner, email)
    return maildir


def set_mailbox_password(email: str, password: str, *, username: str | None = None) -> None:
    if not load_features().get("mail"):
        raise RuntimeError("Mail not installed")
    email = _require_address(email)
    if username:
        _require_owner(email, username)
    if len(password) < 8 or "\n" in password or "\r" in password:
        raise ValueError("Password must be at least 8 characters on one line")
    result = subprocess.run(
        ["docker", "exec", "-i", _mail_container(), "setup", "email", "update", email],
        input=f"{password}\n{password}\n",
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError("The mail server did not accept the new password")


def delete_mailbox(email: str, *, username: str | None = None) -> None:
    """Remove a mailbox from docker-mailserver and clean local bookkeeping."""
    if not load_features().get("mail"):
        raise RuntimeError("Mail not installed")
    email = email.strip().lower()
    if "@" not in email:
        raise ValueError("Invalid mailbox address")

    if username:
        _require_owner(email, username)
    owner = resolve_mailbox_owner(email, username)

    c = _mail_container()
    proc = subprocess.run(
        ["docker", "exec", c, "setup", "email", "del", "-y", email],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "unknown error").strip()
        raise RuntimeError(f"Failed to delete mailbox: {detail}")

    meta = get_settings().data_dir / "mail" / "mailbox-homes.json"
    if meta.exists():
        try:
            data = json.loads(meta.read_text())
        except json.JSONDecodeError:
            data = {}
        if email in data:
            data.pop(email, None)
            meta.write_text(json.dumps(data, indent=2))

    # Best-effort clean of hosting-user maildir tree
    if owner and "/" not in email:
        root = mailbox_maildir(owner, email).parent  # /home/<user>/<email>
        try:
            with safefs.open_dir(root) as fd:
                safefs.set_append_only(fd, False)
            safefs.rmtree(root)
        except OSError:
            pass


def mailbox_storage_path(email: str) -> str | None:
    email = email.strip().lower()
    meta = get_settings().data_dir / "mail" / "mailbox-homes.json"
    if meta.exists():
        try:
            data = json.loads(meta.read_text())
            if email in data:
                return data[email]
        except json.JSONDecodeError:
            pass
    owner = resolve_mailbox_owner(email)
    if owner:
        return str(mailbox_maildir(owner, email))
    path = dms_mailbox_path(email)
    return str(path) if path.exists() else None


def load_dkim_keys() -> None:
    """Make the running mail server sign with the keys in its config folder.

    docker-mailserver copies them into OpenDKIM only when the container is
    first set up, so a key made later is published but never used.
    """
    script = (
        "set -e; src=/tmp/docker-mailserver/opendkim; "
        '[ -f "$src/KeyTable" ] || exit 0; '
        'cp -a "$src/." /etc/opendkim/; '
        "chown -R opendkim:opendkim /etc/opendkim; "
        "chmod -R 0700 /etc/opendkim/keys; "
        "supervisorctl restart opendkim"
    )
    result = subprocess.run(
        ["docker", "exec", _mail_container(), "sh", "-c", script],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        detail = (result.stderr or result.stdout or "unknown error").strip()
        raise RuntimeError(f"DKIM key made, but the mail server did not load it: {detail}")


def enable_dkim(domain: str) -> str:
    if not load_features().get("mail"):
        raise RuntimeError("Mail not installed")
    c = _mail_container()
    result = subprocess.run(
        ["docker", "exec", c, "setup", "config", "dkim", "domain", domain],
        check=False,
        capture_output=True,
        text=True,
    )
    key_paths = (
        mail_config_dir() / "opendkim" / "keys" / domain / "mail.txt",
        Path("/var/lib/mrmpanel/mail/config/opendkim/keys") / domain / "mail.txt",
    )
    if result.returncode and not any(path.exists() for path in key_paths):
        detail = (result.stderr or result.stdout or "unknown error").strip()
        raise RuntimeError(f"DKIM generation failed: {detail}")
    load_dkim_keys()
    # Mark configured
    dkim_dir = mail_config_dir() / "opendkim"
    dkim_dir.mkdir(parents=True, exist_ok=True)
    (dkim_dir / domain).write_text("enabled\n")
    # Try read public key
    for path in key_paths:
        if path.exists():
            return path.read_text()
    return "DKIM requested — check mail container config for the public key TXT record."


def _resolver_txt(name: str, nameserver: str | None = None) -> list[str]:
    try:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = 5
        if nameserver:
            resolver.nameservers = [nameserver]
        answers = resolver.resolve(name, "TXT")
    except (dns.exception.DNSException, OSError):
        return []
    records: list[str] = []
    for answer in answers:
        strings = getattr(answer, "strings", None)
        if strings is not None:
            records.append(b"".join(strings).decode("utf-8", errors="replace"))
        else:
            records.append(str(answer).strip('"').replace('" "', ""))
    return records


def _resolver_mx(domain: str, nameserver: str | None = None) -> list[str]:
    try:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = 5
        if nameserver:
            resolver.nameservers = [nameserver]
        answers = resolver.resolve(domain, "MX")
    except (dns.exception.DNSException, OSError):
        return []
    return [
        f"{int(answer.preference)} {str(answer.exchange).rstrip('.')}"
        for answer in answers
    ]


def _public_txt(name: str) -> list[str]:
    return _resolver_txt(name)


def _public_mx(domain: str) -> list[str]:
    return _resolver_mx(domain)


def _auth_lookup(
    domain: str,
) -> tuple[dict[str, list[str]], dict[str, list[str]], str]:
    """Prefer PowerDNS for zones we host; otherwise query public DNS.

    Returns (txt_by_name, mx_by_domain, source) where source is
    "authoritative" or "public".
    """
    from . import dns as dns_service

    features = load_features()
    if features.get("dns") and dns_service.zone_exists(domain):
        zone = dns_service.zone_records(domain)
        txt: dict[str, list[str]] = {}
        mx: dict[str, list[str]] = {}
        for name, types in zone.items():
            if "TXT" in types:
                txt[name] = types["TXT"]
            if "MX" in types and name == domain:
                mx[domain] = [
                    " ".join(part.rstrip(".") for part in value.split(None, 1))
                    for value in types["MX"]
                ]
        return txt, mx, "authoritative"

    # External DNS: ask public resolvers.
    names = (domain, f"_dmarc.{domain}", f"mail._domainkey.{domain}")
    txt = {name: _public_txt(name) for name in names}
    mx = {domain: _public_mx(domain)}
    return txt, mx, "public"


def _dkim_value(text: str) -> str | None:
    chunks = re.findall(r'"([^"]*)"', text)
    value = "".join(chunks).strip() if chunks else text.strip()
    start = value.find("v=DKIM1")
    if start < 0:
        return None
    value = value[start:]
    # Remove zone-file syntax after the record when present.
    return value.splitlines()[0].strip().rstrip(")")


def mail_security_audit(domain_names: list[str]) -> list[dict[str, Any]]:
    """Check SPF, DKIM and DMARC for managed mail domains.

    Domains hosted by this server's PowerDNS are read from the authoritative
    zone (avoids stale public-resolver cache after a just-published change).
    External domains still use public DNS.
    """
    unique = sorted(set(domain_names))
    rows: list[dict[str, Any]] = []
    for domain in unique:
        txt, mx_map, source = _auth_lookup(domain)
        spf_records = [
            value
            for value in txt.get(domain, [])
            if value.lower().startswith("v=spf1")
        ]
        dmarc_records = [
            value
            for value in txt.get(f"_dmarc.{domain}", [])
            if value.lower().startswith("v=dmarc1")
        ]
        dkim_records = [
            value
            for value in txt.get(f"mail._domainkey.{domain}", [])
            if value.lower().startswith("v=dkim1")
        ]
        mx_records = mx_map.get(domain, [])
        dmarc_policy = ""
        dmarc_pct = 100
        if len(dmarc_records) == 1:
            policy_match = re.search(
                r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)(?:\s*;|$)",
                dmarc_records[0],
                re.IGNORECASE,
            )
            pct_match = re.search(
                r"(?:^|;)\s*pct\s*=\s*(\d{1,3})(?:\s*;|$)",
                dmarc_records[0],
                re.IGNORECASE,
            )
            dmarc_policy = policy_match.group(1).lower() if policy_match else ""
            if pct_match:
                dmarc_pct = min(100, int(pct_match.group(1)))
        dkim_ok = False
        if len(dkim_records) == 1:
            key_match = re.search(
                r"(?:^|;)\s*p\s*=\s*([A-Za-z0-9+/]+={0,2})",
                dkim_records[0],
            )
            dkim_ok = bool(key_match and len(key_match.group(1)) >= 16)
        rows.append(
            {
                "domain": domain,
                "source": source,
                "mx": {
                    "valid": bool(mx_records),
                    "records": mx_records,
                },
                "spf": {
                    "valid": len(spf_records) == 1
                    and bool(
                        re.search(
                            r"(?:^|\s)[?~+\-]?all(?:\s|$)|(?:^|\s)redirect=",
                            spf_records[0].lower(),
                        )
                    ),
                    "records": spf_records,
                },
                "dmarc": {
                    "valid": len(dmarc_records) == 1
                    and bool(
                        re.search(
                            r"(?:^|;)\s*p\s*=\s*(?:none|quarantine|reject)(?:\s*;|$)",
                            dmarc_records[0].lower(),
                        )
                    ),
                    "records": dmarc_records,
                    "policy": dmarc_policy,
                    "pct": dmarc_pct,
                    "enforced": dmarc_policy in {"quarantine", "reject"}
                    and dmarc_pct == 100,
                },
                "dkim": {
                    "valid": dkim_ok,
                    "records": dkim_records,
                    "selector": "mail",
                },
            }
        )
    return rows


def attach_mail_security_status(
    domain_list: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Attach MX/SPF/DKIM/DMARC check results to each domain row as ``mail_sec``."""
    features = load_features()
    if not features.get("mail"):
        return [{**item, "mail_sec": None} for item in domain_list]

    names = [str(item.get("domain") or "") for item in domain_list if item.get("domain")]
    by_domain = {row["domain"]: row for row in mail_security_audit(names)}
    out: list[dict[str, Any]] = []
    for item in domain_list:
        row = by_domain.get(str(item.get("domain") or ""))
        if not row:
            out.append({**item, "mail_sec": None})
            continue
        missing: list[str] = []
        for key, label in (
            ("mx", "MX"),
            ("spf", "SPF"),
            ("dkim", "DKIM"),
            ("dmarc", "DMARC"),
        ):
            if not row[key]["valid"]:
                missing.append(label)
        dmarc = row["dmarc"]
        if dmarc["valid"] and dmarc.get("enforced"):
            dmarc_label = "Enforced"
        elif dmarc["valid"]:
            dmarc_label = (dmarc.get("policy") or "ok").title()
        else:
            dmarc_label = "Missing"
        out.append(
            {
                **item,
                "mail_sec": {
                    "mx": bool(row["mx"]["valid"]),
                    "spf": bool(row["spf"]["valid"]),
                    "dkim": bool(row["dkim"]["valid"]),
                    "dmarc": bool(dmarc["valid"]),
                    "dmarc_label": dmarc_label,
                    "ok": not missing,
                    "missing": missing,
                    "source": row.get("source") or "public",
                    "detail": (
                        "All set"
                        if not missing
                        else f"Missing {', '.join(missing)}"
                    ),
                },
            }
        )
    return out


def provision_domain_mail_security(
    domain: str,
    *,
    dmarc_policy: str | None = None,
) -> list[str]:
    """Configure DKIM/DMARC (and missing MX/SPF) for a domain automatically.

    Runs when a domain is created and at install/upgrade time, so hosted
    domains are correct-by-default instead of needing a manual repair pass.
    Conservative and idempotent: records that already exist in the zone are
    never replaced, so deliberate operator customisations survive. Problems
    are returned as action lines rather than raised — domain creation must
    not fail because a mail container is still starting.
    """
    features = load_features()
    if not features.get("mail"):
        return []
    domain = (domain or "").strip().rstrip(".").lower()
    if not domain:
        return []
    policy = dmarc_policy or str(features.get("mail_dmarc_policy") or "quarantine")
    if policy not in {"none", "quarantine", "reject"}:
        policy = "quarantine"

    from . import dns as dns_service

    actions: list[str] = []
    local_zone = bool(features.get("dns") and dns_service.zone_exists(domain))

    existing: list[dict[str, Any]] = []
    if local_zone:
        try:
            existing = dns_service.zone_record_rows(domain)
        except Exception as exc:  # noqa: BLE001
            actions.append(f"could not read zone records: {exc}")
            local_zone = False

    def _has(name_suffix: str, rtype: str, prefix: str | None = None) -> bool:
        want = f"{name_suffix}.{domain}" if name_suffix else domain
        for row in existing:
            if row["name"] != want or row["type"] != rtype:
                continue
            if prefix is None or row["value"].lower().startswith(prefix):
                return True
        return False

    hostname = str(features.get("hostname") or "").strip().rstrip(".")
    public_ip = str(features.get("public_ip") or "").strip()

    if local_zone:
        if not _has("", "MX"):
            try:
                dns_service.ensure_mx_record(domain, hostname)
                actions.append(f"MX published: {domain} MX 10 {hostname}.")
            except Exception as exc:  # noqa: BLE001
                actions.append(f"MX publish failed: {exc}")
        if not _has("", "TXT", "v=spf1"):
            spf_value = f"v=spf1 mx a:{hostname} ip4:{public_ip} ~all"
            try:
                dns_service.upsert_txt_record(domain, domain, spf_value, "v=spf1")
                actions.append("SPF published")
            except Exception as exc:  # noqa: BLE001
                actions.append(f"SPF publish failed: {exc}")

    # DKIM keys live in the mail container, independent of who hosts DNS
    key_text = ""
    try:
        key_text = enable_dkim(domain)
    except Exception as exc:  # noqa: BLE001
        actions.append(f"DKIM key generation deferred: {exc}")
    value = _dkim_value(key_text)
    if value and local_zone and not _has("mail._domainkey", "TXT", "v=dkim1"):
        try:
            dns_service.upsert_txt_record(
                domain, f"mail._domainkey.{domain}", value, "v=dkim1"
            )
            actions.append("DKIM key generated and published")
        except Exception as exc:  # noqa: BLE001
            actions.append(f"DKIM publish failed: {exc}")
    elif value and not local_zone:
        actions.append("DKIM key generated; publish the record in external DNS")

    if local_zone and not _has("_dmarc", "TXT", "v=dmarc1"):
        dmarc_value = f"v=DMARC1; p={policy}; pct=100; rua=mailto:dmarc@{domain}"
        try:
            dns_service.upsert_txt_record(
                domain, f"_dmarc.{domain}", dmarc_value, "v=dmarc1"
            )
            actions.append(f"DMARC published (p={policy})")
        except Exception as exc:  # noqa: BLE001
            actions.append(f"DMARC publish failed: {exc}")

    return actions


def configure_mail_security(
    domain_names: list[str],
    *,
    spf: bool,
    dkim: bool,
    dmarc: bool,
    dmarc_policy: str = "quarantine",
) -> list[dict[str, str]]:
    """Preserve valid public policies and configure missing records locally."""
    features = load_features()
    hostname = str(features.get("hostname") or "")
    public_ip = str(features.get("public_ip") or "")
    if dmarc_policy not in {"none", "quarantine", "reject"}:
        raise ValueError("DMARC policy must be none, quarantine, or reject")
    audit = {row["domain"]: row for row in mail_security_audit(domain_names)}
    actions: list[dict[str, str]] = []

    from . import dns as dns_service

    for domain in sorted(set(domain_names)):
        row = audit[domain]
        local_zone = bool(features.get("dns") and dns_service.zone_exists(domain))

        if row["mx"]["valid"]:
            actions.append({"domain": domain, "kind": "MX", "result": "valid; kept"})
        elif local_zone:
            dns_service.ensure_mx_record(domain, hostname)
            actions.append(
                {
                    "domain": domain,
                    "kind": "MX",
                    "result": "published",
                    "record": f"{domain} MX 10 {hostname}.",
                }
            )
        else:
            actions.append(
                {
                    "domain": domain,
                    "kind": "MX",
                    "result": "missing; external DNS must be updated",
                    "record": f"{domain} MX 10 {hostname}.",
                }
            )

        if spf:
            if row["spf"]["valid"]:
                actions.append({"domain": domain, "kind": "SPF", "result": "valid; kept"})
            elif local_zone:
                value = f"v=spf1 mx a:{hostname} ip4:{public_ip} ~all"
                dns_service.upsert_txt_record(domain, domain, value, "v=spf1")
                actions.append(
                    {
                        "domain": domain,
                        "kind": "SPF",
                        "result": "published",
                        "record": f'{domain} TXT "{value}"',
                    }
                )
            else:
                value = f"v=spf1 mx a:{hostname} ip4:{public_ip} ~all"
                actions.append(
                    {
                        "domain": domain,
                        "kind": "SPF",
                        "result": "missing; external DNS must be updated",
                        "record": f'{domain} TXT "{value}"',
                    }
                )

        if dmarc:
            policy_rank = {"none": 0, "quarantine": 1, "reject": 2}
            current_policy = str(row["dmarc"].get("policy") or "")
            current_pct = int(row["dmarc"].get("pct") or 100)
            meets_policy = (
                row["dmarc"]["valid"]
                and policy_rank.get(current_policy, -1)
                >= policy_rank[dmarc_policy]
                and (dmarc_policy == "none" or current_pct == 100)
            )
            if meets_policy:
                actions.append({"domain": domain, "kind": "DMARC", "result": "valid; kept"})
            elif local_zone:
                value = (
                    f"v=DMARC1; p={dmarc_policy}; pct=100; "
                    f"rua=mailto:dmarc@{domain}"
                )
                dns_service.upsert_txt_record(
                    domain, f"_dmarc.{domain}", value, "v=dmarc1"
                )
                actions.append(
                    {
                        "domain": domain,
                        "kind": "DMARC",
                        "result": "published",
                        "record": f'_dmarc.{domain} TXT "{value}"',
                    }
                )
            else:
                value = (
                    f"v=DMARC1; p={dmarc_policy}; pct=100; "
                    f"rua=mailto:dmarc@{domain}"
                )
                actions.append(
                    {
                        "domain": domain,
                        "kind": "DMARC",
                        "result": "missing; external DNS must be updated",
                        "record": f'_dmarc.{domain} TXT "{value}"',
                    }
                )

        if dkim:
            if row["dkim"]["valid"]:
                actions.append({"domain": domain, "kind": "DKIM", "result": "valid; kept"})
            else:
                key_text = enable_dkim(domain)
                value = _dkim_value(key_text)
                if value and local_zone:
                    dns_service.upsert_txt_record(
                        domain,
                        f"mail._domainkey.{domain}",
                        value,
                        "v=dkim1",
                    )
                    actions.append(
                        {
                            "domain": domain,
                            "kind": "DKIM",
                            "result": "generated and published",
                            "record": f'mail._domainkey.{domain} TXT "{value}"',
                        }
                    )
                elif value:
                    actions.append(
                        {
                            "domain": domain,
                            "kind": "DKIM",
                            "result": "generated; external DNS must be updated",
                            "record": f'mail._domainkey.{domain} TXT "{value}"',
                        }
                    )
                else:
                    actions.append(
                        {"domain": domain, "kind": "DKIM", "result": "generation requested; public key not found"}
                    )
    return actions


def list_mailboxes() -> list[str]:
    if not load_features().get("mail"):
        return []
    accounts = mail_config_dir() / "postfix-accounts.cf"
    if not accounts.exists():
        # inside volume path used by docker-mailserver
        alt = Path("/var/lib/mrmpanel/mail/config/postfix-accounts.cf")
        accounts = alt if alt.exists() else accounts
    if not accounts.exists():
        return []
    lines = []
    for line in accounts.read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            lines.append(line.split("|")[0])
    return lines


def _smarthost_secret_path() -> Path:
    return get_settings().data_dir / "secrets" / "mail_smarthost.json"


def _smarthost_env_path() -> Path:
    return get_settings().data_dir / "mail" / "smarthost.env"


def load_smarthost() -> dict[str, Any]:
    """Return smarthost settings (password blanked unless include_secret)."""
    features = load_features()
    secret: dict[str, Any] = {}
    path = _smarthost_secret_path()
    if path.exists():
        try:
            secret = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            secret = {}
    return {
        "enabled": bool(features.get("mail_smarthost_enabled")),
        "host": str(features.get("mail_smarthost_host") or secret.get("host") or "").strip(),
        "port": str(features.get("mail_smarthost_port") or secret.get("port") or "587").strip(),
        "username": str(features.get("mail_smarthost_user") or secret.get("username") or "").strip(),
        "password_set": bool(secret.get("password")),
        "tls": bool(features.get("mail_smarthost_tls", True)),
    }


def save_smarthost(
    *,
    enabled: bool,
    host: str,
    port: str,
    username: str,
    password: str,
    tls: bool = True,
    apply: bool = True,
) -> dict[str, Any]:
    """Persist SMTP smarthost and push config into docker-mailserver."""
    from . import runtime

    host = host.strip()
    port = (port or "587").strip()
    username = username.strip()
    password = password.strip()
    if enabled and not host:
        raise ValueError("Smarthost host is required when enabled")
    try:
        port_n = int(port)
        if port_n < 1 or port_n > 65535:
            raise ValueError
    except ValueError as exc:
        raise ValueError("Invalid smarthost port") from exc

    features = load_features()
    features["mail_smarthost_enabled"] = bool(enabled)
    features["mail_smarthost_host"] = host
    features["mail_smarthost_port"] = str(port_n)
    features["mail_smarthost_user"] = username
    features["mail_smarthost_tls"] = bool(tls)
    from ..config import save_features

    save_features(features)

    secret_path = _smarthost_secret_path()
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    existing: dict[str, Any] = {}
    if secret_path.exists():
        try:
            existing = json.loads(secret_path.read_text())
        except (OSError, json.JSONDecodeError):
            existing = {}
    if password:
        existing["password"] = password
    elif not enabled:
        existing.pop("password", None)
    existing.update({"host": host, "port": str(port_n), "username": username, "tls": bool(tls)})
    secret_path.write_text(json.dumps(existing, indent=2) + "\n")
    secret_path.chmod(0o600)

    _write_smarthost_dms_files(enabled=enabled, host=host, port=str(port_n), username=username, password=existing.get("password") or "", tls=tls)
    result = {"ok": True, "enabled": enabled, "host": host, "port": str(port_n)}
    if apply and load_features().get("mail"):
        # Recreate mail so env_file / relay maps are picked up
        try:
            runtime.control_mail("restart")
        except Exception as exc:  # noqa: BLE001
            result["restart_error"] = str(exc)
    return result


def _write_smarthost_dms_files(
    *,
    enabled: bool,
    host: str,
    port: str,
    username: str,
    password: str,
    tls: bool,
) -> None:
    cfg = mail_config_dir()
    env_path = _smarthost_env_path()
    env_path.parent.mkdir(parents=True, exist_ok=True)
    sasl = cfg / "postfix-sasl-password.cf"
    relay = cfg / "postfix-relaymap.cf"

    if not enabled or not host:
        env_path.write_text("# smarthost disabled\n")
        for path in (sasl, relay):
            if path.exists():
                path.write_text("")
        return

    bracket = f"[{host}]:{port}"
    lines = [
        f"DEFAULT_RELAY_HOST={bracket}",
        f"RELAY_HOST={host}",
        f"RELAY_PORT={port}",
    ]
    if username:
        lines.append(f"RELAY_USER={username}")
    if password:
        lines.append(f"RELAY_PASSWORD={password}")
    if tls:
        lines.append("RELAY_HOST_TLS=yes")
    env_path.write_text("\n".join(lines) + "\n")
    env_path.chmod(0o600)

    if username and password:
        sasl.write_text(f"{bracket} {username}:{password}\n")
        sasl.chmod(0o600)
    else:
        sasl.write_text("")
    # Catch-all relay map so all outbound mail uses the smarthost
    relay.write_text(f"* {bracket}\n")

