"""Warnings the operator should not have to go looking for: failed backups,
certificates about to expire and full disks."""

from __future__ import annotations

import json
import shutil
import socket
import ssl
import subprocess
import time
from datetime import UTC, datetime

from ..config import get_settings, load_features

DISK_PERCENT = 90
CERT_DAYS = 14


def _state_path():
    return get_settings().data_dir / "alerts.json"


def disk_alerts() -> list[str]:
    out = []
    seen: set[int] = set()
    settings = get_settings()
    for path in ("/", str(settings.home_root), str(settings.data_dir)):
        try:
            usage = shutil.disk_usage(path)
        except OSError:
            continue
        if usage.total in seen:
            continue
        seen.add(usage.total)
        percent = round(usage.used * 100 / usage.total)
        if percent >= DISK_PERCENT:
            out.append(f"Disk holding {path} is {percent}% full")
    return out


def backup_alerts(max_age: int = 86400) -> list[str]:
    from .site_backups import list_backup_jobs

    out = []
    for job in list_backup_jobs():
        if job.get("status") != "failed":
            continue
        try:
            when = datetime.strptime(str(job.get("finished")), "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
        if time.time() - when.replace(tzinfo=UTC).timestamp() <= max_age:
            out.append(f"Backup failed for {job.get('username')}: {job.get('message')}")
    for unit in ("mrmpanel-backup.service",):
        try:
            r = subprocess.run(
                ["systemctl", "is-failed", "--quiet", unit], capture_output=True, timeout=10
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if r.returncode == 0:
            out.append("The nightly server backup failed (see journalctl -u mrmpanel-backup)")
    return out


def certificate_days(hostname: str) -> int | None:
    """Days left on the certificate Traefik serves for hostname. None if it
    has no publicly trusted certificate at all (nothing to expire)."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection(("127.0.0.1", 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                not_after = tls.getpeercert()["notAfter"]
    except ssl.SSLCertVerificationError as exc:
        return 0 if "expired" in str(exc) else None
    except (OSError, KeyError):
        return None
    return int((ssl.cert_time_to_seconds(not_after) - time.time()) // 86400)


def certificate_alerts() -> list[str]:
    from .adminer import routed_hostnames

    out = []
    for hostname in routed_hostnames():
        days = certificate_days(hostname)
        if days is not None and days < CERT_DAYS:
            out.append(f"Certificate for {hostname} expires in {days} day(s)")
    return out


def check() -> list[str]:
    found: list[str] = []
    for source in (disk_alerts, backup_alerts, certificate_alerts):
        try:
            found += source()
        except Exception as exc:  # noqa: BLE001 - one broken check must not hide the rest
            found.append(f"Alert check {source.__name__} failed: {exc}")
    return found


def current() -> list[str]:
    """The result of the last scheduled check, for the dashboard."""
    try:
        return list(json.loads(_state_path().read_text()).get("alerts") or [])
    except (OSError, ValueError):
        return []


def _send_mail(recipient: str, alerts: list[str]) -> bool:
    hostname = load_features().get("hostname") or "localhost"
    message = (
        f"From: mrmpanel@{hostname}\nTo: {recipient}\n"
        f"Subject: mrmpanel alerts on {hostname}\n\n" + "\n".join(alerts) + "\n"
    )
    r = subprocess.run(
        ["docker", "exec", "-i", "mrmpanel-mail", "sendmail", "-t"],
        input=message,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return r.returncode == 0


def run() -> list[str]:
    previous = current()
    alerts = check()
    _state_path().write_text(json.dumps({"checked_at": time.time(), "alerts": alerts}))
    features = load_features()
    recipient = str(features.get("alert_email") or features.get("acme_email") or "")
    if alerts and alerts != previous:
        for line in alerts:
            print(f"ALERT: {line}")
        if features.get("mail") and "@" in recipient and "\n" not in recipient:
            if not _send_mail(recipient, alerts):
                print("Could not send the alert email")
    return alerts


if __name__ == "__main__":
    run()
