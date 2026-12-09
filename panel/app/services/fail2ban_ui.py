"""Fail2ban ban status and unban operations."""

from __future__ import annotations

import re
import subprocess
from typing import Any


def get_fail2ban_status() -> dict[str, Any]:
    """Get Fail2ban jail and ban status."""
    try:
        result = subprocess.run(
            ["sudo", "fail2ban-client", "status"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            return {"ok": False, "error": "Fail2ban not running", "jails": []}

        output = result.stdout or ""
        jails = []

        # Parse: Status
        # |- Number of jail:  3
        # `- Jail list:   sshd, recidivism, ssmtp
        jail_match = re.search(r"Jail list:\s+(.+)", output)
        if jail_match:
            jail_names = [j.strip() for j in jail_match.group(1).split(",")]
            for jail_name in jail_names:
                jail_data = _get_jail_status(jail_name)
                if jail_data:
                    jails.append(jail_data)

        return {
            "ok": True,
            "jails": jails,
            "running": True,
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "Fail2ban status check timed out", "jails": []}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)[-500:], "jails": []}


def _get_jail_status(jail_name: str) -> dict[str, Any] | None:
    """Get status of a single Fail2ban jail."""
    try:
        result = subprocess.run(
            ["sudo", "fail2ban-client", "status", jail_name],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            return None

        output = result.stdout or ""
        bans = []

        # Parse output like:
        # Status for the jail: sshd
        # |- Filter
        # |  |- Currently failed: 2
        # |  |- Total failed: 42
        # |  `- File list: /var/log/auth.log
        # `- Actions
        #    |- Currently banned: 3
        #    |- Total banned: 15
        #    `- Banned IP list: 1.2.3.4 5.6.7.8 9.10.11.12

        failed_match = re.search(r"Currently failed:\s+(\d+)", output)
        currently_failed = int(failed_match.group(1)) if failed_match else 0

        total_failed_match = re.search(r"Total failed:\s+(\d+)", output)
        total_failed = int(total_failed_match.group(1)) if total_failed_match else 0

        banned_match = re.search(r"Currently banned:\s+(\d+)", output)
        currently_banned = int(banned_match.group(1)) if banned_match else 0

        total_banned_match = re.search(r"Total banned:\s+(\d+)", output)
        total_banned = int(total_banned_match.group(1)) if total_banned_match else 0

        ip_list_match = re.search(r"Banned IP list:\s+(.+)", output)
        if ip_list_match:
            ip_str = ip_list_match.group(1).strip()
            bans = [ip.strip() for ip in ip_str.split() if ip.strip()]

        return {
            "jail": jail_name,
            "currently_failed": currently_failed,
            "total_failed": total_failed,
            "currently_banned": currently_banned,
            "total_banned": total_banned,
            "banned_ips": bans,
        }
    except Exception:  # noqa: BLE001
        return None


def unban_ip(jail_name: str, ip_address: str) -> dict[str, Any]:
    """Unban an IP from a Fail2ban jail."""
    if not jail_name or not ip_address:
        raise ValueError("Jail and IP address required")

    # Basic validation: ensure it looks like an IP
    ip_parts = ip_address.split(".")
    if len(ip_parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in ip_parts):
        raise ValueError("Invalid IP address format")

    try:
        result = subprocess.run(
            ["sudo", "fail2ban-client", "set", jail_name, "unbanip", ip_address],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            error = (result.stderr or result.stdout or "Unban failed").strip()
            return {"ok": False, "error": error}
        return {
            "ok": True,
            "jail": jail_name,
            "ip": ip_address,
            "message": f"Unbanned {ip_address} from {jail_name}",
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "Unban operation timed out"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)[-500:]}
