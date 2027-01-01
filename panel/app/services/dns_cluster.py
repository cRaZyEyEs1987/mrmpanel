"""Secondary DNS servers, and changing nameservers or the server IP everywhere.

Secondaries follow this server through a PowerDNS catalog zone: new and deleted
domains appear and disappear there by themselves. Zone transfers are allowed
only from the secondaries' IP addresses.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import get_settings, load_features, save_features
from . import dns

CATALOG = "catalog.mrmpanel"
MAX_NAMESERVERS = 8


def secondaries() -> list[str]:
    return list(load_features().get("dns_secondaries") or [])


def _zone_names(client) -> list[str]:
    listed = client.get("/servers/localhost/zones")
    listed.raise_for_status()
    return sorted(z["name"].rstrip(".") for z in listed.json())


def _allow(client, path: str, ips: list[str]) -> None:
    """Let exactly these servers copy the zone, and tell them when it changes."""
    for kind in ("ALLOW-AXFR-FROM", "ALSO-NOTIFY"):
        client.delete(f"{path}/metadata/{kind}")
        if ips:
            client.post(
                f"{path}/metadata", json={"kind": kind, "metadata": ips}
            ).raise_for_status()


def sync_zone(client, zone: str, ips: list[str]) -> None:
    """Publish one zone to the secondaries, or withdraw it when there are none."""
    path = f"/servers/localhost/zones/{zone}."
    settings: dict[str, Any] = {
        "kind": "Master" if ips else "Native",
        "catalog": f"{CATALOG}." if ips else "",
    }
    client.put(path, json=settings).raise_for_status()
    _allow(client, path, ips)


def sync_all() -> None:
    ips = secondaries()
    with dns._client() as client:
        zones = _zone_names(client)
        if ips and CATALOG not in zones:
            client.post(
                "/servers/localhost/zones",
                json={"name": f"{CATALOG}.", "kind": "Producer", "nameservers": []},
            ).raise_for_status()
            zones.append(CATALOG)
        for zone in zones:
            if zone != CATALOG:
                sync_zone(client, zone, ips)
        if CATALOG in zones:
            _allow(client, f"/servers/localhost/zones/{CATALOG}.", ips)


def sync_new_zone(zone: str) -> None:
    ips = secondaries()
    if ips and zone.rstrip(".") != CATALOG:
        with dns._client() as client:
            sync_zone(client, zone.rstrip("."), ips)


def _valid_ip(ip: str) -> str:
    ip = (ip or "").strip()
    if not dns.IPV4_RE.match(ip):
        raise ValueError(f"Invalid IP address: {ip or '—'}")
    return ip


def add_secondary(ip: str) -> None:
    ip = _valid_ip(ip)
    features = load_features()
    if ip == features.get("public_ip"):
        raise ValueError("That is this server. A secondary needs a different server.")
    features["dns_secondaries"] = sorted({*secondaries(), ip})
    save_features(features)
    sync_all()


def remove_secondary(ip: str) -> None:
    features = load_features()
    features["dns_secondaries"] = [x for x in secondaries() if x != ip]
    save_features(features)
    sync_all()


def _serial(zone: str, server: str) -> str | None:
    """SOA serial a server answers with authority, or None."""
    result = dns._dig("SOA", zone, server=server, norecurse=True)
    if not result.get("aa"):
        return None
    for line in result.get("answers") or []:
        parts = line.split()
        if "SOA" in parts and len(parts) >= parts.index("SOA") + 4:
            return parts[parts.index("SOA") + 3]
    return None


def secondary_status(ip: str) -> dict[str, Any]:
    local = load_features().get("public_ip") or "127.0.0.1"
    with dns._client() as client:
        zones = [z for z in _zone_names(client) if z != CATALOG]
    behind = [z for z in zones if _serial(z, ip) != _serial(z, local)]
    return {"ip": ip, "total": len(zones), "in_step": len(zones) - len(behind), "behind": behind}


# --- changing nameservers / server IP across every zone ---


def _replacements(old: dict[str, Any], new: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    names = {}
    for key in ("ns1_hostname", "ns2_hostname"):
        before, after = old.get(key) or "", new.get(key) or ""
        if before and after and before != after:
            names[f"{before}."] = f"{after}."
    ips = {}
    before, after = old.get("public_ip") or "", new.get("public_ip") or ""
    if before and after and before != after:
        ips[before] = after
    return names, ips


def _new_content(rtype: str, content: str, names: dict[str, str], ips: dict[str, str]) -> str:
    """The record as it should read, changing only values that match the old setting."""
    if rtype == "NS":
        return names.get(content.lower(), content)
    if rtype == "SOA":
        parts = content.split()
        if parts:
            parts[0] = names.get(parts[0].lower(), parts[0])
        return " ".join(parts)
    if rtype == "A":
        return ips.get(content, content)
    if rtype == "TXT" and content.startswith('"v=spf1'):
        words = content.strip('"').split()
        for old, new in ips.items():
            words = [f"ip4:{new}" if w == f"ip4:{old}" else w for w in words]
        return f'"{" ".join(words)}"'
    return content


def plan_changes(old: dict[str, Any], new: dict[str, Any]) -> list[dict[str, Any]]:
    """Every record set that has to change, across all zones."""
    names, ips = _replacements(old, new)
    old_ns = [f"{h}." for h, _ip in dns.nameservers(old)]
    new_ns = [f"{h}." for h, _ip in dns.nameservers(new)]
    base = (new.get("ns_base_domain") or "").rstrip(".")
    glue = {h: ip for h, ip in dns.nameservers(new) if base and ip and h.endswith(f".{base}")}
    glue_changed = dns.nameservers(old) != dns.nameservers(new)
    if not names and not ips and not glue_changed:
        return []
    changes = []
    with dns._client() as client:
        for zone in _zone_names(client):
            if zone == CATALOG:
                continue
            data = client.get(f"/servers/localhost/zones/{zone}.")
            data.raise_for_status()
            missing = dict(glue) if zone == base and glue_changed else {}
            for rrset in data.json().get("rrsets", []):
                name, rtype = rrset["name"].rstrip("."), rrset["type"]
                before = [r["content"] for r in rrset.get("records") or []]
                lower = [c.lower() for c in before]
                if rtype == "A" and name in missing:
                    after = [missing.pop(name)]
                elif rtype == "NS" and old_ns != new_ns and set(old_ns) <= set(lower):
                    # The panel's own delegation: swap in the new set, keep any others.
                    after = new_ns + [c for c in before if c.lower() not in {*old_ns, *new_ns}]
                    if set(after) == set(before):
                        continue
                else:
                    after = list(dict.fromkeys(_new_content(rtype, c, names, ips) for c in before))
                if after != before:
                    changes.append({
                        "zone": zone, "name": name, "type": rtype,
                        "ttl": rrset.get("ttl", 3600), "old": before, "new": after,
                    })
            changes += [
                {"zone": zone, "name": host, "type": "A", "ttl": 3600, "old": [], "new": [ip]}
                for host, ip in missing.items()
            ]
    return changes


def backup_zones() -> Path:
    folder = Path(get_settings().data_dir) / "dns-backups"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = folder / f"zones-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}.json"
    with dns._client() as client:
        zones = []
        for zone in _zone_names(client):
            data = client.get(f"/servers/localhost/zones/{zone}.")
            data.raise_for_status()
            zones.append(data.json())
    target.write_text(json.dumps(zones, indent=1))
    target.chmod(0o600)
    return target


def apply_changes(new: dict[str, Any]) -> tuple[int, Path]:
    """Save the new settings and rewrite the matching records. Old glue names stay."""
    old = load_features()
    changes = plan_changes(old, new)
    backup = backup_zones()
    save_features(new)
    # New nameserver names must resolve before any zone points at them.
    base = new.get("ns_base_domain") or ""
    if base and not dns.zone_exists(base):
        dns.ensure_server_zone(new)
    for host, ip in dns.nameservers(new):
        if base and ip and host.endswith(f".{base}"):
            dns.create_or_replace_zone(base, [dns._rrset(host, "A", [ip])])
    by_zone: dict[str, list[dict[str, Any]]] = {}
    for change in changes:
        by_zone.setdefault(change["zone"], []).append(
            dns._rrset(change["name"], change["type"], change["new"], ttl=change["ttl"])
        )
    for zone, rrsets in by_zone.items():
        dns.create_or_replace_zone(zone, rrsets)
    sync_all()
    return len(changes), backup


def _valid_host(value: str) -> str:
    host = (value or "").strip().rstrip(".").lower()
    if not dns.HOSTNAME_RE.match(host):
        raise ValueError(f"Invalid nameserver name: {host or '—'}")
    return host


def proposed_features(
    *, ns1_hostname: str, ns2_hostname: str, ns1_ip: str, ns2_ip: str, public_ip: str | None = None,
    extra: list[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """The settings as they would be after saving. Raises ValueError on bad input."""
    new = dict(load_features())
    for key, value in (("ns1_hostname", ns1_hostname), ("ns2_hostname", ns2_hostname)):
        new[key] = _valid_host(value)
    new["ns1_ip"], new["ns2_ip"] = _valid_ip(ns1_ip), _valid_ip(ns2_ip)
    if extra is not None:
        # A row left completely empty removes that nameserver.
        new["extra_nameservers"] = [
            {"host": _valid_host(host), "ip": _valid_ip(ip)}
            for host, ip in extra
            if host.strip() or ip.strip()
        ]
    hosts = [h for h, _ip in dns.nameservers(new)]
    if len(set(hosts)) != len(hosts):
        raise ValueError("Each nameserver needs its own name")
    if len(hosts) > MAX_NAMESERVERS:
        raise ValueError(f"At most {MAX_NAMESERVERS} nameservers")
    if public_ip is not None:
        new["public_ip"] = _valid_ip(public_ip)
    base = dns.parent_domain(new["ns1_hostname"])
    if base and not dns.is_public_suffix(base):
        new["ns_base_domain"] = base
    return new


def move_server_features(new_ip: str) -> dict[str, Any]:
    """Settings after this server changes its public IP."""
    new = dict(load_features())
    old_ip, new_ip = new.get("public_ip"), _valid_ip(new_ip)
    new["public_ip"] = new_ip
    for key in ("ns1_ip", "ns2_ip"):
        if new.get(key) == old_ip:
            new[key] = new_ip
    new["extra_nameservers"] = [
        {**x, "ip": new_ip if x.get("ip") == old_ip else x.get("ip")}
        for x in new.get("extra_nameservers") or []
    ]
    return new


def unanswered_nameservers(new: dict[str, Any]) -> list[str]:
    """Nameserver IPs on other machines that do not serve this zone yet."""
    base = load_features().get("ns_base_domain") or ""
    ips = {ip for _host, ip in dns.nameservers(new)} - {new.get("public_ip"), None, ""}
    return sorted(ip for ip in ips if not base or _serial(base, ip) is None)
