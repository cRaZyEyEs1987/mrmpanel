"""Mail aliases and DNS records from a Virtualmin server."""

from __future__ import annotations

import ipaddress
import re

import dns.rdatatype
import dns.zone

from ..config import load_features

_COPY_TYPES = {"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA"}
def replace_ips(text: str, old_ips: set[str], new_ip: str) -> str:
    if not new_ip:
        return text
    for old in old_ips - {new_ip}:
        if ":" in old:  # our address is IPv4; IPv6 is reported, never swapped
            continue
        text = re.sub(rf"(?<![\d.]){re.escape(old)}(?![\d.])", new_ip, text)
    return text


def clean_ips(values: list[str]) -> set[str]:
    out = set()
    for value in values:
        try:
            out.add(str(ipaddress.ip_address(value.strip())))
        except ValueError:
            continue
    return out


# --- mail aliases ---

def parse_aliases(text: str, users: list[dict[str, str]]) -> list[tuple[str, list[str]]]:
    by_name = {u["name"]: u["address"] for u in users if u.get("name")}
    out = []
    for line in text.splitlines():
        source, sep, targets = line.partition(":")
        if not sep or not source.strip():
            continue
        recipients = [t.strip().strip('"') for t in targets.split(",") if t.strip()]
        out.append((source.strip().lower(), [by_name.get(r, r) for r in recipients]))
    return out


def import_aliases(
    aliases: list[tuple[str, list[str]]], domain: str, mailboxes: list[str], report: list[str]
) -> None:
    from . import mail

    done = 0
    for source, recipients in aliases:
        if not source.endswith(f"@{domain}") or source.startswith("@"):
            report.append(f"ACTION: catch-all or unusual alias {source} was not imported")
            continue
        if source in mailboxes and source not in recipients:
            report.append(f"ACTION: forwarding for mailbox {source} was not imported")
            continue
        added = 0
        for recipient in recipients:
            if recipient == source:
                continue
            try:
                mail.add_alias(source, recipient)
                added += 1
            except (ValueError, RuntimeError) as exc:
                report.append(f"ACTION: alias {source} → {recipient[:80]} was not imported: {exc}")
        done += bool(added)
    if done:
        report.append(f"Mail aliases: {done} imported")


# --- DNS ---

def parse_zone(text: str, domain: str) -> dict[tuple[str, str], list[str]]:
    zone = dns.zone.from_text(text, origin=f"{domain}.", relativize=False, check_origin=False)
    records: dict[tuple[str, str], list[str]] = {}
    for name, rdataset in zone.iterate_rdatasets():
        rtype = dns.rdatatype.to_text(rdataset.rdtype)
        fqdn = name.to_text().rstrip(".").lower()
        records[(fqdn, rtype)] = [r.to_text() for r in rdataset]
    return records


def plan_dns(
    records: dict[tuple[str, str], list[str]], domain: str, *,
    old_ips: set[str], new_ip: str, mail_here: bool,
) -> tuple[dict[tuple[str, str], list[str]], list[str]]:
    """Which old records to publish here, with old addresses swapped for ours."""
    plan: dict[tuple[str, str], list[str]] = {}
    notes: list[str] = []
    for (name, rtype), values in sorted(records.items()):
        if name != domain and not name.endswith(f".{domain}"):
            continue
        if rtype == "SOA" or (rtype == "NS" and name == domain):
            continue
        if "_domainkey" in name:
            notes.append(f"DKIM record {name} not copied: this server signs with its own key")
            continue
        if rtype not in _COPY_TYPES:
            notes.append(f"ACTION: {rtype} record {name} was not copied")
            continue
        if rtype == "AAAA":
            kept = [v for v in values if str(ipaddress.ip_address(v)) not in old_ips]
            if len(kept) < len(values):
                notes.append(f"ACTION: add this server's IPv6 address for {name} if you use IPv6")
            values = kept
        elif rtype in {"A", "TXT"}:
            values = [replace_ips(v, old_ips, new_ip) for v in values]
        elif rtype == "MX" and name == domain and mail_here and all(
            v.split()[-1].rstrip(".").lower().endswith(domain) for v in values
        ):
            continue  # the old server handled mail itself; this one does now
        if values:
            plan[(name, rtype)] = list(dict.fromkeys(values))
    return plan, notes


def import_dns(zone_text: str, domain: str, old_ips: set[str], report: list[str]) -> None:
    from . import dns as panel_dns

    features = load_features()
    new_ip = features.get("public_ip") or features.get("ns1_ip") or ""
    try:
        records = parse_zone(zone_text, domain)
    except Exception as exc:  # noqa: BLE001
        report.append(f"ACTION: DNS records could not be read: {exc}")
        return
    plan, notes = plan_dns(
        records, domain, old_ips=old_ips, new_ip=new_ip, mail_here=bool(features.get("mail"))
    )
    report.extend(notes)
    if not panel_dns.dns_enabled(features):
        for (name, rtype), values in list(plan.items())[:40]:
            for value in values:
                report.append(f"ACTION: add at your DNS provider: {name} {rtype} {value}")
        return
    base = features.get("ns_base_domain") or ""
    protected = {features.get(k) for k in ("ns1_hostname", "ns2_hostname", "hostname")}
    protected |= {x.get("host") for x in features.get("extra_nameservers") or []}
    copied = 0
    for (name, rtype), values in plan.items():
        if domain == base and name in protected:
            continue
        try:
            if rtype == "TXT" and name == domain:
                current, _ttl = panel_dns._rrset_contents(domain, name, "TXT")
                has_spf = any("v=spf1" in v for v in values)
                values = values + [
                    v for v in current if v not in values and not (has_spf and "v=spf1" in v)
                ]
            changes = [panel_dns._rrset(name, rtype, values)]
            clashes = ("A", "AAAA") if rtype == "CNAME" else ("CNAME",)
            for other in clashes:
                if rtype in {"A", "AAAA", "CNAME"} and panel_dns._rrset_contents(domain, name, other)[0]:
                    changes.insert(0, panel_dns._rrset(name, other, [], changetype="DELETE"))
            panel_dns.create_or_replace_zone(domain, changes)
            copied += 1
        except Exception as exc:  # noqa: BLE001 — one record must not stop the rest
            report.append(f"ACTION: DNS record {name} {rtype} was not copied: {str(exc)[:120]}")
    report.append(f"DNS: {copied} record sets copied, old addresses changed to {new_ip}")
