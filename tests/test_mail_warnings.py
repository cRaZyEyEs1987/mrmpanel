"""Mail reminders only mention records that are really missing."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "panel"))


def _audit(ok):
    def audit(domains):
        return [{"domain": d, "mx": {"valid": ok}, "spf": {"valid": ok}, "dkim": {"valid": ok},
                 "dmarc": {"valid": ok}} for d in domains]
    return audit


def _keys(monkeypatch, tmp_path, ok):
    from app.services import mail

    monkeypatch.setattr(mail, "load_features", lambda: {"mail": True, "public_ip": "192.0.2.1"})
    monkeypatch.setattr(mail, "load_dismissed", lambda username: {})
    monkeypatch.setattr(mail, "mail_config_dir", lambda: tmp_path)
    monkeypatch.setattr(mail, "mail_security_audit", _audit(ok))
    monkeypatch.setattr(mail, "_points_here", lambda domain, ip: ok)
    return {w["key"] for w in mail.user_domain_warnings("bob", ["example.com"])["warnings"]}


def test_no_reminders_when_dns_is_correct(monkeypatch, tmp_path):
    assert _keys(monkeypatch, tmp_path, True) == {"example.com:dkim"}  # no DKIM key on disk here


def test_reminders_when_records_are_missing(monkeypatch, tmp_path):
    assert _keys(monkeypatch, tmp_path, False) == {
        "example.com:a", "example.com:spf", "example.com:dmarc", "example.com:dkim"}
