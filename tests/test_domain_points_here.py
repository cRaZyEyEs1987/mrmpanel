import subprocess

import pytest

from app.services import sites

IP = "203.0.113.5"


def _fake_dns(monkeypatch, answers):
    def run(cmd, **kwargs):
        args = tuple(a for a in cmd[4:] if a != "+norecurse")
        return subprocess.CompletedProcess(cmd, 0, stdout=answers.get(args, ""), stderr="")

    monkeypatch.setattr(sites.subprocess, "run", run)
    monkeypatch.setattr(sites, "load_features", lambda: {"public_ip": IP})


@pytest.mark.parametrize(
    ("answers", "expected"),
    [
        ({("A", "shop.example.com"): IP}, True),
        # resolver still remembers "no such name"; the zone's server has the record
        ({("NS", "example.com"): "ns1.example.com.", ("A", "shop.example.com", "@ns1.example.com."): IP}, True),
        ({("NS", "example.com"): "ns1.example.com.", ("A", "shop.example.com", "@ns1.example.com."): "198.51.100.9"}, False),
        ({}, False),
    ],
)
def test_domain_points_here(monkeypatch, answers, expected):
    _fake_dns(monkeypatch, answers)
    assert sites.domain_points_here("shop.example.com") is expected
