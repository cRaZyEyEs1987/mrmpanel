import pytest

from app.services import dns_cluster as c

OLD = {"ns1_hostname": "ns1.a.com", "ns2_hostname": "ns2.a.com", "public_ip": "203.0.113.1"}


def test_only_values_matching_the_old_setting_change():
    new = {**OLD, "ns1_hostname": "ns1.b.com", "public_ip": "203.0.113.2"}
    names, ips = c._replacements(OLD, new)
    assert c._new_content("NS", "ns1.a.com.", names, ips) == "ns1.b.com."
    assert c._new_content("NS", "ns2.a.com.", names, ips) == "ns2.a.com."
    assert c._new_content("NS", "ns.elsewhere.net.", names, ips) == "ns.elsewhere.net."
    assert c._new_content("A", "203.0.113.1", names, ips) == "203.0.113.2"
    assert c._new_content("A", "198.51.100.7", names, ips) == "198.51.100.7"
    assert c._new_content("SOA", "ns1.a.com. host.x. 1 2 3 4 5", names, ips).startswith("ns1.b.com. host.x.")
    assert (
        c._new_content("TXT", '"v=spf1 mx ip4:203.0.113.1 ip4:203.0.113.10 ~all"', names, ips)
        == '"v=spf1 mx ip4:203.0.113.2 ip4:203.0.113.10 ~all"'
    )
    assert c._new_content("TXT", '"ip is 203.0.113.1"', names, ips) == '"ip is 203.0.113.1"'


def test_bad_nameserver_input_is_rejected(monkeypatch):
    monkeypatch.setattr(c, "load_features", lambda: dict(OLD))
    with pytest.raises(ValueError):
        c.proposed_features(ns1_hostname="ns1", ns2_hostname="ns2.a.com", ns1_ip="1.2.3.4", ns2_ip="1.2.3.4")
    with pytest.raises(ValueError):
        c.proposed_features(ns1_hostname="ns1.a.com", ns2_hostname="ns2.a.com", ns1_ip="x", ns2_ip="1.2.3.4")


def test_only_listed_servers_may_copy_a_zone():
    sent = []

    class Client:
        def delete(self, path):
            sent.append(("delete", path))

        def post(self, path, json):
            sent.append((json["kind"], json["metadata"]))
            return type("R", (), {"raise_for_status": lambda self: None})()

    c._allow(Client(), "/z", ["203.0.113.9"])
    assert ("ALLOW-AXFR-FROM", ["203.0.113.9"]) in sent
    sent.clear()
    c._allow(Client(), "/z", [])
    assert [kind for kind, _ in sent] == ["delete", "delete"]
