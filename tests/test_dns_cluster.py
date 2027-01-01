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


BASE = {
    "ns_base_domain": "a.com", "public_ip": "203.0.113.1",
    "ns1_hostname": "ns1.a.com", "ns2_hostname": "ns2.a.com",
    "ns1_ip": "203.0.113.1", "ns2_ip": "203.0.113.1",
}


def _zones(monkeypatch, zones):
    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, path):
            if path.endswith("/zones"):
                data = [{"name": f"{z}."} for z in zones]
            else:
                data = {"rrsets": zones[path.rsplit("/", 1)[1].rstrip(".")]}
            return type("R", (), {"raise_for_status": lambda self: None, "json": lambda self: data})()

    monkeypatch.setattr(c.dns, "_client", Client)


def _rr(name, rtype, *values):
    return {"name": f"{name}.", "type": rtype, "records": [{"content": v} for v in values]}


def test_a_third_nameserver_is_added_everywhere_and_can_be_removed(monkeypatch):
    new = {**BASE, "extra_nameservers": [{"host": "ns3.a.com", "ip": "198.51.100.3"}]}
    two, three = ["ns1.a.com.", "ns2.a.com."], ["ns1.a.com.", "ns2.a.com.", "ns3.a.com."]
    _zones(monkeypatch, {
        "a.com": [_rr("a.com", "NS", *two)],
        "b.com": [_rr("b.com", "NS", *two), _rr("sub.b.com", "NS", "ns.elsewhere.net.")],
    })
    plan = {(x["name"], x["type"]): x["new"] for x in c.plan_changes(BASE, new)}
    assert plan[("b.com", "NS")] == three
    assert plan[("ns3.a.com", "A")] == ["198.51.100.3"]
    assert ("sub.b.com", "NS") not in plan

    _zones(monkeypatch, {"b.com": [_rr("b.com", "NS", *three)]})
    assert c.plan_changes(new, BASE)[0]["new"] == two


def test_a_changed_nameserver_ip_is_listed(monkeypatch):
    _zones(monkeypatch, {"a.com": [_rr("ns2.a.com", "A", "203.0.113.1")]})
    plan = c.plan_changes(BASE, {**BASE, "ns2_ip": "198.51.100.2"})
    assert [(x["name"], x["new"]) for x in plan if x["old"]] == [("ns2.a.com", ["198.51.100.2"])]


def test_extra_nameserver_input(monkeypatch):
    monkeypatch.setattr(c, "load_features", lambda: dict(BASE))
    args = {k: BASE[k] for k in ("ns1_hostname", "ns2_hostname", "ns1_ip", "ns2_ip")}
    assert c.proposed_features(**args, extra=[("", "")])["extra_nameservers"] == []
    with pytest.raises(ValueError):
        c.proposed_features(**args, extra=[("ns1.a.com", "198.51.100.3")])
    with pytest.raises(ValueError):
        c.proposed_features(**args, extra=[("ns3.a.com", "")])
