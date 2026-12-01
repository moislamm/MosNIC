"""NetBox IPAM lookup (1.11.0) — brief §12.1.

Stub-based verification: a fake HTTP server (an httpx.Client stub)
returns canned NetBox-shaped JSON and records every call, so the
tests assert the EXACT NetBox endpoints and parameters the brief
prescribes (§2) — including the silent-ignore gotcha: NetBox ignores
unrecognised params instead of erroring, and invalid filter values
return empty instead of erroring, so MosNIC validates input BEFORE
calling (malformed input must be a MosNIC 400 with NO NetBox call).

Live verification against a real NetBox is a separate, outstanding
step (needs the stack started, a token, and real data) — these tests
prove the behaviour against the stub only.
"""
import httpx
import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device


# --- canned NetBox-shaped rows ---------------------------------------------

def ip_row(addr, ip_id=10, dns=None, vrf=None, status="active",
           assigned=None):
    row = {
        "id": ip_id, "address": addr,
        "status": {"value": status, "label": status.capitalize()},
        "role": {"name": "Server"},
        "dns_name": dns or "", "tenant": {"name": "Home"},
        "vrf": vrf,
        "assigned_object": assigned,
        "description": "", "display_url": "http://netbox.example/ipam/ip-addresses/10/",
        "created": "2026-01-01T00:00:00Z",
        "last_updated": "2026-01-02T00:00:00Z",
    }
    return row


def prefix_row(prefix, prefix_id=5, utilization=None, mark_utilized=False,
               status="active", vrf=None):
    return {
        "id": prefix_id, "prefix": prefix,
        "status": {"value": status, "label": status.capitalize()},
        "scope": {"type": "dcim.site", "object": {"name": "Home"}},
        "vrf": vrf, "tenant": None, "role": None,
        "is_pool": False, "mark_utilized": mark_utilized,
        "utilization": utilization, "description": "",
        "display_url": f"http://netbox.example/ipam/prefixes/{prefix_id}/",
        "created": "2026-01-01T00:00:00Z",
        "last_updated": "2026-01-02T00:00:00Z",
    }


def range_row(start, end, range_id=7, size=None):
    return {
        "id": range_id, "start_address": start, "end_address": end,
        "size": size if size is not None else 71,
        "status": {"value": "active", "label": "Active"},
        "role": None, "tenant": None, "vrf": None,
        "description": "", "display_url": "http://netbox.example/ipam/ip-ranges/7/",
        "created": "2026-01-01T00:00:00Z",
        "last_updated": "2026-01-02T00:00:00Z",
    }


def agg_row(prefix, agg_id=3, utilization=None):
    return {
        "id": agg_id, "prefix": prefix,
        "rir": {"name": "ARIN"}, "tenant": None,
        "utilization": utilization, "description": "",
        "display_url": f"http://netbox.example/ipam/aggregates/{agg_id}/",
        "created": "2026-01-01T00:00:00Z",
        "last_updated": "2026-01-02T00:00:00Z",
    }


def device_row(name, device_id=4, ip=None):
    row = {
        "id": device_id, "name": name, "display_url": "http://netbox.example/dcim/devices/4/",
        "status": {"value": "active", "label": "Active"},
        "device_role": {"name": "Server"}, "device_type": {"model": "VM"},
        "site": {"name": "Home"}, "rack": None, "primary_ip": None,
        "description": "", "created": "2026-01-01T00:00:00Z",
        "last_updated": "2026-01-02T00:00:00Z",
    }
    if ip:
        row["primary_ip"] = {"id": 10, "address": ip, "display_url": ""}
    return row


def vm_row(name, vm_id=9, ip=None):
    row = {
        "id": vm_id, "name": name, "display_url": "http://netbox.example/virtualization/virtual-machines/9/",
        "status": {"value": "active", "label": "Active"},
        "role": {"name": "Server"}, "cluster": {"name": "lab"},
        "primary_ip": None, "description": "",
        "created": "2026-01-01T00:00:00Z",
        "last_updated": "2026-01-02T00:00:00Z",
    }
    if ip:
        row["primary_ip"] = {"id": 10, "address": ip, "display_url": ""}
    return row


# --- the fake NetBox ---------------------------------------------------------

class Stub:
    """A fake NetBox: routes are (path, matcher(params)) -> payload.
    Every call is recorded so tests can assert the exact endpoint and
    parameters. Unmatched list endpoints return an empty page (the
    way NetBox answers an unknown filter — silently, not an error)."""

    def __init__(self):
        self.calls = []          # (method, path, params)
        self.routes = []         # (path, matcher, payload_fn)

    def on(self, path, matcher, payload):
        self.routes.append((path, matcher, payload))
        return self

    def list(self, path, matcher, items):
        """A paged list endpoint: honours limit/offset, sets `next`
        while more rows remain (the client pages on that)."""
        def payload(params):
            limit = int(params.get("limit", 50))
            offset = int(params.get("offset", 0))
            page = items[offset:offset + limit]
            return {"count": len(items), "next": (
                "http://netbox.example/next" if offset + limit < len(items) else None),
                "previous": None, "results": page}
        return self.on(path, matcher, payload)

    def handler(self, method, url, params):
        self.calls.append((method, url, dict(params or {})))
        for path, matcher, payload in self.routes:
            if url == path and matcher(params or {}):
                result = payload(params or {})
                if isinstance(result, httpx.Response):
                    return result
                return httpx.Response(200, json=result)
        return httpx.Response(200, json={"count": 0, "results": [],
                                         "next": None, "previous": None})

    def called(self, path, **wanted):
        """Was `path` called with (at least) these params?"""
        for method, p, params in self.calls:
            if p == path and all(str(params.get(k)) == str(v)
                                 for k, v in wanted.items()):
                return True
        return False


class FakeClient:
    def __init__(self, stub):
        self._stub = stub

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def request(self, method, url, params=None, **kwargs):
        path = url.split("://", 1)[-1].split("/", 1)[-1]
        path = "/" + path if not path.startswith("/") else path
        # url is e.g. http://netbox.example/api/ipam/ip-addresses/
        return self._stub.handler(method, path, params)

    def get(self, url, params=None, **kwargs):
        return self.request("GET", url, params=params, **kwargs)

    def close(self):
        pass


@pytest.fixture
def stub(monkeypatch):
    s = Stub()
    monkeypatch.setattr(httpx, "Client", lambda *a, **k: FakeClient(s))
    return s


@pytest.fixture
def nb(client, auth_headers, stub):
    """Superadmin + system-default NetBox rows (same shape as
    tests/test_netbox.py's configure_netbox)."""
    r = client.put("/api/v1/settings",
                   json={"netbox_url": "http://netbox.example",
                         "netbox_token": "sekrit-token"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    return client, auth_headers, stub


def _lookup(nb, query, **kw):
    client, auth_headers, stub = nb
    return client.post("/api/v1/netbox/lookup",
                       json={"query": query, **kw},
                       headers=auth_headers)


def _mk_device(ip, hostname=None):
    s = SessionLocal()
    d = Device(ip=ip, hostname=hostname, status="active")
    s.add(d)
    s.commit()
    s.close()


# --- classification (§2) ------------------------------------------------------

def test_classify_bare_ip_calls_ip_addresses(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("address") == "192.168.1.5",
              [ip_row("192.168.1.5/24")])
    r = _lookup(nb, "192.168.1.5")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "ip"
    assert body["total"] == 1
    assert body["results"][0]["address"] == "192.168.1.5/24"
    # bare_ip is a dataclass property, not a field — the API must
    # still serialize it (the frontend's "Scan this" needs it).
    assert body["results"][0]["bare_ip"] == "192.168.1.5"
    assert stub.called("/api/ipam/ip-addresses/", address="192.168.1.5")


def test_classify_ip_with_mask_adds_containing_prefix(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("address") == "192.168.1.5",
              [ip_row("192.168.1.5/24")])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("prefix") == "192.168.1.0/24",
              [prefix_row("192.168.1.0/24", utilization=62.5)])
    r = _lookup(nb, "192.168.1.5/24")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "ip_mask"
    assert body["containing_prefix"]["prefix"] == "192.168.1.0/24"
    assert "192.168.1.0/24" in (body["note"] or "")


def test_classify_prefix_calls_prefix_chain(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("prefix") == "192.168.1.0/24",
              [prefix_row("192.168.1.0/24", utilization=62.5)])
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("parent") == "192.168.1.0/24",
              [ip_row("192.168.1.5/24"), ip_row("192.168.1.10/24", ip_id=11)])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("within") == "192.168.1.0/24",
              [prefix_row("192.168.1.128/25", prefix_id=6)])
    stub.list("/api/ipam/ip-ranges/",
              lambda p: p.get("parent") == "192.168.1.0/24",
              [range_row("192.168.1.50", "192.168.1.120")])
    stub.on("/api/ipam/prefixes/5/available-ips/",
            lambda p: True,
            lambda p: ["192.168.1.200", "192.168.1.201"])
    r = _lookup(nb, "192.168.1.0/24")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "prefix"
    assert body["total"] == 1
    prefix = body["results"][0]
    assert prefix["prefix"] == "192.168.1.0/24"
    assert prefix["utilization"] == 62.5
    assert prefix["utilization_source"] == "netbox"
    assert prefix["addresses"]["count"] == 2
    assert prefix["child_prefixes"]["count"] == 1
    assert prefix["child_ranges"]["count"] == 1
    assert prefix["free_ips"] == ["192.168.1.200", "192.168.1.201"]
    assert stub.called("/api/ipam/prefixes/", prefix="192.168.1.0/24")
    assert stub.called("/api/ipam/ip-addresses/", parent="192.168.1.0/24")
    assert stub.called("/api/ipam/prefixes/", within="192.168.1.0/24")
    assert stub.called("/api/ipam/ip-ranges/", parent="192.168.1.0/24")
    assert stub.called("/api/ipam/prefixes/5/available-ips/")


def test_classify_range_dash_and_dots(nb):
    client, auth_headers, stub = nb
    for q in ("192.168.1.50-192.168.1.120",
              "192.168.1.50..192.168.1.120"):
        stub.list("/api/ipam/ip-ranges/",
                  lambda p: "start_address" in p,
                  [range_row("192.168.1.50", "192.168.1.120")])
        r = _lookup(nb, q)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["kind"] == "range", body
        assert body["results"][0]["range_start"] == "192.168.1.50"
        assert body["results"][0]["range_end"] == "192.168.1.120"
        assert body["results"][0]["stored_ranges"], body


def test_classify_name_calls_three_searches(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("dns_name") == "ha-server",
              [ip_row("192.168.1.18/24", dns="ha-server")])
    r = _lookup(nb, "ha-server")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "name"
    assert body["total"] >= 1
    assert stub.called("/api/ipam/ip-addresses/", dns_name="ha-server")
    assert stub.called("/api/dcim/devices/", name="ha-server")
    assert stub.called("/api/ipam/ip-addresses/", q="ha-server")
    assert stub.called("/api/dcim/devices/", q="ha-server")
    assert stub.called("/api/virtualization/virtual-machines/", q="ha-server")


def test_classify_ipv6_forms(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("address") == "2001:db8::5",
              [ip_row("2001:db8::5/64", ip_id=20)])
    r = _lookup(nb, "2001:db8::5")
    assert r.status_code == 200, r.text
    assert r.json()["kind"] == "ip"
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("prefix") == "2001:db8::/64",
              [prefix_row("2001:db8::/64", prefix_id=21)])
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("parent") == "2001:db8::/64",
              [ip_row("2001:db8::5/64", ip_id=20)])
    r = _lookup(nb, "2001:db8::/64")
    assert r.status_code == 200, r.text
    assert r.json()["kind"] == "prefix"


def test_classify_ipv6_range(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/ip-ranges/",
              lambda p: "start_address" in p, [])
    r = _lookup(nb, "2001:db8::1-2001:db8::10")
    assert r.status_code == 200, r.text
    assert r.json()["kind"] == "range"


def test_classify_hostname_with_hyphen_is_a_name_not_a_range(nb):
    client, auth_headers, stub = nb
    r = _lookup(nb, "core-switch")
    assert r.status_code == 200, r.text
    assert r.json()["kind"] == "name"


def test_classify_malformed_ip_400_with_no_netbox_call(nb):
    client, auth_headers, stub = nb
    for bad in ("999.1.1.1", "192.168.1.300", "192.168.1.5/33",
                "192.168.1.50-192.168.1.10", "192.168.1.1-10.0.0.1"):
        r = _lookup(nb, bad)
        assert r.status_code == 400, (bad, r.text)
    assert stub.calls == [], stub.calls


def test_classify_empty_400(nb):
    r = _lookup(nb, "   ")
    assert r.status_code == 400


# --- IP lookup (§2.1, §3.1) ----------------------------------------------------

def test_ip_empty_is_a_valid_200_with_note(nb):
    client, auth_headers, stub = nb
    r = _lookup(nb, "192.168.1.99")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 0
    assert body["results"] == []
    assert "no record" in (body["note"] or "").lower()


def test_ip_mosnic_match_by_ip(nb):
    client, auth_headers, stub = nb
    _mk_device("192.168.1.18", hostname="ha-server")
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("address") == "192.168.1.18",
              [ip_row("192.168.1.18/24", dns="homeassistant.corp.example")])
    r = _lookup(nb, "192.168.1.18")
    assert r.status_code == 200, r.text
    match = r.json()["results"][0]["mosnic_match"]
    assert match is not None
    assert match["matched_by"] == "ip"
    assert match["ip"] == "192.168.1.18"
    assert match["ip_mismatch"] is False


def test_ip_mosnic_match_by_hostname_when_ip_differs(nb):
    client, auth_headers, stub = nb
    # NetBox knows the IP under a DNS name; MosNIC knows the host
    # under a DIFFERENT IP — hostname match, labelled as a mismatch.
    _mk_device("192.168.1.99", hostname="ha-server")
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("address") == "192.168.1.18",
              [ip_row("192.168.1.18/24", dns="ha-server.corp.example")])
    r = _lookup(nb, "192.168.1.18")
    assert r.status_code == 200, r.text
    match = r.json()["results"][0]["mosnic_match"]
    assert match is not None
    assert match["matched_by"] == "hostname"
    assert match["ip_mismatch"] is True
    assert match["ip"] == "192.168.1.99"


def test_ip_mosnic_match_when_device_hostname_carries_lan_suffix(nb):
    # The live 1.11.0 verification caught this: the stored MosNIC
    # hostname is "homeassistant.corp.example" while NetBox reports the
    # bare name — the match must normalize BOTH sides, not just the
    # NetBox name.
    client, auth_headers, stub = nb
    _mk_device("192.168.1.18", hostname="homeassistant.corp.example")
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("address") == "192.168.1.99",
              [ip_row("192.168.1.99/24", dns="homeassistant")])
    r = _lookup(nb, "192.168.1.99")
    assert r.status_code == 200, r.text
    match = r.json()["results"][0]["mosnic_match"]
    assert match is not None
    assert match["matched_by"] == "hostname"
    assert match["ip_mismatch"] is True
    assert match["ip"] == "192.168.1.18"


def test_ip_vrf_multi_match_and_narrowing(nb):
    client, auth_headers, stub = nb
    rows = [
        ip_row("10.0.0.5/24", ip_id=30, vrf={"id": 1, "name": "prod", "rd": "65000:1"}),
        ip_row("10.0.0.5/24", ip_id=31, vrf={"id": 2, "name": "lab", "rd": "65000:2"}),
    ]
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("address") == "10.0.0.5" and "vrf" not in p,
              rows)
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("address") == "10.0.0.5" and p.get("vrf") == "65000:1",
              [rows[0]])
    r = _lookup(nb, "10.0.0.5")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 2
    assert "2 VRFs" in (body["note"] or "")
    assert body["results"][0]["vrf"] == "prod"
    assert body["results"][0]["vrf_rd"] == "65000:1"
    assert body["results"][1]["vrf"] == "lab"
    assert body["results"][1]["vrf_rd"] == "65000:2"
    r = _lookup(nb, "10.0.0.5", vrf="65000:1")
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 1
    assert stub.called("/api/ipam/ip-addresses/", address="10.0.0.5",
                       vrf="65000:1")


def test_ip_no_token_in_response(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/ip-addresses/",
              lambda p: True, [ip_row("192.168.1.5/24")])
    r = _lookup(nb, "192.168.1.5")
    assert r.status_code == 200
    assert "sekrit-token" not in r.text
    r = client.get("/api/v1/netbox/status", headers=auth_headers)
    assert r.status_code == 200
    assert "sekrit-token" not in r.text
    assert r.json()["has_token"] is True


# --- prefix fallbacks & utilisation (§2.2) ------------------------------------

def test_prefix_aggregate_fallback(nb):
    client, auth_headers, stub = nb
    # No exact prefix...
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("prefix") == "10.1.0.0/16", [])
    # ...but an aggregate answers on its own endpoint.
    stub.list("/api/ipam/aggregates/",
              lambda p: p.get("prefix") == "10.1.0.0/16",
              [agg_row("10.0.0.0/8", utilization=12.0)])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("within") == "10.0.0.0/8",
              [prefix_row("10.1.0.0/16", prefix_id=8),
               prefix_row("10.2.0.0/16", prefix_id=9)])
    r = _lookup(nb, "10.1.0.0/16")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "prefix"
    result = body["results"][0]
    assert result["type"] == "aggregate"
    assert result["prefix"] == "10.0.0.0/8"
    assert result["utilization"] == 12.0
    assert result["utilization_source"] == "netbox"
    assert result["child_prefixes"]["count"] == 2
    assert "aggregate" in (body["note"] or "").lower()
    assert stub.called("/api/ipam/aggregates/", prefix="10.1.0.0/16")


def test_prefix_contains_fallback(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("prefix") == "192.168.1.0/24", [])
    stub.list("/api/ipam/aggregates/",
              lambda p: p.get("prefix") == "192.168.1.0/24", [])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("contains") == "192.168.1.0/24",
              [prefix_row("192.168.0.0/16", prefix_id=12)])
    r = _lookup(nb, "192.168.1.0/24")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "prefix"
    assert body["total"] == 1
    assert body["results"][0]["prefix"] == "192.168.0.0/16"
    assert "contained" in (body["note"] or "").lower()
    assert stub.called("/api/ipam/prefixes/", contains="192.168.1.0/24")


def test_prefix_empty_is_a_valid_200(nb):
    client, auth_headers, stub = nb
    r = _lookup(nb, "192.168.99.0/24")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 0
    assert "no prefix" in (body["note"] or "").lower()


def test_prefix_utilisation_computed_when_netbox_has_none(nb):
    client, auth_headers, stub = nb
    # No utilisation from NetBox → computed: 2 addresses in a /24
    # (254 usable hosts) = 0.8%.
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("prefix") == "192.168.1.0/24",
              [prefix_row("192.168.1.0/24", utilization=None)])
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("parent") == "192.168.1.0/24",
              [ip_row("192.168.1.5/24"), ip_row("192.168.1.10/24", ip_id=11)])
    r = _lookup(nb, "192.168.1.0/24")
    assert r.status_code == 200, r.text
    prefix = r.json()["results"][0]
    assert prefix["utilization"] == 0.8
    assert prefix["utilization_source"] == "calculated"


def test_prefix_utilisation_mark_utilized_is_100(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("prefix") == "192.168.1.0/24",
              [prefix_row("192.168.1.0/24", utilization=None,
                          mark_utilized=True)])
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("parent") == "192.168.1.0/24", [])
    r = _lookup(nb, "192.168.1.0/24")
    assert r.status_code == 200, r.text
    prefix = r.json()["results"][0]
    assert prefix["utilization"] == 100.0
    assert prefix["utilization_source"] == "netbox"


def test_prefix_container_utilisation_from_child_space(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("prefix") == "10.0.0.0/16",
              [prefix_row("10.0.0.0/16", utilization=None,
                          status="container")])
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("parent") == "10.0.0.0/16", [])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("within") == "10.0.0.0/16",
              [prefix_row("10.0.1.0/24", prefix_id=15),
               prefix_row("10.0.2.0/24", prefix_id=16)])
    r = _lookup(nb, "10.0.0.0/16")
    assert r.status_code == 200, r.text
    prefix = r.json()["results"][0]
    # Two /24s inside a /16 = 512 / 65536 = 0.8%.
    assert prefix["utilization"] == 0.8
    assert prefix["utilization_source"] == "calculated"


def test_prefix_free_ips_unavailable_on_failure(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("prefix") == "192.168.1.0/24",
              [prefix_row("192.168.1.0/24", utilization=50.0)])
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("parent") == "192.168.1.0/24", [])
    stub.on("/api/ipam/prefixes/5/available-ips/",
            lambda p: True,
            lambda p: httpx.Response(500, json={"detail": "boom"}))
    r = _lookup(nb, "192.168.1.0/24")
    assert r.status_code == 200, r.text
    prefix = r.json()["results"][0]
    assert prefix["free_ips"] is None  # "unavailable", never an error


def test_prefix_coverage_note_counts_only_the_page_shown(nb):
    client, auth_headers, stub = nb
    _mk_device("192.168.1.5", hostname="printer")
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("prefix") == "192.168.1.0/24",
              [prefix_row("192.168.1.0/24", utilization=10.0)])
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("parent") == "192.168.1.0/24",
              [ip_row("192.168.1.5/24"), ip_row("192.168.1.10/24", ip_id=11)])
    r = _lookup(nb, "192.168.1.0/24")
    assert r.status_code == 200, r.text
    prefix = r.json()["results"][0]
    assert prefix["coverage"] == {"known": 1, "shown": 2}


# --- prefix addresses endpoint (§2.2 paging) ---------------------------------

def _prefix_addresses_setup(nb):
    client, auth_headers, stub = nb
    stub.on("/api/ipam/prefixes/5/",
            lambda p: True,
            lambda p: prefix_row("192.168.1.0/24", utilization=10.0))
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("parent") == "192.168.1.0/24",
              [ip_row(f"192.168.1.{i}/24", ip_id=100 + i)
               for i in (5, 10, 15, 20, 25)])
    return client, auth_headers, stub


def test_prefix_addresses_pages(nb):
    client, auth_headers, stub = _prefix_addresses_setup(nb)
    r = client.get("/api/v1/netbox/prefix/5/addresses?limit=2&offset=0",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["count"] == 5
    assert len(body["addresses"]) == 2
    assert body["next_offset"] == 2
    r = client.get("/api/v1/netbox/prefix/5/addresses?limit=2&offset=2",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body["addresses"]) == 2
    assert body["next_offset"] == 4
    r = client.get("/api/v1/netbox/prefix/5/addresses?limit=2&offset=4",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["next_offset"] is None


def test_prefix_addresses_range_paging(nb):
    client, auth_headers, stub = _prefix_addresses_setup(nb)
    r = client.get("/api/v1/netbox/prefix/5/addresses?limit=50&offset=0"
                   "&range_start=192.168.1.10&range_end=192.168.1.20",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    # Only .10, .15, .20 sit inside the range.
    assert body["count"] == 3
    assert [a["address"] for a in body["addresses"]] == [
        "192.168.1.10/24", "192.168.1.15/24", "192.168.1.20/24"]


def test_prefix_addresses_bad_range_400(nb):
    client, auth_headers, stub = _prefix_addresses_setup(nb)
    r = client.get("/api/v1/netbox/prefix/5/addresses?range_start=nope"
                   "&range_end=192.168.1.20",
                   headers=auth_headers)
    assert r.status_code == 400


# --- ranges (§2.3) -------------------------------------------------------------

def test_range_prefix_chain_merges_two_prefixes(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/ip-ranges/",
              lambda p: "start_address" in p, [])  # no stored range
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("contains") == "192.168.1.200",
              [prefix_row("192.168.1.0/24")])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("contains") == "192.168.13.100",
              [prefix_row("192.168.13.0/24", prefix_id=6)])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("within") == "192.168.1.0/23",
              [prefix_row("192.168.1.0/24"),
               prefix_row("192.168.13.0/24", prefix_id=6)])
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("parent") == "192.168.1.0/24",
              [ip_row("192.168.1.210/24", ip_id=40)])
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("parent") == "192.168.13.0/24",
              [ip_row("192.168.13.50/24", ip_id=41)])
    r = _lookup(nb, "192.168.1.200-192.168.13.100")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "range"
    result = body["results"][0]
    assert result["summary_only"] is False
    assert result["too_broad"] is False
    assert len(result["prefixes"]) == 2
    assert [a["address"] for a in result["addresses"]["items"]] == [
        "192.168.1.210/24", "192.168.13.50/24"]


def test_range_too_large_is_summary_only(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/ip-ranges/",
              lambda p: "start_address" in p, [])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("contains") == "192.168.1.0",
              [prefix_row("192.168.1.0/22", prefix_id=17)])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("contains") == "192.168.15.255",
              [prefix_row("192.168.1.0/22", prefix_id=17)])
    # 1024 addresses > the 1000 guard — no address enumeration.
    r = _lookup(nb, "192.168.1.0-192.168.15.255")
    assert r.status_code == 200, r.text
    result = r.json()["results"][0]
    assert result["summary_only"] is True
    assert result["addresses"]["items"] == []
    assert result["range_size"] == 1024
    assert not any("available-ips" in p for _, p, _ in stub.calls)


def test_range_spanning_more_than_three_prefixes_is_too_broad(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/ip-ranges/",
              lambda p: "start_address" in p, [])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("contains") == "192.168.1.50",
              [prefix_row("192.168.1.0/24")])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("contains") == "192.168.15.100",
              [prefix_row("192.168.15.0/24", prefix_id=18)])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("within") == "192.168.1.0/22",
              [prefix_row("192.168.1.0/24"),
               prefix_row("192.168.13.0/24", prefix_id=19),
               prefix_row("192.168.14.0/24", prefix_id=20),
               prefix_row("192.168.15.0/24", prefix_id=18)])
    r = _lookup(nb, "192.168.1.50-192.168.15.100")
    assert r.status_code == 200, r.text
    result = r.json()["results"][0]
    assert result["too_broad"] is True
    assert result["summary_only"] is True
    assert "more than 3 prefixes" in (r.json()["note"] or "")


def test_range_ipv6_64_never_enumerated(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/ip-ranges/",
              lambda p: "start_address" in p, [])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("contains") == "2001:db8::1",
              [prefix_row("2001:db8::/64", prefix_id=22)])
    stub.list("/api/ipam/prefixes/",
              lambda p: p.get("contains") == "2001:db8::ffff",
              [prefix_row("2001:db8::/64", prefix_id=22)])
    r = _lookup(nb, "2001:db8::1-2001:db8::ffff")
    assert r.status_code == 200, r.text
    result = r.json()["results"][0]
    assert result["summary_only"] is True
    assert result["addresses"]["items"] == []


# --- names (§2.4) ---------------------------------------------------------------

def test_name_merge_rank_and_100_cap(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("dns_name") == "core",
              [ip_row("192.168.1.1/24", dns="core")])
    stub.list("/api/dcim/devices/",
              lambda p: p.get("name") == "core",
              [device_row("core")])
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("q") == "core",
              [ip_row(f"192.168.1.{i}/24", ip_id=200 + i,
                      dns=f"core-{i}") for i in range(60)])
    stub.list("/api/dcim/devices/",
              lambda p: p.get("q") == "core",
              [device_row(f"core-{i}", device_id=300 + i) for i in range(60)])
    stub.list("/api/virtualization/virtual-machines/",
              lambda p: p.get("q") == "core",
              [vm_row(f"core-vm-{i}", vm_id=400 + i) for i in range(60)])
    r = _lookup(nb, "core")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "name"
    assert body["total"] == 100  # capped, never more
    assert len(body["results"]) == 100
    # Exact matches first, in order: exact DNS, then exact device.
    assert body["results"][0]["kind"] == "ip_address"
    assert body["results"][0]["dns_name"] == "core"
    assert body["results"][1]["kind"] == "device"
    assert body["results"][1]["name"] == "core"
    assert "100+ matches" in (body["note"] or "")


def test_name_empty_is_a_valid_200(nb):
    client, auth_headers, stub = nb
    r = _lookup(nb, "does-not-exist-anywhere")
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 0
    assert "No NetBox record" in (r.json()["note"] or "")


def test_name_device_and_its_primary_ip_stay_separate_rows(nb):
    client, auth_headers, stub = nb
    stub.list("/api/ipam/ip-addresses/",
              lambda p: p.get("dns_name") == "ha-server",
              [ip_row("192.168.1.18/24", dns="ha-server")])
    stub.list("/api/dcim/devices/",
              lambda p: p.get("name") == "ha-server",
              [device_row("ha-server", ip="192.168.1.18/24")])
    r = _lookup(nb, "ha-server")
    assert r.status_code == 200, r.text
    kinds = [row["kind"] for row in r.json()["results"]]
    assert kinds.count("ip_address") == 1
    assert kinds.count("device") == 1


# --- kill-switch, settings key, errors ----------------------------------------

def test_lookup_disabled_returns_403_and_status_reports_it(client, auth_headers, stub):
    r = client.put("/api/v1/settings", json={"netbox_lookup_enabled": False},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/netbox/status", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["lookup_enabled"] is False
    r = client.post("/api/v1/netbox/lookup", json={"query": "192.168.1.5"},
                    headers=auth_headers)
    assert r.status_code == 403, r.text
    assert stub.calls == []  # nothing reached NetBox
    # And back on again.
    r = client.put("/api/v1/settings", json={"netbox_lookup_enabled": True},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/netbox/status", headers=auth_headers)
    assert r.json()["lookup_enabled"] is True


def test_settings_key_default_is_true_and_validation(nb):
    client, auth_headers, stub = nb
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["netbox_lookup_enabled"] == "true"
    r = client.put("/api/v1/settings",
                   json={"netbox_lookup_enabled": "banana"},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings",
                   json={"netbox_lookup_enabled": "false"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.json()["netbox_lookup_enabled"] == "false"


def test_lookup_not_configured_is_400(client, auth_headers, stub):
    r = client.post("/api/v1/netbox/lookup", json={"query": "192.168.1.5"},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "must be configured" in r.text.lower()


def test_lookup_unreachable_netbox_is_502(nb):
    client, auth_headers, stub = nb

    def boom(params):
        raise httpx.ConnectError(
            "boom", request=httpx.Request("GET", "http://netbox.example/"))

    stub.on("/api/ipam/ip-addresses/", lambda p: True, boom)
    r = _lookup(nb, "192.168.1.5")
    assert r.status_code == 502, r.text
    assert "could not reach netbox" in r.text.lower()


def test_lookup_bad_token_is_502_with_plain_message(nb):
    client, auth_headers, stub = nb
    stub.on("/api/ipam/ip-addresses/",
            lambda p: True,
            lambda p: httpx.Response(401, json={"detail": "bad token"}))
    r = _lookup(nb, "192.168.1.5")
    assert r.status_code == 502, r.text
    assert "rejected the api token" in r.text.lower()
    assert "bad token" not in r.text  # the raw NetBox body is never surfaced


def test_lookup_requires_inventory_view(client, stub):
    # No token at all: 401 before any NetBox call.
    r = client.post("/api/v1/netbox/lookup", json={"query": "192.168.1.5"})
    assert r.status_code == 401
    assert stub.calls == []


def test_client_is_read_only():
    """The read-only guarantee (brief §9): the NetBox client module
    must not contain a single non-GET HTTP verb call."""
    import re
    from pathlib import Path
    source = Path("backend/app/services/netbox.py").read_text()
    hits = re.findall(r"\.(post|put|patch|delete)\s*\(", source)
    assert hits == [], hits
