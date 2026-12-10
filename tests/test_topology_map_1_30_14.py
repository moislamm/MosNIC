"""Topology world map backend (1.30.14, topology-map-brief.md
Rev. 2 amended — DB-IP Lite).

Geo lookup layer against a stubbed MMDB reader (fixed records for
fixed test IPs — never a real downloaded database, never a live IP),
the keyless download with a stubbed opener, map markers + line
aggregation over traffic_rollups_5m, saved per-user defaults, RBAC,
and the monthly Beat entry mirrored in both schedule files.
"""
import gzip
import io
import json
import os
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    Device, ExposureCheck, Port, Setting, TrafficRollup5m,
    VulnerabilityFinding)
from backend.app.services import geo as geo_svc
from backend.app.services.user_settings import (
    parse_topology_map_defaults, validate_user_setting)

HOME_IP = "81.2.69.142"
DEVICE_IP = "93.184.216.34"
FINDING_IP = "45.33.32.156"
DST_IP = "8.8.8.8"
DST2_IP = "1.1.1.1"
UNPLACED_IP = "9.9.9.9"


class _FakeMetadata:
    node_count = 1234
    database_type = "DBIP-City-Lite"


class _FakeReader:
    def __init__(self, records):
        self._records = records
        # maxminddb 3.x exposes metadata as a METHOD (live-found
        # 2026-12-07); the fake mirrors the real reader.
        self.metadata = lambda: _FakeMetadata()

    def get(self, ip):
        return self._records.get(ip)

    def close(self):
        pass


def _city_record(country="GB", name="United Kingdom", city="London",
                 region="England", lat=51.5074, lon=-0.1278):
    return {"country": {"iso_code": country, "names": {"en": name}},
            "city": {"names": {"en": city}},
            "subdivisions": [{"names": {"en": region}}],
            "location": {"latitude": lat, "longitude": lon}}


RECORDS = {
    "city": {
        HOME_IP: _city_record(),
        DEVICE_IP: _city_record("US", "United States", "Norwell",
                                "Massachusetts", 42.1596, -70.8228),
        FINDING_IP: _city_record("US", "United States", "Fremont",
                                 "California", 37.5483, -121.9886),
        DST_IP: _city_record("US", "United States", "Mountain View",
                             "California", 37.386, -122.0838),
        DST2_IP: _city_record("AU", "Australia", "Sydney",
                              "New South Wales", -33.8688, 151.2093),
        # No city record for UNPLACED_IP; country record has no
        # coordinates either, so it must stay unplaced.
    },
    "country": {
        UNPLACED_IP: {"country": {"iso_code": "CH",
                                  "names": {"en": "Switzerland"}}},
        # Country-only with coordinates in the record: placement
        # "country", never invented.
        "8.8.4.4": {"country": {"iso_code": "US",
                                "names": {"en": "United States"}},
                    "location": {"latitude": 39.8283,
                                 "longitude": -98.5795}},
    },
    "asn": {
        HOME_IP: {"autonomous_system_number": 2856,
                  "autonomous_system_organization": "BT"},
        DST_IP: {"autonomous_system_number": "15169",
                 "autonomous_system_organisation": "Google LLC"},
    },
}


@pytest.fixture()
def geo_env(tmp_path, monkeypatch):
    """Isolated geo dir + cache, dummy .mmdb files, stubbed reader."""
    data_dir = tmp_path / "geo"
    data_dir.mkdir()
    monkeypatch.setenv("GEO_DATA_DIR", str(data_dir))
    monkeypatch.setenv("GEO_CACHE_PATH", str(tmp_path / "geo_cache.json"))
    for kind, filename in geo_svc.GEO_FILES.items():
        (data_dir / filename).write_bytes(b"fake-mmdb-" + kind.encode())

    def fake_open(path):
        for kind, filename in geo_svc.GEO_FILES.items():
            if os.path.basename(path) == filename:
                return _FakeReader(RECORDS[kind])
        raise AssertionError(f"unexpected reader path {path}")

    monkeypatch.setattr(geo_svc, "_open_reader", fake_open)
    geo_svc._close_readers()
    yield data_dir
    geo_svc._close_readers()


def _role_headers(client, admin_headers, role, username=None):
    username = username or f"map_{role}"
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _seed_map_data(bucket=None):
    """Home + public device + finding host + LAN device, and rollups:
    LAN->DST (2 rows), DST2->LAN, public->public, LAN->LAN (dropped),
    LAN->small (below the 1 MiB default threshold)."""
    bucket = bucket or (datetime.utcnow() - timedelta(minutes=10))
    s = SessionLocal()
    try:
        s.add(ExposureCheck(public_ip=HOME_IP, port=443, reachable=False,
                            checked_at=datetime.utcnow()))
        device = Device(ip=DEVICE_IP, hostname="public-box",
                        status="active", last_seen=datetime.utcnow())
        lan = Device(ip="192.168.1.10", hostname="lan-box",
                     status="active", last_seen=datetime.utcnow())
        s.add_all([device, lan])
        s.flush()
        s.add(Port(device_id=device.id, port=443, protocol="tcp",
                   state="open", service_name="https"))
        s.add(VulnerabilityFinding(
            host=FINDING_IP, template_id="test/finding", name="Finding",
            severity="high", source="nuclei",
            created_at=datetime.utcnow()))
        s.add(VulnerabilityFinding(
            host="192.168.1.99", template_id="test/lan", name="LAN",
            severity="low", source="nuclei",
            created_at=datetime.utcnow()))

        def rollup(src, dst, byte_count, packets=10, flows=1):
            s.add(TrafficRollup5m(
                bucket_5m=bucket, src_ip=src, dst_ip=dst, dst_port=443,
                protocol=6, bytes=byte_count, packets=packets,
                flow_count=flows, first_seen=bucket, last_seen=bucket))

        rollup("192.168.1.10", DST_IP, 2_000_000, packets=100, flows=3)
        rollup("192.168.1.11", DST_IP, 1_000_000, packets=50, flows=2)
        rollup(DST2_IP, "192.168.1.10", 5_000_000)
        rollup(DEVICE_IP, DST_IP, 3_000_000)
        rollup("192.168.1.10", "192.168.1.11", 9_000_000)  # LAN-LAN
        rollup("192.168.1.10", UNPLACED_IP, 4_000_000)  # unplaceable
        rollup("192.168.1.10", DST2_IP, 1000)  # below threshold
        s.commit()
        return str(device.id)
    finally:
        s.close()


def _range_params():
    now = datetime.utcnow()
    return {"from": (now - timedelta(days=1)).isoformat() + "Z",
            "to": (now + timedelta(hours=1)).isoformat() + "Z"}


# --- geo service: refusal, mapping, cache ----------------------------

@pytest.mark.parametrize("ip", ["192.168.1.10", "10.0.0.1",
                                "100.64.1.1", "127.0.0.1", "::1",
                                "not-an-ip"])
def test_resolve_geo_refuses_non_public(geo_env, ip):
    with pytest.raises(ValueError):
        geo_svc.resolve_geo(ip)


def test_resolve_geo_maps_city_and_asn_records(geo_env):
    env = geo_svc.resolve_geo(HOME_IP)
    assert env["country"] == "GB"
    assert env["country_name"] == "United Kingdom"
    assert env["city"] == "London"
    assert env["region"] == "England"
    assert env["latitude"] == 51.5074
    assert env["longitude"] == -0.1278
    assert env["accuracy_radius_km"] is None
    assert env["asn"] == 2856
    assert env["asn_org"] == "BT"
    assert env["placement"] == "city"
    assert env["cached"] is False
    # Tolerant ASN variants: string number, organisation spelling.
    env = geo_svc.resolve_geo(DST_IP)
    assert env["asn"] == 15169
    assert env["asn_org"] == "Google LLC"


def test_resolve_geo_country_fallback_never_invents_coords(geo_env):
    env = geo_svc.resolve_geo("8.8.4.4")
    assert env["placement"] == "country"
    assert env["latitude"] == 39.8283
    env = geo_svc.resolve_geo(UNPLACED_IP)
    assert env["country"] == "CH"
    assert env["placement"] == "unknown"
    assert env["latitude"] is None and env["longitude"] is None


def test_resolve_geo_cache_hit_and_ttl(geo_env):
    first = geo_svc.resolve_geo(HOME_IP)
    second = geo_svc.resolve_geo(HOME_IP)
    assert first["cached"] is False and second["cached"] is True
    assert second["fetched_at"] == first["fetched_at"]
    # Age the cache entry past the 7-day TTL: re-resolved.
    cache = geo_svc.load_cache()
    cache[HOME_IP]["fetched_at"] = (
        time.time() - geo_svc.CACHE_TTL_SECONDS - 1)
    geo_svc.save_cache(cache)
    third = geo_svc.resolve_geo(HOME_IP)
    assert third["cached"] is False


def test_resolve_geo_missing_database_not_cached(tmp_path, monkeypatch):
    monkeypatch.setenv("GEO_DATA_DIR", str(tmp_path / "empty"))
    monkeypatch.setenv("GEO_CACHE_PATH", str(tmp_path / "geo_cache.json"))
    geo_svc._close_readers()
    env = geo_svc.resolve_geo(HOME_IP)
    assert env["placement"] == "unknown"
    assert env["latitude"] is None
    assert geo_svc.load_cache() == {}


# --- geo status states ------------------------------------------------

def test_geo_status_states(tmp_path, monkeypatch):
    data_dir = tmp_path / "geo"
    data_dir.mkdir()
    monkeypatch.setenv("GEO_DATA_DIR", str(data_dir))
    monkeypatch.setenv("GEO_CACHE_PATH", str(tmp_path / "geo_cache.json"))
    status = geo_svc.geo_status()
    assert status["state"] == "missing"
    assert status["attribution"] == "IP Geolocation by DB-IP"
    assert status["files"] == {"city": False, "country": False,
                               "asn": False}
    # Failed attempt, still no files.
    geo_svc._write_status_file({
        "last_attempt_at": geo_svc._iso_now(),
        "last_error": "DB-IP returned HTTP 500"})
    assert geo_svc.geo_status()["state"] == "failed"
    # Downloading marker.
    geo_svc._write_status_file({
        "downloading": True, "last_attempt_at": geo_svc._iso_now()})
    assert geo_svc.geo_status()["state"] == "downloading"
    assert geo_svc.is_downloading() is True
    # Files present: ready even though the last refresh failed.
    for filename in geo_svc.GEO_FILES.values():
        (data_dir / filename).write_bytes(b"x")
    geo_svc._write_status_file({
        "downloading": False, "edition": "2026-12",
        "downloaded_at": geo_svc._iso_now(),
        "last_attempt_at": geo_svc._iso_now(),
        "last_error": "later refresh failed"})
    status = geo_svc.geo_status()
    assert status["state"] == "ready"
    assert status["edition"] == "2026-12"
    assert status["edition_label"] == "December 2026"
    assert status["last_error"] == "later refresh failed"


# --- download: stubbed opener, gzip fixture, 404 fallback -------------

class _FakeResponse:
    def __init__(self, status_code, body=b""):
        self.status_code = status_code
        self._body = body

    def iter_bytes(self, chunk_size):
        yield self._body


def _gzip_bytes(payload: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as f:
        f.write(payload)
    return buf.getvalue()


def test_download_geo_databases_with_stubbed_opener(tmp_path, monkeypatch):
    data_dir = tmp_path / "geo"
    monkeypatch.setenv("GEO_DATA_DIR", str(data_dir))
    monkeypatch.setenv("GEO_CACHE_PATH", str(tmp_path / "geo_cache.json"))
    monkeypatch.setattr(geo_svc, "_validate_mmdb",
                        lambda path, kind: None)
    requested = []

    @contextmanager
    def opener(url):
        requested.append(url)
        # Current month 404s; previous month serves.
        if "2026-12" in url:
            yield _FakeResponse(404)
        else:
            yield _FakeResponse(200, _gzip_bytes(b"mmdb:" + url.encode()))

    result = geo_svc.download_geo_databases(
        trigger="manual", opener=opener,
        now=datetime(2026, 12, 7, tzinfo=timezone.utc))
    assert result["status"] == "ok", result
    assert result["edition"] == "2026-11"
    for kind, filename in geo_svc.GEO_FILES.items():
        body = (data_dir / filename).read_bytes()
        assert body.startswith(b"mmdb:")
        assert f"dbip-{kind}-lite-2026-11" in body.decode()
    status = geo_svc.geo_status()
    assert status["state"] == "ready"
    assert status["edition_label"] == "November 2026"
    assert status["downloaded_at"] is not None
    assert all(url.startswith("https://download.db-ip.com/free/")
               for url in requested)


def test_download_failure_keeps_previous_edition(tmp_path, monkeypatch):
    data_dir = tmp_path / "geo"
    data_dir.mkdir()
    monkeypatch.setenv("GEO_DATA_DIR", str(data_dir))
    monkeypatch.setenv("GEO_CACHE_PATH", str(tmp_path / "geo_cache.json"))
    for filename in geo_svc.GEO_FILES.values():
        (data_dir / filename).write_bytes(b"previous")
    geo_svc._write_status_file({"edition": "2026-11"})

    @contextmanager
    def opener(url):
        yield _FakeResponse(500)

    result = geo_svc.download_geo_databases(
        trigger="monthly", opener=opener,
        now=datetime(2026, 12, 7, tzinfo=timezone.utc))
    assert result["status"] == "failed"
    assert "HTTP 500" in result["error"]
    for filename in geo_svc.GEO_FILES.values():
        assert (data_dir / filename).read_bytes() == b"previous"
    status = geo_svc.geo_status()
    assert status["state"] == "ready"  # previous edition still usable
    assert status["edition"] == "2026-11"
    assert "HTTP 500" in status["last_error"]


# --- map endpoint ------------------------------------------------------

def test_map_markers_lines_and_home_collapse(client, auth_headers, geo_env):
    device_id = _seed_map_data()
    r = client.get("/api/v1/topology/map", params=_range_params(),
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["home_known"] is True
    assert body["home"]["ip"] == HOME_IP
    assert body["home"]["geo"]["city"] == "London"
    assert body["geo_status"]["attribution"] == "IP Geolocation by DB-IP"
    assert body["ioc_enabled"] is False
    assert body["defaults"] == {"range_preset": "today",
                                "min_bytes": 1048576}
    markers = {m["ip"]: m for m in body["markers"]}
    assert markers[HOME_IP]["kind"] == "home"
    assert markers[DEVICE_IP]["kind"] == "device"
    assert markers[DEVICE_IP]["device_id"] == device_id
    assert markers[DEVICE_IP]["open_ports"] == 1
    assert markers[DEVICE_IP]["band"] is not None
    assert markers[FINDING_IP]["kind"] == "finding"
    assert markers[FINDING_IP]["finding_id"]
    # No private IP is ever a marker or a line end.
    assert "192.168.1.10" not in markers
    assert body["markers_total"] == 3
    assert body["markers_truncated"] is False

    lines = {(line["src_ip"], line["dst_ip"]): line
             for line in body["lines"]}
    # LAN sources collapse to the home anchor and aggregate.
    home_dst = lines[(HOME_IP, DST_IP)]
    assert home_dst["src_is_home"] is True
    assert home_dst["dst_is_home"] is False
    assert home_dst["src_label"] == "You — home"
    assert home_dst["bytes"] == 3_000_000
    assert home_dst["packets"] == 150
    assert home_dst["flow_count"] == 5
    assert home_dst["verdict"] == "not_checked"
    # Inbound collapses the destination to home.
    inbound = lines[(DST2_IP, HOME_IP)]
    assert inbound["dst_is_home"] is True
    assert inbound["bytes"] == 5_000_000
    # Public-to-public stays direct.
    assert lines[(DEVICE_IP, DST_IP)]["src_is_home"] is False
    # LAN-LAN dropped, below-threshold hidden, unplaceable not drawn.
    assert len(lines) == 3
    assert body["totals"]["lines_below_threshold"] == 1
    assert body["totals"]["traffic_in_range"] is True
    assert body["totals"]["pairs"] == 4  # incl. the unplaceable pair
    assert body["totals"]["lines_shown"] == 3
    unplaced = {row["ip"] for row in body["could_not_place"]}
    assert unplaced == {UNPLACED_IP}
    assert body["could_not_place_count"] == 1
    # Options come from pre-filter pairs, home as a value.
    source_values = {row["value"] for row in body["sources"]}
    assert "home" in source_values and DST2_IP in source_values
    dest_values = {row["value"] for row in body["destinations"]}
    assert DST_IP in dest_values and "home" in dest_values
    # Width follows the log scale and ordering is bytes desc.
    assert [line["bytes"] for line in body["lines"]] == sorted(
        (line["bytes"] for line in body["lines"]), reverse=True)
    assert inbound["width_px"] == 5.7  # 1 + log10(5e6) - 2


def test_map_filters_threshold_and_verdict(client, auth_headers, geo_env,
                                           monkeypatch):
    _seed_map_data()
    params = _range_params()
    r = client.get("/api/v1/topology/map",
                   params={**params, "src": "home", "min_bytes": 0},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert all(line["src_is_home"] for line in body["lines"])
    # The 1000-byte line appears once the threshold is lowered.
    assert any(line["bytes"] == 1000 for line in body["lines"])
    r = client.get("/api/v1/topology/map",
                   params={**params, "dst": DST_IP},
                   headers=auth_headers)
    assert {line["dst_ip"] for line in r.json()["lines"]} == {DST_IP}
    # Bad filter values are 400s.
    for bad in ({"verdict": "bogus"}, {"src": "not-an-ip"},
                {"min_bytes": -1}):
        r = client.get("/api/v1/topology/map",
                       params={**params, **bad}, headers=auth_headers)
        assert r.status_code == 400, (bad, r.text)

    # IOC on + cache fetched: listed endpoint paints the line
    # malicious, the rest clean.
    s = SessionLocal()
    try:
        s.add(Setting(key="ioc_enabled", value="true"))
        s.commit()
    finally:
        s.close()
    from backend.app.services import ioc as ioc_svc
    monkeypatch.setattr(ioc_svc, "load_cache", lambda: object())
    monkeypatch.setattr(ioc_svc, "cache_age_seconds", lambda cache: 60)
    monkeypatch.setattr(
        ioc_svc, "lookup_ips_bulk",
        lambda cache, ips: {ip: ip == DST_IP for ip in ips})
    r = client.get("/api/v1/topology/map", params=params,
                   headers=auth_headers)
    body = r.json()
    assert body["ioc_enabled"] is True
    verdicts = {(line["src_ip"], line["dst_ip"]): line["verdict"]
                for line in body["lines"]}
    assert verdicts[(HOME_IP, DST_IP)] == "malicious"
    assert verdicts[(DST2_IP, HOME_IP)] == "clean"
    r = client.get("/api/v1/topology/map",
                   params={**params, "verdict": "malicious"},
                   headers=auth_headers)
    assert r.json()["lines"]
    assert all(line["verdict"] == "malicious"
               for line in r.json()["lines"])


def test_map_home_unknown_excludes_lan_lines(client, auth_headers, geo_env):
    bucket = datetime.utcnow() - timedelta(minutes=10)
    s = SessionLocal()
    try:
        for src, dst in (("192.168.1.10", DST_IP), (DEVICE_IP, DST_IP)):
            s.add(TrafficRollup5m(
                bucket_5m=bucket, src_ip=src, dst_ip=dst, dst_port=443,
                protocol=6, bytes=2_000_000, packets=10, flow_count=1,
                first_seen=bucket, last_seen=bucket))
        s.commit()
    finally:
        s.close()
    r = client.get("/api/v1/topology/map", params=_range_params(),
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["home_known"] is False
    assert body["home"] is None
    # Only the public-to-public line draws.
    assert [(line["src_ip"], line["dst_ip"])
            for line in body["lines"]] == [(DEVICE_IP, DST_IP)]


def test_map_range_clamped_to_retention(client, auth_headers, geo_env):
    now = datetime.utcnow()
    r = client.get("/api/v1/topology/map", params={
        "from": (now - timedelta(days=200)).isoformat() + "Z",
        "to": now.isoformat() + "Z"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["range"]["clamped"] is True
    assert body["range"]["retention_days"] == 90
    start = datetime.fromisoformat(body["range"]["from"].replace("Z", ""))
    assert start >= now - timedelta(days=90, minutes=1)


def test_topology_nodes_carry_is_public(client, auth_headers, geo_env):
    _seed_map_data()
    r = client.get("/api/v1/topology", headers=auth_headers)
    assert r.status_code == 200, r.text
    nodes = {n["ip"]: n for n in r.json()["nodes"]}
    assert nodes[DEVICE_IP]["is_public"] is True
    assert nodes["192.168.1.10"]["is_public"] is False


def test_geo_endpoint_refusal_and_success(client, auth_headers, geo_env):
    r = client.get("/api/v1/topology/geo", params={"ip": HOME_IP},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["city"] == "London"
    r = client.get("/api/v1/topology/geo",
                   params={"ip": "192.168.1.10"}, headers=auth_headers)
    assert r.status_code == 400
    assert "private" in r.text


# --- saved defaults ----------------------------------------------------

def test_map_defaults_persistence_and_validation(client, auth_headers,
                                                 geo_env):
    r = client.post("/api/v1/topology/map/defaults",
                    json={"range_preset": "7d", "min_bytes": 0},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"range_preset": "7d", "min_bytes": 0}
    r = client.get("/api/v1/topology/map", headers=auth_headers)
    assert r.json()["defaults"] == {"range_preset": "7d", "min_bytes": 0}
    # Also visible through my-settings (same per-user key).
    r = client.get("/api/v1/my-settings", headers=auth_headers)
    assert json.loads(r.json()["topology_map_defaults"]) == {
        "range_preset": "7d", "min_bytes": 0}
    for bad in ({"range_preset": "year"}, {"min_bytes": -1},
                {"min_bytes": True}, {"min_bytes": 2 ** 41},
                {"bogus": 1}):
        r = client.post("/api/v1/topology/map/defaults", json=bad,
                        headers=auth_headers)
        assert r.status_code == 400, (bad, r.text)


def test_parse_topology_map_defaults_drops_bad_values():
    assert parse_topology_map_defaults(None) == {
        "range_preset": "today", "min_bytes": 1048576}
    assert parse_topology_map_defaults(
        {"range_preset": "bogus", "min_bytes": "lots"}) == {
        "range_preset": "today", "min_bytes": 1048576}
    assert parse_topology_map_defaults(
        '{"range_preset": "30d", "min_bytes": 5, "extra": 1}') == {
        "range_preset": "30d", "min_bytes": 5}
    stored = validate_user_setting(
        "topology_map_defaults", {"range_preset": "all", "min_bytes": -3})
    assert json.loads(stored) == {"range_preset": "all",
                                  "min_bytes": 1048576}


# --- RBAC ---------------------------------------------------------------

def test_map_rbac_junior_ok_nokey_403(client, auth_headers, geo_env):
    _seed_map_data()
    junior = _role_headers(client, auth_headers, "junior")
    for path, params in (("/api/v1/topology/map", _range_params()),
                         ("/api/v1/topology/geo", {"ip": HOME_IP})):
        r = client.get(path, params=params, headers=junior)
        assert r.status_code == 200, (path, r.text)
    r = client.post("/api/v1/topology/map/defaults",
                    json={"range_preset": "all"}, headers=junior)
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/roles", json={
        "name": "map-nokeys", "permissions": []}, headers=auth_headers)
    assert r.status_code == 201, r.text
    nokeys = _role_headers(client, auth_headers, "map-nokeys",
                           username="map_nokeys_user")
    for path, params in (("/api/v1/topology/map", _range_params()),
                         ("/api/v1/topology/geo", {"ip": HOME_IP})):
        r = client.get(path, params=params, headers=nokeys)
        assert r.status_code == 403, (path, r.text)
    r = client.get("/api/v1/topology/map", params=_range_params())
    assert r.status_code == 401


def test_vuln_updates_geo_endpoints(client, auth_headers, geo_env,
                                    monkeypatch):
    junior = _role_headers(client, auth_headers, "junior",
                           username="map_geo_junior")
    r = client.get("/api/v1/vuln-updates/geo", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "ready"  # dummy files present
    assert r.json()["attribution"] == "IP Geolocation by DB-IP"
    # Refresh is settings.edit: junior cannot, admin can (enqueue
    # stubbed — no broker in tests).
    r = client.post("/api/v1/vuln-updates/geo/refresh", headers=junior)
    assert r.status_code == 403, r.text
    import worker.tasks as tasks
    queued = []
    monkeypatch.setattr(
        tasks.refresh_geo_data, "delay",
        lambda **kwargs: queued.append(kwargs))
    r = client.post("/api/v1/vuln-updates/geo/refresh",
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "queued"
    assert queued and queued[0]["trigger"] == "manual"
    # Already downloading: 409.
    geo_svc._write_status_file({
        "downloading": True, "last_attempt_at": geo_svc._iso_now()})
    r = client.post("/api/v1/vuln-updates/geo/refresh",
                    headers=auth_headers)
    assert r.status_code == 409, r.text


# --- Beat schedule + route ----------------------------------------------

def test_geo_beat_schedule_and_route_present():
    from scheduler.beat_schedule import BEAT_SCHEDULE
    from worker.celery_app import celery_app
    live = celery_app.conf.beat_schedule
    for sched in (live, BEAT_SCHEDULE):
        assert "refresh-geo-data-monthly" in sched
        entry = sched["refresh-geo-data-monthly"]
        assert entry["task"] == "worker.celery_app.refresh_geo_data"
        cron = entry["schedule"]
        assert cron.day_of_month == {5}
        assert cron.hour == {4}
        assert cron.minute == {0}
    route = celery_app.conf.task_routes[
        "worker.celery_app.refresh_geo_data"]
    assert route == {"queue": "reports"}
    assert "worker.celery_app.refresh_geo_data" in celery_app.tasks
