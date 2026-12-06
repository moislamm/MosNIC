"""Traffic Applications/Domains rows carry flow_count + share (1.30.8).

Regression: overview() built top_apps/top_domains with bytes only —
no flow_count, no share — while the frontend TrafficApp/TrafficDomain
types promise both and the Applications/Domains tabs render
flow_count with toLocaleString(). The first real rollup therefore
crashed both tabs (ErrorBoundary) every time they opened. The
endpoint must now return flow_count (summed rollup flow_count) and
share (bytes / total bytes in the window) on every row, and the
frontend renders a missing value as '—' (see Traffic.test.tsx).
"""
from datetime import datetime, timedelta

from backend.app.database import SessionLocal
from backend.app.models import Device, FlowRecord, Setting, TrafficRollup5m
from backend.app.services import traffic as svc


def _enable():
    s = SessionLocal()
    try:
        row = s.query(Setting).filter(Setting.key == "traffic_enabled").first()
        if row is None:
            s.add(Setting(key="traffic_enabled", value="true"))
        else:
            row.value = "true"
        s.commit()
    finally:
        s.close()


def _seed_flows():
    """Real flow records through the aggregator: two HTTPS flows
    (443, 1000 + 2000 bytes) and one HTTP flow (80, 500 bytes)."""
    s = SessionLocal()
    try:
        now = datetime.utcnow()
        for ip, port, nbytes in (("192.168.1.10", 443, 1000),
                                 ("192.168.1.11", 443, 2000),
                                 ("192.168.1.12", 80, 500)):
            s.add(FlowRecord(
                src_ip=ip, dst_ip="93.184.216.34",
                dst_port=port, protocol=6, bytes=nbytes,
                packets=10, created_at=now, exporter_ip="192.168.1.1",
                flow_version="netflow5"))
        s.commit()
        svc.aggregate_traffic(s, force=True)
    finally:
        s.close()


def _seed_domain_rollups():
    """Rollup rows with domains, inserted directly: the aggregator
    only learns a domain from a syslog DNS/SNI match in the same
    5 minutes, which this test does not stage."""
    s = SessionLocal()
    try:
        now = datetime.utcnow().replace(second=0, microsecond=0)
        for domain, nbytes, flows in (("example.com", 4000, 4),
                                      ("example.org", 1000, 1)):
            s.add(TrafficRollup5m(
                bucket_5m=now, src_ip="192.168.1.10",
                dst_ip="93.184.216.34", dst_port=443, protocol=6,
                bytes=nbytes, packets=10, flow_count=flows,
                first_seen=now, last_seen=now,
                app_label="HTTPS (port guess)", app_source="port_guess",
                domain=domain, domain_source="dns"))
        s.commit()
    finally:
        s.close()


def test_applications_rows_carry_flow_count_and_share(client, auth_headers):
    """GET /traffic/applications: every row has flow_count (summed
    rollup flow_count for that app) and share (bytes / total bytes
    in the window), with exact values — never '—' and never invented."""
    _enable()
    _seed_flows()
    r = client.get("/api/v1/traffic/applications", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total_bytes"] == 3500
    apps = {a["app_label"]: a for a in body["applications"]}
    assert set(apps) == {"HTTPS (port guess)", "HTTP (port guess)"}
    https = apps["HTTPS (port guess)"]
    assert https["bytes"] == 3000
    assert https["flow_count"] == 2
    assert https["share"] == 3000 / 3500
    http = apps["HTTP (port guess)"]
    assert http["bytes"] == 500
    assert http["flow_count"] == 1
    assert http["share"] == 500 / 3500
    # Shares sum to the whole window.
    assert sum(a["share"] for a in body["applications"]) == 1.0


def test_overview_top_apps_and_domains_carry_flow_count_and_share(
        client, auth_headers):
    """GET /traffic/overview feeds the Overview tab's Top applications
    / Top domains tables (fmtPct on share) and the Dashboard widgets,
    so its rows must carry the same fields as /applications."""
    _enable()
    _seed_flows()
    _seed_domain_rollups()
    r = client.get("/api/v1/traffic/overview", headers=auth_headers)
    assert r.status_code == 200, r.text
    ov = r.json()
    assert ov["total_bytes"] == 3500 + 5000
    apps = {a["app_label"]: a for a in ov["top_apps"]}
    assert apps["HTTPS (port guess)"]["flow_count"] == 2 + 5
    assert apps["HTTPS (port guess)"]["bytes"] == 3000 + 5000
    assert apps["HTTPS (port guess)"]["share"] == 8000 / 8500
    assert apps["HTTP (port guess)"]["flow_count"] == 1
    assert apps["HTTP (port guess)"]["share"] == 500 / 8500
    domains = {d["domain"]: d for d in ov["top_domains"]}
    assert set(domains) == {"example.com", "example.org"}
    assert domains["example.com"]["flow_count"] == 4
    assert domains["example.com"]["share"] == 4000 / 8500
    assert domains["example.org"]["flow_count"] == 1
    assert domains["example.org"]["share"] == 1000 / 8500


def test_domains_endpoint_rows_carry_flow_count_and_share(
        client, auth_headers):
    """GET /traffic/domains: same contract as /applications."""
    _enable()
    _seed_domain_rollups()
    r = client.get("/api/v1/traffic/domains", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total_bytes"] == 5000
    domains = {d["domain"]: d for d in body["domains"]}
    assert domains["example.com"]["flow_count"] == 4
    assert domains["example.com"]["share"] == 4000 / 5000
    assert domains["example.org"]["flow_count"] == 1
    assert domains["example.org"]["share"] == 1000 / 5000


def test_device_traffic_top_apps_carry_flow_count_and_share(
        client, auth_headers):
    """GET /traffic/device/{id}: top_apps is the same TrafficApp
    shape — flow_count + share (of this device's outbound bytes)."""
    _enable()
    _seed_flows()
    s = SessionLocal()
    try:
        dev = Device(ip="192.168.1.10", hostname="laptop",
                     status="active")
        s.add(dev)
        s.commit()
        dev_id = str(dev.id)
    finally:
        s.close()
    r = client.get(f"/api/v1/traffic/device/{dev_id}",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["bytes_out"] == 1000
    assert len(body["top_apps"]) == 1
    app = body["top_apps"][0]
    assert app["app_label"] == "HTTPS (port guess)"
    assert app["bytes"] == 1000
    assert app["flow_count"] == 1
    assert app["share"] == 1.0
