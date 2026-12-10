"""Visual traceroute geo map: classification, filters, path endpoint,
owner scope, delete/bulk gates, incremental persistence hook."""
import uuid
from datetime import datetime, timedelta

import pytest

from backend.app.database import SessionLocal
from backend.app.models import User, engine_result_model, engine_run_model
from backend.app.services.traceroute_path import (
    classify_hop, hop_matches, parse_filters, run_matches)

HOPS = [
    {"ttl": 1, "responder_ip": "192.168.1.1", "scope": "private",
     "is_private": True, "loss_pct": 0, "avg_ms": 1.0},
    {"ttl": 2, "responder_ip": None, "scope": "silent",
     "loss_pct": 100, "avg_ms": None},
    {"ttl": 3, "responder_ip": "100.64.1.1", "scope": "cgnat",
     "is_private": True, "loss_pct": 0, "avg_ms": 5.0},
    {"ttl": 4, "responder_ip": "203.0.113.9", "scope": "public",
     "asn": "64500", "asn_org": "Example Transit", "city": "London",
     "country_code": "GB", "country_name": "United Kingdom",
     "latitude": 51.5, "longitude": -0.12, "geo_placement": "city",
     "loss_pct": 10, "avg_ms": 20.0},
    {"ttl": 5, "responder_ip": "198.51.100.7", "scope": "public",
     "asn": "64501", "asn_org": "Example Cloud", "city": None,
     "country_code": "FR", "country_name": "France",
     "latitude": 46.6, "longitude": 2.5, "geo_placement": "country",
     "loss_pct": 0, "avg_ms": 35.0, "is_destination": True},
    {"ttl": 6, "responder_ip": "198.51.100.8", "scope": "public",
     "asn": "64501", "asn_org": "Example Cloud", "loss_pct": 0,
     "avg_ms": 36.0},
]


def test_classification_never_invents_positions():
    classes = [classify_hop(h) for h in HOPS]
    assert [c["plotted"] for c in classes] == [False, False, False, True, True, False]
    assert classes[0]["placement"] == "not_applicable"  # private
    assert "silent" in classes[1]["reason"]
    assert "CGNAT" in classes[2]["reason"]
    assert classes[3]["placement"] == "city"
    assert classes[4]["placement"] == "country"
    assert classes[5]["placement"] == "unknown"  # public no-geo


def test_filter_validation_plain_language():
    for raw in ({"ip": "not-an-ip"}, {"subnet": "999.0.0.0/24"},
                {"asn": "ASx"}, {"protocol": "gre"}, {"status": "done"},
                {"reached": "maybe"}, {"min_loss": "101"},
                {"min_latency": "-1"}, {"min_loss": "50", "max_loss": "10"},
                {"hop_scope": "weird"}):
        with pytest.raises(ValueError):
            parse_filters(raw)
    assert parse_filters({"asn": "AS64500"})["asn"] == "64500"


def test_hop_filter_matching():
    def shown(raw):
        f = parse_filters(raw)
        return [h["ttl"] for h in HOPS if hop_matches(h, f)]
    assert shown({"asn": "64501"}) == [5, 6]
    assert shown({"isp": "transit"}) == [4]
    assert shown({"country": "france"}) == [5]
    assert shown({"city": "london"}) == [4]
    assert shown({"ip": "203.0.113.0/24"}) == [4]
    assert shown({"subnet": "198.51.100.0/24"}) == [5, 6]
    assert shown({"min_loss": "5"}) == [2, 4]
    assert shown({"max_latency": "21"}) == [1, 3, 4]
    assert shown({"hop_scope": "silent"}) == [2]
    assert shown({"hop_scope": "no-geo"}) == [6]
    assert shown({"hop_scope": "country-only"}) == [5]
    assert shown({"destination_only": "true"}) == [5]
    assert shown({"keyword": "example cloud"}) == [5, 6]


def _make_run(db, owner_id, *, target="example.com", status="completed",
              probe="https", reached=True, created=None, hops=HOPS):
    run_model = engine_run_model("traceroute")
    result_model = engine_result_model("traceroute")
    run = run_model(
        id=uuid.uuid4(), target=target, status=status,
        options={"destination_input": target,
                 "destination_ip": "198.51.100.7", "probe_type": probe,
                 "destination_port": 443, "transport": "tcp",
                 "source_label": "This MosNIC server",
                 "summary": {"reached": reached, "hop_count": 6,
                             "asn_path": ["64500", "64501"],
                             "geo_attribution": "IP Geolocation by DB-IP"}},
        created_by=owner_id, archived=False)
    if created:
        run.created_at = created
    db.add(run)
    db.flush()
    for hop in hops:
        db.add(result_model(
            id=uuid.uuid4(), run_id=run.id, kind="hop",
            value=f"{hop['ttl']}:{hop['responder_ip'] or '*'}",
            source=probe, extra=dict(hop)))
    db.commit()
    return run


def _enable(client, headers):
    r = client.put("/api/v1/settings", headers=headers,
                   json={"traceroute_enabled": "true"})
    assert r.status_code == 200, r.text


def _admin_id(db):
    return db.query(User).filter(User.username == "admin").first().id


def test_runs_list_filters_and_path_endpoint(client, auth_headers):
    _enable(client, auth_headers)
    db = SessionLocal()
    try:
        admin = _admin_id(db)
        run = _make_run(db, admin)
        _make_run(db, admin, target="other.example", probe="icmp",
                  reached=False, hops=HOPS[:2],
                  created=datetime.utcnow() - timedelta(days=3))
        run_id = str(run.id)
    finally:
        db.close()

    def targets(params):
        r = client.get("/api/v1/traceroute/runs", headers=auth_headers,
                       params=params)
        assert r.status_code == 200, r.text
        return [row["target"] for row in r.json()]

    assert targets({"destination": "example.com"}) == ["example.com"]
    assert targets({"protocol": "icmp"}) == ["other.example"]
    assert targets({"status": "completed", "reached": "true"}) == ["example.com"]
    assert targets({"reached": "false"}) == ["other.example"]
    assert targets({"asn": "AS64501"}) == ["example.com"]
    assert targets({"isp": "Example Transit"}) == ["example.com"]
    assert targets({"country": "GB"}) == ["example.com"]
    assert targets({"city": "London"}) == ["example.com"]
    assert targets({"ip": "203.0.113.0/24"}) == ["example.com"]
    assert targets({"min_loss": "5", "hop_scope": "public"}) == ["example.com"]
    assert targets({"max_latency": "2"}) == ["example.com", "other.example"] or \
        set(targets({"max_latency": "2"})) == {"example.com", "other.example"}
    recent = (datetime.utcnow() - timedelta(days=1)).isoformat() + "Z"
    assert targets({"from": recent}) == ["example.com"]
    r = client.get("/api/v1/traceroute/runs", headers=auth_headers,
                   params={"ip": "bogus"})
    assert r.status_code == 400 and "subnet" in r.text
    # Non-traceroute engines refuse traceroute filters loudly.
    r = client.get("/api/v1/harvester/runs", headers=auth_headers,
                   params={"asn": "64500"})
    assert r.status_code in (400, 403), r.text

    r = client.get(f"/api/v1/traceroute/runs/{run_id}/path",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["counts"] == {"total": 6, "shown": 6, "filtered_out": 0,
                              "plotted": 2, "not_plotted": 4}
    assert body["asn_path"] == ["64500", "64501"]
    assert body["geo_attribution"] == "IP Geolocation by DB-IP"
    r = client.get(f"/api/v1/traceroute/runs/{run_id}/path",
                   headers=auth_headers, params={"isp": "cloud"})
    body = r.json()
    assert body["counts"]["shown"] == 2
    assert body["counts"]["filtered_out"] == 4
    r = client.get(f"/api/v1/traceroute/runs/{run_id}/path",
                   headers=auth_headers, params={"asn": "nope"})
    assert r.status_code == 400


def test_owner_scope_and_delete_gates(client, auth_headers):
    _enable(client, auth_headers)
    r = client.post("/api/v1/users", headers=auth_headers, json={
        "username": "junior-geo", "email": "jg@example.com",
        "password": "Str0ngPass!", "role": "junior"})
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": "junior-geo", "password": "Str0ngPass!"})
    junior = {"Authorization": f"Bearer {r.json()['access_token']}"}
    db = SessionLocal()
    try:
        admin = _admin_id(db)
        run = _make_run(db, admin)
        running = _make_run(db, admin, target="running.example",
                            status="running")
        run_id, running_id = str(run.id), str(running.id)
    finally:
        db.close()
    # Junior cannot see or delete the admin's run (owner scope).
    r = client.get(f"/api/v1/traceroute/runs/{run_id}/path", headers=junior)
    assert r.status_code == 404, r.text
    r = client.get("/api/v1/traceroute/runs", headers=junior,
                   params={"destination": "example.com"})
    assert r.status_code == 200 and r.json() == []
    r = client.delete(f"/api/v1/traceroute/runs/{run_id}", headers=junior)
    assert r.status_code in (403, 404), r.text
    # Bulk delete is superadmin-only.
    r = client.post("/api/v1/traceroute/runs/bulk-delete", headers=junior,
                    json={"ids": [run_id], "confirmation": "DELETE"})
    assert r.status_code == 403, r.text
    # Running runs are skipped by bulk delete, completed deleted.
    r = client.post("/api/v1/traceroute/runs/bulk-delete",
                    headers=auth_headers,
                    json={"ids": [run_id, running_id],
                          "confirmation": "DELETE"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["deleted"] == 1 and len(body["skipped"]) == 1
    # Single delete refuses a running run.
    r = client.delete(f"/api/v1/traceroute/runs/{running_id}",
                      headers=auth_headers)
    assert r.status_code == 400 and "Cancel" in r.text


def test_run_matches_destination_subnet_without_hop():
    class Run:
        target = "example.com"
        status = "completed"
        options = {"destination_ip": "198.51.100.7",
                   "probe_type": "https", "summary": {"reached": False}}
    f = parse_filters({"ip": "198.51.100.0/24"})
    assert run_matches(Run(), [], f)


def test_incremental_hop_hook_and_enrich_placement():
    from scanner.traceroute_runner import enrich_hops
    rows = enrich_hops(
        [{"ttl": 1, "responder_ip": "192.168.1.1", "latencies": [1.0],
          "reply_types": ["icmp-time-exceeded"], "is_destination": False}],
        {"probes_per_hop": 1, "probe_type": "icmp", "reverse_dns": False,
         "address_family": "ipv4"})
    assert rows[0]["extra"]["geo_placement"] == "not_applicable"
    assert rows[0]["extra"]["scope"] == "private"
