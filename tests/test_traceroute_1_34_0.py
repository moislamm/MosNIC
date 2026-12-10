"""Traceroute 1.34.0 policy/parser/stats/RBAC/migration/API gates."""
import importlib.util
import json
from pathlib import Path

import pytest
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, inspect as sa_inspect, text as sa_text

from backend.app.permissions import ALL_PERMISSIONS, BASE_ROLES
from scanner.traceroute_policy import classify_ip, validate_traceroute_request
from scanner.traceroute_runner import compute_stats, parse_reply, parse_traceroute_text

ROOT = Path(__file__).resolve().parents[1]


def test_policy_private_presets_and_bounds():
    out = validate_traceroute_request(
        "https://192.168.1.1/path", {"probes_per_hop": 10})
    assert out["probe_type"] == "https"
    assert out["transport"] == "tcp" and out["destination_port"] == 443
    assert out["destination_scope"] == "private"
    dns = validate_traceroute_request(
        "192.168.1.1", {"probe_type": "dns", "dns_transport": "tcp"})
    assert dns["transport"] == "tcp" and dns["destination_port"] == 53
    with pytest.raises(ValueError, match="6400"):
        validate_traceroute_request(
            "192.168.1.1", {"max_hops": 64, "probes_per_hop": 101})
    with pytest.raises(ValueError, match="one destination"):
        validate_traceroute_request("192.168.1.1,192.168.1.2", {})


def test_policy_public_gate_and_blocked():
    assert classify_ip("8.8.8.8") == "public"
    assert classify_ip("100.64.1.1") == "cgnat"
    with pytest.raises(ValueError, match="disabled"):
        validate_traceroute_request("8.8.8.8", {"probe_type": "https"})
    with pytest.raises(ValueError, match="confirmation"):
        validate_traceroute_request(
            "8.8.8.8", {"probe_type": "https"}, public_enabled=True)
    out = validate_traceroute_request(
        "8.8.8.8", {"probe_type": "https", "public_confirmed": True,
                    "confirm_destination": "8.8.8.8"},
        public_enabled=True)
    assert out["destination_scope"] == "public"
    for blocked in ("127.0.0.1", "169.254.1.1", "224.0.0.1", "::1", "fe80::1"):
        with pytest.raises(ValueError):
            validate_traceroute_request(blocked, {})


def test_ipv6_explicit_no_fallback():
    out = validate_traceroute_request(
        "fd00::1", {"address_family": "ipv6", "probe_type": "icmp"})
    assert out["address_family"] == "ipv6"
    with pytest.raises(ValueError, match="IPv6 was selected"):
        validate_traceroute_request(
            "192.168.1.1", {"address_family": "ipv6"})


def test_stats_and_import_and_parser():
    stats = compute_stats([10.0, 14.0, 12.0], 10)
    assert stats["received"] == 3 and stats["loss_pct"] == 70.0
    assert stats["avg_ms"] == 12.0 and stats["jitter_ms"] == 3.0
    rows = parse_traceroute_text(
        " 1  gateway (192.168.1.1)  1.2 ms\n 2  *\n")
    assert rows[0]["extra"]["responder_ip"] == "192.168.1.1"
    assert rows[1]["value"] == "2:*"
    assert parse_reply(b"\x81\x00\x00\x00\x12\x34\x00\x01", "ipv6", 58)["terminal"]


def test_rbac_248():
    assert len(ALL_PERMISSIONS) == len(set(ALL_PERMISSIONS)) == 263
    assert "traceroute.run" in BASE_ROLES["junior"]["permissions"]
    assert "traceroute.run.public" not in BASE_ROLES["junior"]["permissions"]
    assert "traceroute.delete" not in BASE_ROLES["senior"]["permissions"]
    assert "traceroute.delete" in BASE_ROLES["manager"]["permissions"]


def test_migration_0052():
    path = ROOT / "backend/alembic/versions/0052_traceroute_1_34.py"
    spec = importlib.util.spec_from_file_location("mig_0052", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert (mod.revision, mod.down_revision) == ("0052", "0051")
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, name VARCHAR(100), permissions JSON)"))
        for i, name in enumerate(("junior", "senior", "manager", "superadmin")):
            stale = [k for k in BASE_ROLES[name]["permissions"]
                     if k not in mod.ALL_KEYS]
            conn.execute(sa_text("INSERT INTO roles VALUES (:id,:name,:p)"),
                         {"id": str(i + 1) * 32, "name": name,
                          "p": json.dumps(stale)})

    def run(direction):
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    getattr(mod, direction)()

    run("upgrade")
    assert {"traceroute_runs", "traceroute_hops"} <= set(
        sa_inspect(engine).get_table_names())
    with engine.connect() as conn:
        got = {r[0]: json.loads(r[1]) for r in conn.execute(
            sa_text("SELECT name, permissions FROM roles"))}
    for name in got:
        assert sorted(got[name]) == sorted(BASE_ROLES[name]["permissions"])
    run("downgrade")
    assert "traceroute_runs" not in sa_inspect(engine).get_table_names()


def test_api_disabled_then_public_refused(client, auth_headers):
    r = client.post("/api/v1/traceroute/runs", headers=auth_headers,
                    json={"target": "192.168.1.1",
                          "options": {"probe_type": "icmp"}})
    assert r.status_code == 403, r.text
    r = client.put("/api/v1/settings", headers=auth_headers,
                   json={"traceroute_enabled": "true"})
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/traceroute/runs", headers=auth_headers,
                    json={"target": "8.8.8.8",
                          "options": {"probe_type": "https",
                                      "public_confirmed": True,
                                      "confirm_destination": "8.8.8.8"}})
    assert r.status_code == 400 and "disabled" in r.text
