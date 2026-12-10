"""Agent A tests — Deep Discovery 1.27.0 backend services + API.

Pure-logic tests (no DB): netmask/subnet derivation incl. the /23
/25 /26 regression (another service bug), edge honesty (flow never
upgrades), correlation merge/conflict rules (incl. NO conflict type
auto-resolves), OPNsense firewall parsing/analysis from fixtures
(never live credentials), change-diff rules, vault round-trip +
masked reads + no secret in captured logs.

HTTP tests: topology views + children, correlation review queue,
firewall detail RBAC (junior denied rule contents), neighbour
capture (API-key only). The Agent A routers are mounted here only
if the coordinator has not already wired them into main.py (the
mount is idempotent — see _mount_agent_a_routers).
"""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import uuid

import pytest

from backend.app.database import Base, SessionLocal, engine
from backend.app.models import (
    ArpEntry, CorrelationConflict, Device, DeviceInterface,
    DeviceNeighbour, DeviceRoute, EngineCredential, FirewallRule,
    FirewallNat, FirewallVpn, FlowRecord, Role, Setting, User,
)
from backend.app.services.seed import seed_profiles

# ---------------------------------------------------------------------------
# Pure logic: topology derivation
# ---------------------------------------------------------------------------
from backend.app.services.discovery_topology import (
    classify_evidence, merge_evidence, netmask_to_prefix, parse_ip_prefix,
    subnet_of)
from backend.app.services.correlation import (
    AUTO_RESOLVE_FLAGS, choose_value, classify_mac_ip_change,
    confidence_for, precedence_rank, should_auto_resolve)
from backend.app.services.discovery_changes import diff_snapshots
from backend.app.services.firewall import (
    analyse_rules, fingerprint_firewall, nat_without_matching_rule,
    parse_opnsense_nat, parse_opnsense_rules, parse_opnsense_vpn,
    vpn_down_findings)
from backend.app.services.credentials import (
    create_discovery_credential, decrypt_credential, masked_out,
    select_credentials, try_credentials_in_order,
    validate_discovery_kind)


def test_netmask_prefix_regression():
    # another service bug: never hardcode /24. /23 /25 /26 must survive.
    assert netmask_to_prefix("255.255.254.0") == 23
    assert netmask_to_prefix("255.255.255.128") == 25
    assert netmask_to_prefix("255.255.255.192") == 26
    assert netmask_to_prefix("255.255.255.0") == 24
    assert netmask_to_prefix("/23") == 23
    assert netmask_to_prefix(25) == 25
    assert netmask_to_prefix("garbage") is None
    assert netmask_to_prefix("255.0.255.0") is None  # non-contiguous
    assert netmask_to_prefix(None) is None


def test_subnet_derivation_never_defaults_to_24():
    assert subnet_of("192.168.1.5", 23) == "192.168.1.0/23"
    assert subnet_of("192.168.1.200", 25) == "192.168.1.128/25"
    assert subnet_of("10.0.0.9", 26) == "10.0.0.0/26"
    # No mask known -> /32 host, never a silently-assumed /24.
    assert subnet_of("192.168.1.5", None) == "192.168.1.5/32"
    assert subnet_of("not-an-ip", 24) is None
    assert parse_ip_prefix("192.168.1.5/24") == ("192.168.1.5", 24)
    assert parse_ip_prefix("192.168.1.5") == ("192.168.1.5", None)


def test_edge_honesty_flow_never_upgrades():
    assert classify_evidence({"cdp"}) == ("confirmed", "solid", "CDP/LLDP")
    assert classify_evidence({"lldp"})[0] == "confirmed"
    assert classify_evidence({"fdb"})[0] == "confirmed"
    assert classify_evidence({"arp"}) == ("inferred", "dashed",
                                          "inferred — ARP only")
    assert classify_evidence({"flow"}) == ("observed", "dotted",
                                           "observed traffic")
    # Flow added to an ARP-only link: still INFERRED, never confirmed.
    assert classify_evidence(merge_evidence({"arp"}, {"flow"}))[0] == "inferred"
    assert classify_evidence(merge_evidence({"flow"}, {"arp"}))[0] == "inferred"
    # Flow added to a confirmed link: stays confirmed (it was already).
    assert classify_evidence(merge_evidence({"cdp"}, {"flow"}))[0] == "confirmed"


# ---------------------------------------------------------------------------
# Pure logic: correlation rules
# ---------------------------------------------------------------------------

def test_correlation_confidence_and_precedence():
    assert confidence_for("wmi") == "high"
    assert confidence_for("snmp") == "high"
    assert confidence_for("neighbours") == "high"
    assert confidence_for("arp-sync") == "medium"
    assert confidence_for("dhcp") == "medium"
    assert confidence_for("nmap") == "low"
    assert confidence_for("flow") == "low"
    assert confidence_for("banner") == "low"
    assert precedence_rank("wmi") > precedence_rank("snmp")
    assert precedence_rank("snmp") > precedence_rank("neighbours")
    assert precedence_rank("neighbours") > precedence_rank("arp-sync")
    assert precedence_rank("arp-sync") > precedence_rank("nmap")
    assert precedence_rank("nmap") > precedence_rank("sweep")
    assert precedence_rank("sweep") > precedence_rank("banner")
    assert precedence_rank("banner") > precedence_rank("flow")


def test_choose_value_agreement_wins_then_precedence_then_recency():
    now = datetime.now(timezone.utc)
    # Two independent sources agree -> agreement wins even over WMI alone.
    picked = choose_value([
        {"value": "host-a", "source_engine": "nmap", "seen_at": now},
        {"value": "host-a", "source_engine": "dns", "seen_at": now},
        {"value": "host-b", "source_engine": "wmi", "seen_at": now},
    ])
    assert picked["value"] == "host-a"
    assert picked["reason"] == "agreement"
    # No agreement -> higher precedence wins (WMI over SNMP).
    picked = choose_value([
        {"value": "Windows 11", "source_engine": "wmi", "seen_at": now},
        {"value": "Linux", "source_engine": "snmp", "seen_at": now},
    ])
    assert picked["value"] == "Windows 11"
    assert picked["reason"] == "precedence"
    assert len(picked["losers"]) == 1  # losers are kept, never deleted
    # Same-confidence AND same-precedence tie -> recency wins.
    picked = choose_value([
        {"value": "old", "source_engine": "dhcp",
         "seen_at": now - timedelta(days=2)},
        {"value": "new", "source_engine": "dhcp",
         "seen_at": now},
    ])
    assert picked["value"] == "new"


def test_no_conflict_type_auto_resolves():
    for ctype in AUTO_RESOLVE_FLAGS:
        assert AUTO_RESOLVE_FLAGS[ctype] is False
        assert should_auto_resolve(ctype) is False
        assert should_auto_resolve(ctype, {}) is False
        # Even an explicit per-type flag dict without the type stays OFF.
        assert should_auto_resolve(ctype, {"other_type": True}) is False


def test_mac_ip_anchor_rules():
    # Same MAC, new IP -> mac_moved_ip (low), never a new device.
    r = classify_mac_ip_change("AA:BB:CC:00:00:01", "AA:BB:CC:00:00:01",
                               "192.168.1.10", "192.168.1.11")
    assert r == {"conflict_type": "mac_moved_ip", "field": "ip",
                 "severity": "low"}
    # New MAC on a known IP, old MAC seen <24h -> high.
    r = classify_mac_ip_change("AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02",
                               "192.168.1.10", "192.168.1.10",
                               datetime.now(timezone.utc) - timedelta(hours=2))
    assert r["conflict_type"] == "ip_changed_mac"
    assert r["severity"] == "high"
    # Old MAC seen long ago -> medium.
    r = classify_mac_ip_change("AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02",
                               "192.168.1.10", "192.168.1.10",
                               datetime.now(timezone.utc) - timedelta(days=5))
    assert r["severity"] == "medium"
    assert classify_mac_ip_change("AA:BB:CC:00:00:01", "AA:BB:CC:00:00:01",
                                  "192.168.1.10", "192.168.1.10") is None


# ---------------------------------------------------------------------------
# Pure logic: firewall parsing + analysis (fixtures, never live creds)
# ---------------------------------------------------------------------------

OPNSENSE_RULES = {"rows": [
    {"uuid": "r1", "action": "pass", "source": "any",
     "destination": "any", "destination_port": "any", "protocol": "any",
     "descr": "allow all", "enabled": "1", "log": "0", "hit_count": 5},
    {"uuid": "r2", "action": "pass", "source": "any",
     "destination": "192.168.1.1", "destination_port": "443",
     "protocol": "tcp", "descr": "wan https", "enabled": "1", "log": "1",
     "hit_count": 12},
    {"uuid": "r3", "action": "pass", "source": "192.168.1.0/24",
     "destination": "192.168.1.0/24", "destination_port": "80",
     "protocol": "tcp", "descr": "lan web", "enabled": "1", "log": "1",
     "hit_count": 0},
    {"uuid": "r4", "action": "pass", "source": "192.168.1.0/24",
     "destination": "192.168.1.0/24", "destination_port": "80",
     "protocol": "tcp", "descr": "lan web dup", "enabled": "1", "log": "1",
     "hit_count": 0},
    {"uuid": "r5", "action": "pass", "source": "192.168.1.0/24",
     "destination": "8.8.8.8", "destination_port": "53",
     "protocol": "udp", "descr": "dns", "enabled": "0", "log": "1",
     "hit_count": 0},
]}


def test_opnsense_rule_parsing_shapes():
    rules = parse_opnsense_rules(OPNSENSE_RULES)
    assert len(rules) == 5
    assert rules[0]["action"] == "allow"  # pass -> allow
    assert rules[0]["order_index"] == 0  # order is data
    assert rules[4]["enabled"] is False
    # Dict-keyed-by-uuid shape is accepted too.
    keyed = parse_opnsense_rules(
        {"aaa": {"uuid": "aaa", "action": "block", "source": "any",
                 "destination": "any"}})
    assert len(keyed) == 1 and keyed[0]["action"] == "deny"
    with pytest.raises(ValueError):
        parse_opnsense_rules("not-a-payload")


def test_firewall_analysis_flags():
    rules = parse_opnsense_rules(OPNSENSE_RULES)
    findings = analyse_rules(rules, unused_days=30)
    by_template = {}
    for f in findings:
        by_template.setdefault(f["template_id"], []).append(f["rule_uuid"])
    assert by_template["firewall-any-any-rule"] == ["r1"]
    assert by_template["firewall-wan-management"] == ["r2"]
    # r4 is shadowed by r3 (same match, earlier) and a duplicate.
    assert "r4" in by_template["firewall-shadowed-rule"]
    assert "r4" in by_template["firewall-duplicate-rule"]
    # r3/r4 have 0 hits and never hit -> unused; r1 has hits -> not.
    assert set(by_template["firewall-unused-rule"]) == {"r3", "r4"}
    # r1 has logging off.
    assert by_template["firewall-logging-off"] == ["r1"]
    # r5 is disabled but still present.
    assert by_template["firewall-disabled-rule"] == ["r5"]
    # NAT with no matching allow rule is flagged; one matching is not.
    nats = parse_opnsense_nat({"rows": [
        {"uuid": "n1", "type": "dnat", "source": "any",
         "destination": "203.0.113.1", "target": "192.168.1.50",
         "destination_port": "8443"},
        {"uuid": "n2", "type": "dnat", "source": "any",
         "destination": "203.0.113.1", "target": "192.168.1.50",
         "destination_port": "80"},
    ]})
    nat_findings = nat_without_matching_rule(nats, rules)
    # r1 is any-any allow, so both NATs match it — no finding. With
    # only the narrow rules, n1 (8443) has no match.
    assert nat_findings == []
    narrow = [r for r in rules if r["rule_uuid"] != "r1"]
    nat_findings = nat_without_matching_rule(nats, narrow)
    assert [f["nat_id"] for f in nat_findings] == ["n1"]
    # VPN down is a finding; up is not.
    vpns = parse_opnsense_vpn({"rows": [
        {"tunnel_id": "t1", "type": "ipsec", "peer": "203.0.113.9",
         "status": "down"},
        {"tunnel_id": "t2", "type": "wireguard", "peer": "10.8.0.2",
         "status": "established"},
    ]})
    assert vpns[1]["status"] == "up"
    assert [f["tunnel_id"] for f in vpn_down_findings(vpns)] == ["t1"]


def test_firewall_fingerprint_never_guesses():
    assert fingerprint_firewall("OPNsense 24.7", "OPNsense") == "opnsense"
    assert fingerprint_firewall("pfSense 2.7", "pfSense") == "pfsense"  # 1.31.0 multi-vendor
    assert fingerprint_firewall("Linux", "Login") == "unknown"
    assert fingerprint_firewall() == "unknown"


# ---------------------------------------------------------------------------
# Pure logic: change diff
# ---------------------------------------------------------------------------

def test_diff_snapshots_rules():
    old = {
        "interfaces": {"em0": {"status": "up", "speed": 1000,
                               "duplex": "full"}},
        "vlans": {"10": {"name": "LAN", "ports": ["em0"]}},
        "routes": {"0.0.0.0": {"gateway": "192.168.1.1",
                              "protocol": "static"}},
        "neighbours": {("lldp", "192.168.1.2"): {
            "ip": "192.168.1.2", "local_port": "em0"}},
        "firewall_rules": {"r1": {"source": "any", "action": "allow"}},
        "firewall_vpn": {"t1": {"status": "up", "peer": "203.0.113.9"}},
        "firmware": "OPNsense 24.7",
    }
    new = {
        "interfaces": {"em0": {"status": "down", "speed": 1000,
                               "duplex": "full"}},
        "vlans": {"10": {"name": "LAN", "ports": ["em0"]},
                  "20": {"name": "GUEST", "ports": []}},
        "routes": {"0.0.0.0": {"gateway": "192.168.1.1",
                              "protocol": "static"}},
        "neighbours": {},
        "firewall_rules": {},
        "firewall_vpn": {"t1": {"status": "down", "peer": "203.0.113.9"}},
        "firmware": "OPNsense 24.7",
    }
    changes = diff_snapshots(old, new, device_label="fw")
    by_type = {c["change_type"]: c for c in changes}
    assert by_type["port_down"]["severity"] == "medium"
    assert by_type["vlan_changed"]["severity"] == "medium"
    assert by_type["neighbour_changed"]["severity"] == "medium"
    # Removed firewall rule is HIGH; VPN down is HIGH.
    assert by_type["firewall_rule_changed"]["severity"] == "high"
    assert by_type["vpn_down"]["severity"] == "high"
    assert diff_snapshots(old, old) == []


# ---------------------------------------------------------------------------
# Vault helpers (DB-backed, in-memory SQLite via the module fixture)
# ---------------------------------------------------------------------------

def _mount_agent_a_routers():
    """Mount the Agent A routers on the main app only if the
    coordinator has not already wired them (idempotent)."""
    from backend.app.api.v1 import correlation as corr
    from backend.app.api.v1 import firewall_detail, neighbour_capture
    from backend.app.main import app
    existing = {r.path for r in app.routes}
    for mod, tag in ((corr, "correlation"),
                     (firewall_detail, "firewall-detail"),
                     (neighbour_capture, "neighbour-capture")):
        if not any(p in existing for p in
                   (f"/api/v1{r.path}" for r in mod.router.routes)):
            app.include_router(mod.router, prefix="/api/v1", tags=[tag])


def _db():
    return SessionLocal()


def _headers_for(client, username, password="Str0ngPass!"):
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _set_setting(db, key, value):
    row = db.query(Setting).filter(Setting.key == key).first()
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value
    db.commit()


@pytest.fixture(scope="module")
def env():
    """One fresh schema + four role users + seeded devices, for the
    HTTP tests in this module."""
    _mount_agent_a_routers()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    s = SessionLocal()
    seed_profiles(s)
    s.close()
    from fastapi.testclient import TestClient
    from backend.app.main import app
    with TestClient(app) as client:
        r = client.post("/api/v1/setup", json={
            "username": "admin", "email": "admin@example.com",
            "password": "Str0ngPass!"})
        assert r.status_code in (200, 201), r.text
        headers = {"superadmin": _headers_for(client, "admin")}
        for role in ("junior", "senior", "manager"):
            username = f"dd_{role}"
            r = client.post("/api/v1/users", json={
                "username": username, "email": f"{username}@example.com",
                "password": "Str0ngPass!", "role": role},
                headers=headers["superadmin"])
            assert r.status_code == 201, r.text
            headers[role] = _headers_for(client, username)
        s = _db()
        sw = Device(ip="192.168.1.2", hostname="switch-1",
                    mac_address="AA:BB:CC:00:00:02", status="active",
                    device_type="switch")
        host = Device(ip="192.168.1.10", hostname="laptop",
                      mac_address="AA:BB:CC:00:00:0A", status="active",
                      device_type="workstation")
        fw = Device(ip="192.168.1.1", hostname="opnsense",
                    mac_address="AA:BB:CC:00:00:01", status="active",
                    device_type="firewall")
        s.add_all([sw, host, fw])
        s.flush()
        ids = {"switch": str(sw.id), "host": str(host.id),
               "firewall": str(fw.id)}
        # Neighbour advertisement switch -> host (CONFIRMED).
        s.add(DeviceNeighbour(
            device_id=sw.id, neighbour_ip="192.168.1.10",
            neighbour_name="laptop", neighbour_port="eth0",
            local_port="Gi0/1", protocol="lldp",
            link_type="confirmed", source="snmp"))
        # Switch interfaces (one per port) + a /23 route on the fw.
        s.add(DeviceInterface(
            device_id=sw.id, if_index=1, name="Gi0/1", status="up",
            ip_addresses=["192.168.1.2/23"], vlan_id=10))
        s.add(DeviceInterface(
            device_id=sw.id, if_index=2, name="Gi0/2", status="up",
            ip_addresses=[], vlan_id=10))
        s.add(DeviceInterface(
            device_id=fw.id, if_index=1, name="em0", status="up",
            ip_addresses=["192.168.1.1/23"], vlan_id=10))
        s.add(DeviceRoute(device_id=fw.id, destination="192.168.1.0",
                          netmask="255.255.254.0",
                          gateway="192.168.1.1", protocol="connected"))
        # ARP binding for the host (INFERRED evidence) + a flow
        # host -> switch (OBSERVED only, never upgrades).
        s.add(ArpEntry(ip="192.168.1.10",
                       mac="AA:BB:CC:00:00:0A",
                       source_id=uuid.UUID("00000000-0000-0000-0000-000000000000")))
        s.add(FlowRecord(src_ip="192.168.1.10", dst_ip="192.168.1.2",
                         src_port=1234, dst_port=443, protocol=6,
                         bytes=1000, packets=10, flow_version="netflow9"))
        # One firewall rule + one down VPN tunnel.
        s.add(FirewallRule(device_id=fw.id, rule_uuid="r1",
                           order_index=0, source="any", destination="any",
                           service="", port="any", protocol="any",
                           action="allow", enabled=True, log=False,
                           hit_count=5, description="allow all",
                           vendor="opnsense"))
        s.add(FirewallVpn(device_id=fw.id, tunnel_id="t1",
                          kind="ipsec", peer="203.0.113.9",
                          status="down"))
        s.commit()
        s.close()
        yield {"client": client, "headers": headers, "ids": ids}
    Base.metadata.drop_all(bind=engine)


def test_vault_round_trip_masked_and_no_secret_in_logs(env, caplog):
    import logging
    s = _db()
    cred = create_discovery_credential(
        s, name="dd-test-snmp", kind="snmp_v3",
        secret="SuperSecretAuthPass123",
        identifiers={"username": "snmpuser"})
    assert cred.fingerprint and len(cred.fingerprint) == 12
    assert cred.secret_encrypted != "SuperSecretAuthPass123"
    out = masked_out(cred)
    assert out["secret"] == "********"
    assert "SuperSecretAuthPass123" not in str(out)
    assert decrypt_credential(cred) == "SuperSecretAuthPass123"
    with caplog.at_level(logging.INFO):
        picked, result = try_credentials_in_order(
            s, "snmp_v3", lambda secret, c: secret == "SuperSecretAuthPass123",
            username="admin")
    assert picked is not None and picked.id == cred.id
    assert result is True
    assert "SuperSecretAuthPass123" not in caplog.text
    # Try-in-order: a failing first credential falls through.
    create_discovery_credential(
        s, name="dd-test-snmp-bad", kind="snmp_v3",
        secret="wrong-pass", identifiers={"username": "bad"})
    picked, _ = try_credentials_in_order(
        s, "snmp_v3", lambda secret, c: secret == "SuperSecretAuthPass123",
        username="admin")
    assert picked is not None and picked.name == "dd-test-snmp"
    # Unknown kind is a loud error, never a silent empty list.
    with pytest.raises(ValueError):
        validate_discovery_kind("telnet")
    with pytest.raises(ValueError):
        select_credentials(s, "telnet")
    s.close()


def test_topology_views(env):
    client, headers, ids = env["client"], env["headers"], env["ids"]
    h = headers["superadmin"]
    r = client.get("/api/v1/topology", headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["view"] == "combined"
    kinds = {(e["kind"]) for e in body["edges"]}
    assert "neighbour" in kinds
    # L2: neighbour (confirmed) + inferred edges, no subnet nodes.
    r = client.get("/api/v1/topology?view=l2", headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["view"] == "l2"
    assert not any(n.get("type") == "subnet" for n in body["nodes"])
    conf = [e for e in body["edges"] if e["kind"] == "neighbour"]
    assert conf and all(e["confidence"] == "confirmed"
                        for e in conf)
    assert all(e["style"] == "solid" for e in conf)
    # L3: subnet nodes derived from the /23 route (NOT /24).
    r = client.get("/api/v1/topology?view=l3", headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    subnets = [n for n in body["nodes"] if n.get("type") == "subnet"]
    assert subnets, body["nodes"]
    assert all(n["subnet"] == "192.168.1.0/23" for n in subnets), subnets
    assert not any(n["subnet"] == "192.168.1.0/24" for n in subnets)
    # Flow edge is OBSERVED and only between known devices.
    flow_edges = [e for e in body["edges"] if e["kind"] == "flow"]
    assert flow_edges and all(e["confidence"] == "observed"
                              and e["style"] == "dotted"
                              for e in flow_edges)
    # Bad view is a 400, not a silent default.
    r = client.get("/api/v1/topology?view=sideways", headers=h)
    assert r.status_code == 400


def test_topology_children(env):
    client, headers, ids = env["client"], env["headers"], env["ids"]
    h = headers["superadmin"]
    # Switch -> ports + devices on each port.
    r = client.get(f"/api/v1/topology/{ids['switch']}/children", headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["node_type"] == "switch"
    assert any(c["type"] == "interface" for c in body["children"])
    assert any(c["type"] == "device" for c in body["children"])
    # Firewall -> zones/interfaces/VPN.
    r = client.get(f"/api/v1/topology/{ids['firewall']}/children", headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["node_type"] == "firewall"
    assert any(c["type"] == "vpn" for c in r.json()["children"])
    # Subnet -> devices in it (slash-free node id: a literal '/' in
    # a path parameter does not survive routing).
    r = client.get("/api/v1/topology/subnet:192.168.1.0-23/children",
                   headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["node_type"] == "subnet"
    assert len(r.json()["children"]) >= 2
    # Endpoint -> empty list + the plain message.
    r = client.get(f"/api/v1/topology/{ids['host']}/children", headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["children"] == []
    assert r.json()["notice"] == "endpoint — nothing further"
    # Unknown node -> 404.
    r = client.get("/api/v1/topology/not-a-node/children", headers=h)
    assert r.status_code == 404


def test_correlation_queue_and_resolve(env):
    client, headers, ids = env["client"], env["headers"], env["ids"]
    s = _db()
    _set_setting(s, "correlation_enabled", "true")
    # Seed one open conflict.
    conflict = CorrelationConflict(
        device_id=uuid.UUID(ids["host"]), conflict_type="hostname_mismatch",
        field="hostname",
        values={"nmap": "laptop", "wmi": "LAPTOP-01"},
        sources=["nmap", "wmi"], severity="low", status="open")
    s.add(conflict)
    s.commit()
    cid = str(conflict.id)
    s.close()
    h_admin, h_junior = headers["superadmin"], headers["junior"]
    # Toggle OFF 403s even for list.
    s = _db()
    _set_setting(s, "correlation_enabled", "false")
    s.close()
    r = client.get("/api/v1/correlation/conflicts", headers=h_admin)
    assert r.status_code == 403
    s = _db()
    _set_setting(s, "correlation_enabled", "true")
    s.close()
    # Junior can view the queue but cannot resolve.
    r = client.get("/api/v1/correlation/conflicts", headers=h_junior)
    assert r.status_code == 200, r.text
    assert any(c["id"] == cid for c in r.json())
    r = client.post(f"/api/v1/correlation/conflicts/{cid}/resolve",
                    json={"action": "accept_new"}, headers=h_junior)
    assert r.status_code == 403
    # Dismiss without a reason is a 400.
    r = client.post(f"/api/v1/correlation/conflicts/{cid}/resolve",
                    json={"action": "dismiss"}, headers=h_admin)
    assert r.status_code == 400
    # Dismiss with a reason works and is audit-logged (status flips).
    r = client.post(f"/api/v1/correlation/conflicts/{cid}/resolve",
                    json={"action": "dismiss", "reason": "stale WMI name"},
                    headers=h_admin)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "dismissed"
    # Resolving twice is a 400.
    r = client.post(f"/api/v1/correlation/conflicts/{cid}/resolve",
                    json={"action": "keep_old"}, headers=h_admin)
    assert r.status_code == 400
    # Re-correlate now (whole inventory) returns a run summary.
    r = client.post("/api/v1/correlation/re-correlate", json={},
                    headers=h_admin)
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "completed"
    assert r.json()["devices_checked"] >= 3
    assert r.json()["conflicts_resolved_auto"] == 0  # auto-resolve OFF
    # Export is CSV.
    r = client.get("/api/v1/correlation/export", headers=h_admin)
    assert r.status_code == 200 and "text/csv" in r.headers["content-type"]


def test_firewall_detail_rbac(env):
    client, headers, ids = env["client"], env["headers"], env["ids"]
    s = _db()
    _set_setting(s, "firewall_enabled", "true")
    s.close()
    fw = ids["firewall"]
    h_admin, h_junior = headers["superadmin"], headers["junior"]
    # Junior sees existence/interfaces/up-down, never rule contents.
    r = client.get(f"/api/v1/firewall/{fw}", headers=h_junior)
    assert r.status_code == 200, r.text
    assert r.json()["rule_count"] == 1
    assert "rules" not in r.json()
    for path in ("rules", "nat", "vpn", "objects", "analysis", "export"):
        r = client.get(f"/api/v1/firewall/{fw}/{path}", headers=h_junior)
        assert r.status_code == 403, (path, r.text)
    # Senior+ sees rule contents; every view is audit-logged.
    r = client.get(f"/api/v1/firewall/{fw}/rules", headers=h_admin)
    assert r.status_code == 200, r.text
    assert len(r.json()) == 1
    assert r.json()[0]["rule_uuid"] == "r1"
    s = _db()
    from backend.app.models import AuditLog
    assert (s.query(AuditLog)
            .filter(AuditLog.action == "firewall_rule_viewed").count() >= 1)
    s.close()
    r = client.get(f"/api/v1/firewall/{fw}/analysis", headers=h_admin)
    assert r.status_code == 200, r.text
    templates = {f["template_id"] for f in r.json()["findings"]}
    assert "firewall-any-any-rule" in templates
    assert "firewall-logging-off" in templates


def test_neighbour_capture_api_key_only(env):
    client, headers, ids = env["client"], env["headers"], env["ids"]
    s = _db()
    _set_setting(s, "neighbours_enabled", "true")
    s.close()
    h_admin = headers["superadmin"]
    # A JWT is refused: the helper is a machine, it needs an API key.
    r = client.post("/api/v1/neighbours/capture", json={
        "device_ip": "192.168.1.2", "protocol": "lldp", "neighbours": [
            {"name": "laptop", "address": "192.168.1.10",
             "local_port": "Gi0/1", "remote_port": "eth0"}]},
        headers=h_admin)
    assert r.status_code == 403, r.text
    # Create an API key (owner's full permissions) and post with it.
    r = client.post("/api/v1/api-keys", json={"name": "capture-helper",
                                              "scopes": []}, headers=h_admin)
    assert r.status_code == 201, r.text
    key = r.json()["api_key"]
    key_headers = {"Authorization": f"Bearer {key}"}
    r = client.post("/api/v1/neighbours/capture", json={
        "device_ip": "192.168.1.2", "protocol": "lldp", "neighbours": [
            {"name": "laptop", "address": "192.168.1.10",
             "local_port": "Gi0/1", "remote_port": "eth0"}]},
        headers=key_headers)
    assert r.status_code == 201, r.text
    assert r.json()["source"] == "capture-lldp"
    assert r.json()["count"] == 1
    # Status now says capture is installed.
    r = client.get("/api/v1/neighbours/capture/status", headers=h_admin)
    assert r.status_code == 200, r.text
    assert r.json()["capture_installed"] is True
    # A neighbour with neither name nor address is a 400, and a
    # faked raw-capture claim is impossible: the source is always
    # capture-* from this endpoint.
    r = client.post("/api/v1/neighbours/capture", json={
        "device_ip": "192.168.1.2", "protocol": "cdp",
        "neighbours": [{"local_port": "Gi0/1"}]}, headers=key_headers)
    assert r.status_code == 400


def test_updates_rows_include_deep_discovery(env):
    """One Updates row per Deep Discovery method (§1) — via the
    generic engine section in _data_sources (one row per ENGINE_SPECS
    entry), NOT a second deep_* set: duplicating them would put two
    rows per method on the Updates page."""
    from backend.app.services.vuln_updates import _data_sources
    rows = _data_sources(None, None, {})
    keys = [r["key"] for r in rows]
    assert not any(k.startswith("deep_") for k in keys)
    for slug in ("snmp", "neighbours", "wmi", "sweep", "zeroconf",
                 "banner", "flow", "correlation", "firewall"):
        assert keys.count(slug) == 1, slug
    by_key = {r["key"]: r for r in rows}
    # No run recorded yet -> never_run, never green.
    for slug in ("neighbours", "wmi", "sweep", "zeroconf", "banner",
                 "flow", "correlation", "firewall"):
        assert by_key[slug]["status"] == "never_run", slug
