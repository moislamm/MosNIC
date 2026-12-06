"""Seed discovery (A9, Round 2, Alembic 0022): SNMP / CDP / LLDP / WMI.

Covers, in order of strength:
  * BER codec pinned against hand-computed literal byte strings (an
    independent check — the fake-agent tests below reuse the module's
    own encoder, so they cannot catch a codec bug on their own).
  * Gating: with every toggle OFF nothing is probed (the SNMP/WMI
    functions raise if called); SNMP without a community probes
    nothing; CDP/LLDP without SNMP probe nothing; WMI without
    credentials probes nothing.
  * Live-ish behaviour against a fake UDP SNMP agent on localhost:
    sysDescr enrichment on the device row and CDP neighbours stored.
  * API: scan/profile/schedule toggles round-trip, profile inheritance
    at scan creation, settings secrets are masked on GET, neighbours
    endpoint shape + 404.
  * Migration 0022: offline --sql render to 0022 succeeds and contains
    the new columns/table (chain: 0017 -> 0022, merged by 0023).
"""
import socket
import subprocess
import sys
import threading  # noqa: F401  # kept: FakeUdpSocket uses socket.timeout
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"

from backend.app.database import SessionLocal  # noqa: E402
from backend.app.models import Device, Scan, Setting  # noqa: E402
from scanner.seed_discovery import (  # noqa: E402
    OID_CDP_BASE, OID_LLDP_BASE, OID_SYSDESCR, OID_SYSNAME,
    _decode_oid, _enc_int, _enc_oid, _enc_varbind, _read_tlv, _tlv,
    build_snmp_request, decode_snmp_response,
    effective_snmp_community, load_seed_config, run_seed_discovery_stage,
    seed_flags, snmp_get, snmp_walk,
)


# ---------------------------------------------------------------------------
# BER codec — literal byte strings, computed by hand (see the docstrings).
# ---------------------------------------------------------------------------

def test_build_get_request_matches_hand_computed_bytes():
    # GET sysDescr (1.3.6.1.2.1.1.1.0), community "public", request-id 1:
    #   30 26                          SEQUENCE len 38
    #     02 01 01                    version = 1 (v2c)
    #     04 06 7075626c6963           community "public"
    #     A0 19                        GET PDU len 25
    #       02 01 01                  request-id 1
    #       02 01 00                  error-status 0
    #       02 01 00                  error-index 0
    #       30 0E                      varbind list len 14
    #         30 0C                    varbind len 12
    #           06 08 2B06010201010100 OID 1.3.6.1.2.1.1.1.0 (10 bytes)
    #           05 00                  NULL (2 bytes)
    expected = bytes.fromhex(
        "3026" "020101" "04067075626c6963" "a019" "020101" "020100" "020100"
        "300e" "300c" "06082b06010201010100" "0500")
    assert build_snmp_request("public", [OID_SYSDESCR], request_id=1,
                              pdu_tag=0xA0) == expected


def test_decode_get_response_from_hand_computed_bytes():
    # GetResponse, request-id 1, sysDescr = "TestOS":
    #   30 2C  02 01 01  04 06 public  A2 1F  02 01 01  02 01 00  02 01 00
    #   30 14  30 12  06 08 2B06010201010100  04 06 546573744F53
    raw = bytes.fromhex(
        "302c" "020101" "04067075626c6963" "a21f" "020101" "020100" "020100"
        "3014" "3012" "06082b06010201010100" "0406546573744f53")
    rows = decode_snmp_response(raw, expect_request_id=1)
    assert rows == [(OID_SYSDESCR, "TestOS", 0x04)]


def test_decode_rejects_wrong_request_id_and_error_status():
    raw = bytes.fromhex(
        "302c" "020101" "04067075626c6963" "a21f" "020101" "020100" "020100"
        "3014" "3012" "06082b06010201010100" "0406546573744f53")
    with pytest.raises(ValueError):
        decode_snmp_response(raw, expect_request_id=99)
    # error-status 2 (noSuchName): same packet with the error-status
    # value byte 00 -> 02 (byte 20: tag 02 at 18, length 01 at 19).
    bad = bytearray(raw)
    bad[20] = 0x02
    with pytest.raises(ValueError, match="error-status 2"):
        decode_snmp_response(bytes(bad), expect_request_id=1)


def test_oid_encode_decode_roundtrip_including_multibyte_subidentifiers():
    for oid in ("1.3.6.1.2.1.1.1.0", "1.3.6.1.4.1.9.9.23.1.2.1.1.6",
                "1.0.8802.1.1.2.1.4.1.1.5", "1.3.6.1.2.1.1.2.0"):
        # _enc_oid returns a full TLV; strip tag+length to decode the content.
        tlv = _enc_oid(oid)
        assert tlv[0] == 0x06
        assert _decode_oid(tlv[2:]) == oid


# ---------------------------------------------------------------------------
# Community / config resolution (no packets involved).
# ---------------------------------------------------------------------------

def test_effective_community_rules():
    assert effective_snmp_community({"snmp_community": "secret"}) == "secret"
    assert effective_snmp_community(
        {"snmp_community": "", "snmp_use_default_community": True}) == "public"
    assert effective_snmp_community(
        {"snmp_community": "", "snmp_use_default_community": False}) is None
    assert effective_snmp_community({}) is None


def test_load_seed_config_reads_settings_rows(db):
    s = SessionLocal()
    try:
        s.add(Setting(key="snmp_community", value="comm-string"))
        s.add(Setting(key="snmp_use_default_community", value="true"))
        s.add(Setting(key="wmi_username", value="admin"))
        s.commit()
        cfg = load_seed_config(s)
        assert cfg["snmp_community"] == "comm-string"
        assert cfg["snmp_use_default_community"] is True
        assert cfg["wmi_username"] == "admin"
        assert cfg["wmi_password"] == ""
    finally:
        s.close()


def test_seed_flags_default_off_for_old_rows():
    class _OldScan:
        pass
    assert seed_flags(_OldScan()) == {"snmp": False, "cdp": False,
                                      "lldp": False, "wmi": False}


# ---------------------------------------------------------------------------
# Fake SNMP agent — IN-PROCESS, no real socket. The build environment's sandbox
# blocks UDP sendto (PermissionError), so the agent answers requests
# through a fake socket object substituted for _make_udp_socket (the
# module's socket factory). The literal-bytes tests above pin the BER
# codec independently, so reusing the module's encoder here only
# exercises the request/response + walk logic, not the codec.
# ---------------------------------------------------------------------------

def _encode_response(request_id, varbinds):
    vb_bytes = b"".join(
        _enc_varbind(oid, 0x04, val.encode()) if isinstance(val, str)
        else _enc_varbind(oid, 0x02, val.to_bytes(1, "big"))
        for oid, val in varbinds)
    pdu = _tlv(0xA2, _enc_int(request_id) + _enc_int(0) + _enc_int(0)
               + _tlv(0x30, vb_bytes))
    return _tlv(0x30, _enc_int(1) + _tlv(0x04, b"public") + pdu)


def _agent_response(table, data: bytes) -> bytes:
    """Answer one SNMP GET/GETNEXT request from the canned OID table:
    GET returns the canned value for the requested OID; GETNEXT returns
    the next OID in numeric order, or endOfMibView when there is none."""
    _t, msg, _ = _read_tlv(data, 0)
    pos = 0
    _t, _v, pos = _read_tlv(msg, pos)
    _t, _c, pos = _read_tlv(msg, pos)
    pdu_tag, pdu, _ = _read_tlv(msg, pos)
    ppos = 0
    _t, rid_b, ppos = _read_tlv(pdu, ppos)
    rid = int.from_bytes(rid_b, "big")
    _t, _e, ppos = _read_tlv(pdu, ppos)
    _t, _i, ppos = _read_tlv(pdu, ppos)
    _t, vbl, ppos = _read_tlv(pdu, ppos)
    # All requested OIDs (a GET carries one varbind per OID).
    asked_oids = []
    _vpos = 0
    while _vpos < len(vbl):
        _t, vb, _vpos = _read_tlv(vbl, _vpos)
        _t, oid_b, _ = _read_tlv(vb, 0)
        asked_oids.append(_decode_oid(oid_b))
    asked = asked_oids[0] if asked_oids else ""
    ordered = sorted(table, key=lambda o: tuple(int(p) for p in o.split(".")))
    if pdu_tag == 0xA0:  # GET — one value per requested OID
        return _encode_response(rid, [(o, table.get(o) or "") for o in asked_oids])
    nxt = [o for o in ordered
           if tuple(int(p) for p in o.split(".")) > tuple(int(p) for p in asked.split("."))]
    if not nxt:
        pdu = _tlv(0xA2, _enc_int(rid) + _enc_int(0) + _enc_int(0)
                   + _tlv(0x30, _tlv(0x30, _enc_oid(asked) + _tlv(0x82, b""))))
        return _tlv(0x30, _enc_int(1) + _tlv(0x04, b"public") + pdu)
    return _encode_response(rid, [(nxt[0], table[nxt[0]])])


class FakeUdpSocket:
    """Stand-in for a UDP socket: sendto() computes the agent's reply
    in-process, recvfrom() returns it. `sent` counts requests."""

    def __init__(self, table, sent: list):
        self.table = table
        self.sent = sent
        self._reply = b""

    def settimeout(self, _t):
        pass

    def sendto(self, data, _addr):
        self.sent.append(data)
        self._reply = _agent_response(self.table, data)
        return len(data)

    def recvfrom(self, _n):
        if not self._reply:
            raise socket.timeout("timed out")
        out, self._reply = self._reply, b""
        return out, ("127.0.0.1", 161)

    def close(self):
        pass


def _install_fake_agent(monkeypatch, table):
    """Substitute the SNMP socket factory with fake sockets answering
    from `table`. Returns the shared `sent` list (one entry per
    request) so tests can count attempts."""
    sent: list = []

    def _factory():
        return FakeUdpSocket(table, sent)

    monkeypatch.setattr("scanner.seed_discovery._make_udp_socket", _factory)
    return sent


def test_snmp_get_against_fake_agent(monkeypatch):
    table = {OID_SYSDESCR: "FakeOS 1.2", OID_SYSNAME: "fake-switch"}
    sent = _install_fake_agent(monkeypatch, table)
    vals = snmp_get("127.0.0.1", "public", [OID_SYSDESCR, OID_SYSNAME])
    assert vals[OID_SYSDESCR] == "FakeOS 1.2"
    assert vals[OID_SYSNAME] == "fake-switch"
    assert len(sent) == 1


def test_snmp_walk_stops_at_subtree_end(monkeypatch):
    table = {
        OID_CDP_BASE + ".6.1.1": "neighbour-switch",
        OID_CDP_BASE + ".8.1.1": "GigabitEthernet0/1",
        "1.3.6.1.4.1.9.9.23.1.2.1.2.1": "outside-subtree",
    }
    _install_fake_agent(monkeypatch, table)
    rows = snmp_walk("127.0.0.1", "public", OID_CDP_BASE)
    oids = [o for o, _ in rows]
    assert OID_CDP_BASE + ".6.1.1" in oids
    assert OID_CDP_BASE + ".8.1.1" in oids
    assert "1.3.6.1.4.1.9.9.23.1.2.1.2.1" not in oids


# ---------------------------------------------------------------------------
# Stage gating + enrichment (fake agent on localhost; the stage only
# probes hosts the scan discovered, so the "host" is 127.0.0.1 here —
# the stage itself does not re-validate scope, the runner does).
# ---------------------------------------------------------------------------

def _make_scan_db(db, **flags):
    s = SessionLocal()
    dev = Device(ip="127.0.0.1", hostname="fake-host", status="active")
    s.add(dev)
    scan = Scan(scan_type="quick", targets=["127.0.0.1"],
                status="pending", **flags)
    s.add(scan)
    s.commit()
    s.refresh(dev)
    s.refresh(scan)
    return s, dev, scan


def test_stage_all_off_sends_no_packets(monkeypatch, db):
    def _boom(*a, **k):
        raise AssertionError("no SNMP/WMI function may be called when all toggles are off")
    monkeypatch.setattr("scanner.seed_discovery.snmp_get", _boom)
    monkeypatch.setattr("scanner.seed_discovery.snmp_walk", _boom)
    monkeypatch.setattr("scanner.seed_discovery._wmi_query_host", _boom)
    s, _dev, scan = _make_scan_db(None)
    try:
        out = run_seed_discovery_stage(s, scan, [{"ip": "127.0.0.1", "ports": []}])
    finally:
        s.close()
    assert out["findings"] == 0
    assert out["attempts"] == {"snmp": 0, "cdp": 0, "lldp": 0, "wmi": 0}
    assert "no packets sent" in out["progress_note"]


def test_stage_snmp_on_without_community_sends_nothing(monkeypatch, db):
    def _boom(*a, **k):
        raise AssertionError("SNMP must not be probed without a community")
    monkeypatch.setattr("scanner.seed_discovery.snmp_get", _boom)
    s, _dev, scan = _make_scan_db(None, snmp_discovery=True)
    try:
        out = run_seed_discovery_stage(s, scan, [{"ip": "127.0.0.1", "ports": []}])
    finally:
        s.close()
    assert out["attempts"]["snmp"] == 0
    assert any("no community" in n for n in out["notes"])


def test_stage_cdp_without_snmp_sends_nothing(monkeypatch, db):
    def _boom(*a, **k):
        raise AssertionError("CDP must not probe without SNMP")
    monkeypatch.setattr("scanner.seed_discovery.snmp_walk", _boom)
    s, _dev, scan = _make_scan_db(None, cdp_discovery=True)
    try:
        out = run_seed_discovery_stage(s, scan, [{"ip": "127.0.0.1", "ports": []}])
    finally:
        s.close()
    assert out["attempts"]["cdp"] == 0
    assert any("need SNMP" in n for n in out["notes"])


def test_stage_wmi_without_credentials_sends_nothing(monkeypatch, db):
    def _boom(*a, **k):
        raise AssertionError("WMI must not be probed without credentials")
    monkeypatch.setattr("scanner.seed_discovery._wmi_query_host", _boom)
    s, _dev, scan = _make_scan_db(
        None, wmi_discovery=True)
    try:
        out = run_seed_discovery_stage(
            s, scan, [{"ip": "127.0.0.1",
                       "ports": [{"port": 135, "protocol": "tcp", "state": "open"}]}])
    finally:
        s.close()
    assert out["attempts"]["wmi"] == 0
    assert any("no Windows credentials" in n for n in out["notes"])


def test_stage_snmp_enriches_device_and_cdp_stores_neighbours(monkeypatch, db):
    table = {
        OID_SYSDESCR: "FakeOS 1.2",
        OID_SYSNAME: "fake-switch",
        "1.3.6.1.2.1.1.2.0": "1.3.6.1.4.1.9.1.1",
        OID_CDP_BASE + ".6.1.1": "neighbour-switch",
        OID_CDP_BASE + ".8.1.1": "GigabitEthernet0/1",
    }
    sent = _install_fake_agent(monkeypatch, table)
    s, dev, scan = _make_scan_db(None, snmp_discovery=True, cdp_discovery=True)
    try:
        s.add(Setting(key="snmp_community", value="public"))
        s.commit()
        out = run_seed_discovery_stage(
            s, scan, [{"ip": "127.0.0.1", "ports": []}])
        s.refresh(dev)
        from backend.app.models import DeviceNeighbour
        nbs = s.query(DeviceNeighbour).filter(
            DeviceNeighbour.device_id == dev.id).all()
    finally:
        s.close()
    assert out["attempts"]["snmp"] == 1
    assert out["attempts"]["cdp"] == 1
    assert dev.snmp_sysdescr == "FakeOS 1.2"
    assert dev.snmp_sysname == "fake-switch"
    assert dev.snmp_sysobjectid == "1.3.6.1.4.1.9.1.1"
    assert len(nbs) == 1
    assert nbs[0].protocol == "cdp"
    assert nbs[0].neighbour_name == "neighbour-switch"
    assert nbs[0].neighbour_port == "GigabitEthernet0/1"
    assert len(sent) >= 2  # one GET + at least one GETNEXT


def test_stage_wmi_with_creds_but_no_windows_ports_sends_nothing(monkeypatch, db):
    s, _dev, scan = _make_scan_db(None, wmi_discovery=True)
    try:
        s.add(Setting(key="wmi_username", value="admin"))
        s.add(Setting(key="wmi_password", value="secret"))
        s.commit()

        def _must_not_run(*a, **k):
            raise AssertionError("no 135/445 open — must not query")

        monkeypatch.setattr("scanner.seed_discovery._wmi_query_host", _must_not_run)
        out = run_seed_discovery_stage(
            s, scan, [{"ip": "127.0.0.1",
                       "ports": [{"port": 22, "protocol": "tcp", "state": "open"}]}])
    finally:
        s.close()
    assert out["attempts"]["wmi"] == 0


# ---------------------------------------------------------------------------
# API: toggles round-trip, profile inheritance, masked secrets, neighbours.
# ---------------------------------------------------------------------------

def test_scan_create_toggles_and_profile_inheritance(client, auth_headers):
    r = client.post("/api/v1/profiles", json={
        "name": "seed-prof", "scan_type": "quick",
        "snmp_discovery": True, "lldp_discovery": True}, headers=auth_headers)
    assert r.status_code == 201, r.text
    profile_id = r.json()["id"]
    assert r.json()["snmp_discovery"] is True
    assert r.json()["lldp_discovery"] is True
    assert r.json()["cdp_discovery"] is False
    # A scan from the profile inherits its toggles …
    r = client.post("/api/v1/scans", json={
        "targets": ["192.168.1.10"], "profile_id": profile_id},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["snmp_discovery"] is True
    assert r.json()["lldp_discovery"] is True
    assert r.json()["cdp_discovery"] is False
    assert r.json()["wmi_discovery"] is False
    # … unless the scan sets a toggle explicitly (explicit False wins).
    r = client.post("/api/v1/scans", json={
        "targets": ["192.168.1.10"], "profile_id": profile_id,
        "snmp_discovery": False, "wmi_discovery": True}, headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["snmp_discovery"] is False
    assert r.json()["wmi_discovery"] is True
    assert r.json()["lldp_discovery"] is True


def test_scan_create_defaults_all_off(client, auth_headers):
    r = client.post("/api/v1/scans", json={"targets": ["192.168.1.10"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    for f in ("snmp_discovery", "cdp_discovery", "lldp_discovery", "wmi_discovery"):
        assert r.json()[f] is False


def test_schedule_toggles_round_trip(client, auth_headers):
    r = client.post("/api/v1/schedules", json={
        "name": "seed-sched", "targets": ["192.168.1.0/24"],
        "schedule_type": "daily", "snmp_discovery": True, "wmi_discovery": True},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["snmp_discovery"] is True
    assert r.json()["wmi_discovery"] is True
    assert r.json()["cdp_discovery"] is False


def test_settings_secrets_are_masked_on_get(client, auth_headers):
    r = client.put("/api/v1/settings", json={
        "snmp_community": "comm-secret", "wmi_username": "admin",
        "wmi_password": "wmi-secret", "snmp_use_default_community": True},
        headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["snmp_community"] == "********"
    assert body["wmi_password"] == "********"
    assert body["wmi_username"] == "admin"
    assert body["snmp_use_default_community"] == "true"
    # The masked value round-trips as "keep stored": a second GET still
    # shows masked, and the stored value is not the mask itself.
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.json()["snmp_community"] == "********"
    s = SessionLocal()
    try:
        row = s.query(Setting).filter(Setting.key == "snmp_community").first()
        assert row is not None and row.value == "comm-secret"
    finally:
        s.close()


def test_settings_rejects_bad_seed_values(client, auth_headers):
    r = client.put("/api/v1/settings", json={"snmp_use_default_community": "maybe"},
                   headers=auth_headers)
    assert r.status_code == 400


def test_neighbours_endpoint_empty_and_404(client, auth_headers):
    r = client.get("/api/v1/devices/00000000-0000-0000-0000-000000000000/neighbours",
                   headers=auth_headers)
    assert r.status_code == 404
    # A device with no seed-discovery scan has no neighbours.
    s = SessionLocal()
    try:
        dev = Device(ip="192.168.1.99", hostname="plain", status="active")
        s.add(dev)
        s.commit()
        dev_id = str(dev.id)
    finally:
        s.close()
    r = client.get(f"/api/v1/devices/{dev_id}/neighbours", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == []


def test_device_out_carries_seed_fields(client, auth_headers):
    s = SessionLocal()
    try:
        dev = Device(ip="192.168.1.98", hostname="seeded", status="active",
                     snmp_sysdescr="FakeOS 1.2", snmp_sysname="fake-switch",
                     wmi_os_name="Windows Server 2022")
        s.add(dev)
        s.commit()
        dev_id = str(dev.id)
    finally:
        s.close()
    r = client.get(f"/api/v1/devices/{dev_id}", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["snmp_sysdescr"] == "FakeOS 1.2"
    assert body["snmp_sysname"] == "fake-switch"
    assert body["wmi_os_name"] == "Windows Server 2022"
    assert body["wmi_hostname"] is None


# ---------------------------------------------------------------------------
# Migration 0022: offline render to 0022 (chain 0017 -> 0022).
# ---------------------------------------------------------------------------

def test_migration_0022_renders_offline():
    # Offline render of just the 0017 -> 0022 step (the full-chain
    # render fails on pre-existing 000X, which calls sa.inspect(bind)
    # — see the project notes; that is not this migration's defect).
    env = dict(**__import__("os").environ)
    proc = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "0017:0022", "--sql"],
        cwd=str(BACKEND), capture_output=True, text=True, env=env, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    sql = proc.stdout
    assert "snmp_discovery" in sql
    assert "device_neighbours" in sql
    assert "wmi_hostname" in sql
