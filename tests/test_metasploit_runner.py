"""Metasploit runner tests: catalogue + tier allowlist, module
selection, output parsing, stage runs with a fake msfrpc framework,
framework-unreachable loud failure, and the full scan pipeline.

No live Metasploit, nmap, Redis or Postgres is needed: the msfrpc
client is replaced with FakeMsfRpc (scripted console output +
sessions), nmap with a fake script that writes a canned XML file
(same pattern as tests/test_pentest_backend.py). What SQLite cannot
prove (only live Postgres / a real msfrpc daemon can): the 0004 DDL
against real Postgres (covered in test_pentest_backend.py) and a
real msfconsole run — those are the deploy worker's live passes.
"""
import uuid
from pathlib import Path

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    Device, MetasploitSession, Scan, ScanStatus, VulnerabilityFinding,
)
from scanner.metasploit_modules import (
    MODULE_CATALOGUE, entries_for_mode, get_entry, post_entries_for_platform,
    select_modules,
)
from scanner.metasploit_policy import (
    check_module_allowed, module_kind, validate_metasploit_request,
)
from scanner.metasploit_rpc import (
    MsfRpcClient, MsfRpcError, MsfRpcUnreachable, _decode, _encode,
)
from scanner.metasploit_runner import (
    parse_module_output, run_metasploit_stage,
)
from scanner.nmap_runner import TargetValidationError

ROOT = Path(__file__).resolve().parents[1]

FAKE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.95">
<host><status state="up"/><address addr="192.168.1.10" addrtype="ipv4"/>
<hostnames><hostname name="win10.local" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" product="Microsoft Windows" version="10"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsFTPd" version="2.3.4"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.52"/></port>
</ports></host>
<runstats><finished time="1793000001" elapsed="1.00" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""

FAKE_NMAP = """#!/usr/bin/env python3
import sys
argv = sys.argv[1:]
out = argv[argv.index("-oX") + 1]
with open(out, "w") as f:
    f.write(open(%r).read())
print("Nmap scan report for 192.168.1.10")
"""

# Canned msfconsole output per check module (keyed by module path).
CANNED_CHECK_OUTPUT = {
    "auxiliary/scanner/smb/smb_ms17_010": (
        "[*] 192.168.1.10:445 - Checking for MS17-010...\n"
        "[+] 192.168.1.10:445 - Host is likely VULNERABLE to MS17-010!\n"
        "[*] Scanned 1 of 1 hosts (100% complete)\n"),
    "auxiliary/scanner/smb/smb_version": (
        "[*] 192.168.1.10:445 - SMB Version: NT LM 0.12 (SMBv1)\n"),
    "auxiliary/scanner/ssh/ssh_version": (
        "[*] 192.168.1.10:22 - SSH version: OpenSSH_8.9p1\n"),
    "auxiliary/scanner/ftp/ftp_version": (
        "[*] 192.168.1.10:21 - FTP Banner: 220 (vsFTPd 2.3.4)\n"),
    "auxiliary/scanner/ssl/ssl_version": (
        "[*] 192.168.1.10:443 - TLSv1.2 accepted\n"),
    "auxiliary/scanner/http/http_version": (
        "[*] 192.168.1.10:80 - Server: Apache/2.4.52\n"),
    "auxiliary/scanner/http/options": (
        "[+] 192.168.1.10:80 - Allow: GET, HEAD, POST, OPTIONS\n"),
    "post/windows/gather/enum_applications": (
        "[*] Enumerating applications...\n"
        "[*]   Google Chrome 120.0\n[*]   Microsoft Office 2019\n"),
    "post/linux/gather/enum_system": (
        "[*] Hostname: web01\n[*] OS: Ubuntu 22.04\n[*] Kernel: 5.15.0\n"),
}


class FakeMsfRpc:
    """Stands in for scanner.metasploit_rpc.MsfRpcClient: scripted
    console output per module, sessions that open after an exploit
    `run -j`, and a record of every call the runner made."""

    instances: list = []

    def __init__(self, *args, unreachable=False, fail_login=False, **kwargs):
        self.unreachable = unreachable
        self.fail_login = fail_login
        self.logins = 0
        self.writes: list[str] = []
        self.session_stops: list[str] = []
        self.meterpreter_cmds: list[tuple[str, str]] = []
        self.shell_writes: list[tuple[str, str]] = []
        self._pending = ""
        self._armed: dict = {}
        self._next_sid = 1
        self._current_module: str | None = None
        FakeMsfRpc.instances.append(self)

    def login(self):
        if self.unreachable:
            raise MsfRpcUnreachable("Cannot reach Metasploit RPC at http://metasploit:55553")
        if self.fail_login:
            raise MsfRpcError("Metasploit RPC authentication failed")
        self.logins += 1
        return "fake-token"

    def console_create(self):
        if self.unreachable:
            raise MsfRpcUnreachable("Cannot reach Metasploit RPC")
        return "0"

    def console_write(self, console_id, data):
        self.writes.append(data)
        for line in data.splitlines():
            if line.startswith("use "):
                self._current_module = line[4:].strip()
            if line.startswith("set RHOSTS "):
                self._rhosts = line.split()[-1]
        if "run -j" in data and self._current_module:
            # Exploit ran: arm a NEW session on the RHOSTS target (a
            # fresh id each time — msf never reuses the id of a live
            # session, and the runner only accepts unseen ids).
            entry = get_entry(self._current_module) or {}
            stype = "meterpreter" if "meterpreter" in str(entry.get("payload")) else "shell"
            sid = str(self._next_sid)
            self._next_sid += 1
            self._armed[sid] = {
                "session_host": getattr(self, "_rhosts", "192.168.1.10"),
                "target_host": getattr(self, "_rhosts", "192.168.1.10"),
                "type": stype,
                "via_exploit": self._current_module,
                "info": "WIN10" if entry.get("platform") == "windows" else "web01"}
            self._pending = "[*] Exploit running as background job\n"
        elif self._current_module:
            self._pending = CANNED_CHECK_OUTPUT.get(self._current_module, "")

    def console_read(self, console_id):
        out, self._pending = self._pending, ""
        return {"data": out, "busy": False, "prompt": "msf6 > "}

    def console_destroy(self, console_id):
        pass

    def session_list(self):
        return dict(self._armed)

    def meterpreter_run_single(self, session_id, command):
        self.meterpreter_cmds.append((session_id, command))
        return {"sysinfo": "Computer: WIN10\nOS: Windows 10 (Build 19045)",
                "getuid": "Server username: NT AUTHORITY\\SYSTEM"}.get(command, "")

    def shell_write(self, session_id, data):
        self.shell_writes.append((session_id, data))

    def shell_read(self, session_id):
        return "uid=0(root) gid=0(root)\nLinux web01 5.15.0\nweb01\n"

    def session_stop(self, session_id):
        self.session_stops.append(session_id)
        self._armed.pop(session_id, None)


class ExplodingMsfRpc:
    """Fails the test if it is ever constructed — the runner must
    never be invoked when metasploit_checks is off."""

    def __init__(self, *args, **kwargs):
        raise AssertionError("Metasploit runner must not be invoked (default-off)")


def _hosts_445_22_21_80():
    return [{"ip": "192.168.1.10", "ports": [
        {"port": 445, "protocol": "tcp", "state": "open", "service": "microsoft-ds"},
        {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh"},
        {"port": 21, "protocol": "tcp", "state": "open", "service": "ftp"},
        {"port": 80, "protocol": "tcp", "state": "open", "service": "http"},
    ]}]


def _make_scan(db, *, mode="check", confirmed=False, confirm_target=None,
               targets=("192.168.1.10",)):
    scan = Scan(scan_type="standard", targets=list(targets),
                status=ScanStatus.RUNNING, metasploit_checks=True,
                metasploit_mode=mode, metasploit_confirmed=confirmed,
                metasploit_confirm_target=confirm_target)
    db.add(scan)
    db.commit()
    return scan


# --- MessagePack codec -------------------------------------------------------

def test_msgpack_round_trip():
    values = [None, True, False, 0, 1, -1, 127, -32, 255, 65535,
              2 ** 32, -2 ** 31, 2 ** 62, 3.14, "", "hello",
              b"\x00\xff binary", [], [1, "two", None],
              {}, {"a": 1, "b": [True, None]},
              {"result": "success", "token": "abc123"}]
    for v in values:
        assert _decode(_encode(v)) == v, v


def test_msgpack_rejects_unsupported_type():
    with pytest.raises(TypeError):
        _encode(object())


# --- Catalogue -----------------------------------------------------------------

def test_catalogue_is_short_curated_and_classifiable():
    assert 10 <= len(MODULE_CATALOGUE) <= 15, len(MODULE_CATALOGUE)
    for entry in MODULE_CATALOGUE:
        for key in ("module", "name", "description", "risk", "tiers",
                    "ports", "services", "severity", "plain_summary"):
            assert key in entry, (entry["module"], key)
        assert entry["severity"] in ("critical", "high", "medium", "low", "info")
        assert entry["risk"] in ("low", "medium", "high")
        # Every module + payload classifies via the policy (no unknowns).
        module_kind(entry["module"])
        if entry.get("payload"):
            assert module_kind(entry["payload"]) == "payload"
        # No destructive module names anywhere in the catalogue.
        for frag in ("wipe", "destroy", "delete", "format", "ransom",
                     "kill_disk", "disk_wipe"):
            assert frag not in entry["module"].lower()
        # Every finding summary names its host.
        assert "{host}" in entry["plain_summary"]
    # Tiers are consistent: check entries are auxiliary only; post is full only.
    for entry in MODULE_CATALOGUE:
        kind = module_kind(entry["module"])
        if "check" in entry["tiers"]:
            assert kind == "auxiliary", entry["module"]
        if kind == "post":
            assert entry["tiers"] == ("full",), entry["module"]
        if kind == "exploit":
            assert entry.get("requires_check"), entry["module"]
            assert entry.get("payload"), entry["module"]


def test_tier_allowlist_per_catalogue_module():
    """Policy gate vs catalogue tiers: check rejects exploit/payload/
    post, prove allows exploit+payload but not post, full allows all."""
    for entry in MODULE_CATALOGUE:
        module = entry["module"]
        for mode in ("check", "prove", "full"):
            if mode in entry["tiers"]:
                check_module_allowed(mode, module)
                if entry.get("payload"):
                    check_module_allowed(mode, entry["payload"])
            else:
                with pytest.raises(ValueError):
                    check_module_allowed(mode, module)
    # Destructive modules are rejected in EVERY tier, even full.
    for mode in ("check", "prove", "full"):
        with pytest.raises(ValueError):
            check_module_allowed(mode, "post/windows/gather/disk_wipe")
        with pytest.raises(ValueError):
            check_module_allowed(mode, "exploit/windows/smb/ms17_010_format")
    assert entries_for_mode("check") and all(
        module_kind(e["module"]) == "auxiliary" for e in entries_for_mode("check"))
    assert not any(module_kind(e["module"]) == "post"
                   for e in entries_for_mode("prove"))
    assert post_entries_for_platform("windows") == tuple(
        e for e in MODULE_CATALOGUE if e["module"] == "post/windows/gather/enum_applications")
    assert post_entries_for_platform("linux") == tuple(
        e for e in MODULE_CATALOGUE if e["module"] == "post/linux/gather/enum_system")


def test_confirm_target_matching_gate():
    # Exact match and IP-in-target-CIDR both confirm; anything else does not.
    validate_metasploit_request(mode="prove", confirmed=True,
                                confirm_target="192.168.1.10",
                                targets=["192.168.1.0/24"],
                                metasploit_checks=True)
    for bad in (None, "192.168.2.10", "8.8.8.8"):
        with pytest.raises(ValueError):
            validate_metasploit_request(mode="prove", confirmed=True,
                                        confirm_target=bad,
                                        targets=["192.168.1.0/24"],
                                        metasploit_checks=True)
    with pytest.raises(ValueError):
        validate_metasploit_request(mode="full", confirmed=False,
                                    confirm_target="192.168.1.10",
                                    targets=["192.168.1.10"],
                                    metasploit_checks=True)


# --- Module selection ----------------------------------------------------------

def test_select_modules_is_data_driven_from_discovered_ports():
    hosts = _hosts_445_22_21_80()
    check_plan = {(i["host"], i["entry"]["module"]) for i in select_modules(hosts, "check")}
    assert ("192.168.1.10", "auxiliary/scanner/smb/smb_ms17_010") in check_plan
    assert ("192.168.1.10", "auxiliary/scanner/smb/smb_version") in check_plan
    assert ("192.168.1.10", "auxiliary/scanner/ssh/ssh_version") in check_plan
    assert ("192.168.1.10", "auxiliary/scanner/ftp/ftp_version") in check_plan
    assert ("192.168.1.10", "auxiliary/scanner/http/http_version") in check_plan
    # No exploit / post modules in the check plan.
    assert not any(m.startswith("exploit/") or m.startswith("post/")
                   for _, m in check_plan)
    # Prove plan adds the two exploits; full plan is check+prove (post
    # modules are per-session, never in the host plan).
    prove_plan = {m for _, m in
                  {(i["host"], i["entry"]["module"]) for i in select_modules(hosts, "prove")}}
    assert "exploit/windows/smb/ms17_010_eternalblue" in prove_plan
    assert "exploit/unix/ftp/vsftpd_234_backdoor" in prove_plan
    assert not any(m.startswith("post/") for m in prove_plan)
    # Closed ports and UDP ports select nothing.
    closed = [{"ip": "192.168.1.11", "ports": [
        {"port": 445, "protocol": "tcp", "state": "closed", "service": "microsoft-ds"},
        {"port": 53, "protocol": "udp", "state": "open", "service": "domain"}]}]
    assert select_modules(closed, "check") == []
    assert select_modules([], "check") == []


# --- Output parsing ------------------------------------------------------------

def test_parse_module_output_positive_and_negative():
    smb_check = get_entry("auxiliary/scanner/smb/smb_ms17_010")
    pos, ev = parse_module_output(
        smb_check, CANNED_CHECK_OUTPUT["auxiliary/scanner/smb/smb_ms17_010"])
    assert pos and any("VULNERABLE" in e for e in ev)
    neg, ev = parse_module_output(
        smb_check, "[*] 192.168.1.10:445 - Host is NOT vulnerable.\n")
    assert not neg and ev == []
    # Old OpenSSH flags; current does not.
    ssh = get_entry("auxiliary/scanner/ssh/ssh_version")
    assert parse_module_output(ssh, "[*] x - SSH version: OpenSSH_6.6p1\n")[0]
    assert not parse_module_output(ssh, "[*] x - SSH version: OpenSSH_8.9p1\n")[0]
    # vsFTPd 2.3.4 flags; a current banner does not.
    ftp = get_entry("auxiliary/scanner/ftp/ftp_version")
    assert parse_module_output(ftp, CANNED_CHECK_OUTPUT["auxiliary/scanner/ftp/ftp_version"])[0]
    assert not parse_module_output(ftp, "[*] x - FTP Banner: 220 (vsFTPd 3.0.3)\n")[0]
    # HTTP options: TRACE/PUT/DELETE listed -> positive; safe list -> negative.
    opts = get_entry("auxiliary/scanner/http/options")
    assert parse_module_output(opts, "[+] x - Allow: GET, HEAD, POST, TRACE\n")[0]
    assert not parse_module_output(
        opts, CANNED_CHECK_OUTPUT["auxiliary/scanner/http/options"])[0]


# --- Stage runs with the fake framework -----------------------------------------

def test_run_check_stage_stores_findings_no_sessions(client, monkeypatch):
    db = SessionLocal()
    try:
        dev = Device(ip="192.168.1.10", hostname="win10.local", status="active")
        db.add(dev)
        scan = _make_scan(db, mode="check")
        scan_id = scan.id
        fake = FakeMsfRpc()
        out = run_metasploit_stage(db, scan, _hosts_445_22_21_80(), client=fake)
        assert out["findings"] == 3, out  # ms17_010 + smb_version + ftp_version
        assert out["sessions"] == 0
        assert out["modules_run"] == 6, out  # 6 check entries selected
        assert "Metasploit (check)" in out["progress_note"]
        assert fake.logins == 1
        # No exploit was ever attempted in the check tier.
        assert not any("use exploit/" in w for w in fake.writes)
        rows = db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.scan_id == scan_id).all()
        assert len(rows) == 3
        assert {r.source for r in rows} == {"metasploit"}
        assert all(r.session_id is None for r in rows)  # check-only: unproven
        assert all(r.plain_summary and "192.168.1.10" in r.plain_summary
                   for r in rows)
        by_module = {r.module: r for r in rows}
        assert by_module["auxiliary/scanner/smb/smb_ms17_010"].severity == "critical"
        assert by_module["auxiliary/scanner/smb/smb_ms17_010"].reference == "CVE-2017-0144"
        assert "VULNERABLE" in (by_module["auxiliary/scanner/smb/smb_ms17_010"].description or "")
        assert by_module["auxiliary/scanner/ftp/ftp_version"].severity == "critical"
        # The scan's live output holds the raw module output (detail view).
        assert "VULNERABLE to MS17-010" in (scan.live_output or "")
    finally:
        db.close()


def test_run_prove_stage_opens_session_and_records_proof(client):
    db = SessionLocal()
    try:
        dev = Device(ip="192.168.1.10", hostname="win10.local", status="active")
        db.add(dev)
        scan = _make_scan(db, mode="prove", confirmed=True,
                          confirm_target="192.168.1.10")
        scan_id = scan.id
        fake = FakeMsfRpc()
        out = run_metasploit_stage(db, scan, _hosts_445_22_21_80(), client=fake)
        # 3 check findings + 2 proven exploits (ms17_010 + vsftpd).
        assert out["findings"] == 5, out
        assert out["sessions"] == 2, out
        assert any("use exploit/windows/smb/ms17_010_eternalblue" in w for w in fake.writes)
        assert any("use exploit/unix/ftp/vsftpd_234_backdoor" in w for w in fake.writes)
        # Bind payloads, not reverse: no LHOST is ever set.
        assert not any("set LHOST" in w for w in fake.writes)
        assert any("set PAYLOAD windows/meterpreter/bind_tcp" in w for w in fake.writes)
        rows = db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.scan_id == scan_id).all()
        proven = [r for r in rows if r.session_id is not None]
        assert len(proven) == 2
        assert {r.module for r in proven} == {
            "exploit/windows/smb/ms17_010_eternalblue",
            "exploit/unix/ftp/vsftpd_234_backdoor"}
        assert all("session" in (r.plain_summary or "").lower() for r in proven)
        # Sessions recorded in metasploit_sessions, then CLOSED at stage end.
        sess = db.query(MetasploitSession).filter(
            MetasploitSession.scan_id == scan_id).all()
        assert len(sess) == 2
        assert {s.session_type for s in sess} == {"meterpreter", "shell"}
        assert all(s.closed_at is not None for s in sess)
        assert sorted(fake.session_stops) == ["1", "2"]
    finally:
        db.close()


def test_prove_stage_skips_exploit_when_check_is_negative(client):
    """The vsftpd check comes back clean -> its exploit never runs,
    even though the port is open; the MS17-010 exploit still runs."""
    db = SessionLocal()
    try:
        scan = _make_scan(db, mode="prove", confirmed=True,
                          confirm_target="192.168.1.10")
        fake = FakeMsfRpc()
        # Override the FTP canned output with a clean banner.
        orig = CANNED_CHECK_OUTPUT["auxiliary/scanner/ftp/ftp_version"]
        CANNED_CHECK_OUTPUT["auxiliary/scanner/ftp/ftp_version"] = \
            "[*] 192.168.1.10:21 - FTP Banner: 220 (vsFTPd 3.0.3)\n"
        try:
            out = run_metasploit_stage(db, scan, _hosts_445_22_21_80(), client=fake)
        finally:
            CANNED_CHECK_OUTPUT["auxiliary/scanner/ftp/ftp_version"] = orig
        assert out["findings"] == 3, out  # 2 checks + 1 proven exploit
        assert out["sessions"] == 1, out
        assert not any("use exploit/unix/ftp/vsftpd_234_backdoor" in w
                       for w in fake.writes)
        assert any("use exploit/windows/smb/ms17_010_eternalblue" in w
                   for w in fake.writes)
    finally:
        db.close()


def test_run_full_stage_runs_post_gathering(client):
    db = SessionLocal()
    try:
        dev = Device(ip="192.168.1.10", hostname="win10.local", status="active")
        db.add(dev)
        scan = _make_scan(db, mode="full", confirmed=True,
                          confirm_target="192.168.1.10")
        scan_id = scan.id
        fake = FakeMsfRpc()
        out = run_metasploit_stage(db, scan, _hosts_445_22_21_80(), client=fake)
        # 3 checks + 2 exploits + 2 post findings (one per session).
        assert out["findings"] == 7, out
        assert out["sessions"] == 2, out
        assert any("use post/windows/gather/enum_applications" in w for w in fake.writes)
        assert any("use post/linux/gather/enum_system" in w for w in fake.writes)
        # Direct session commands ran on the meterpreter session.
        assert ("1", "sysinfo") in fake.meterpreter_cmds
        assert ("1", "getuid") in fake.meterpreter_cmds
        rows = db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.scan_id == scan_id,
            VulnerabilityFinding.severity == "info").all()
        assert len(rows) == 2  # the two post-exploitation info findings
        assert all(r.session_id is not None for r in rows)
        assert all("After getting a session" in (r.plain_summary or "") for r in rows)
    finally:
        db.close()


def test_stage_rejects_unconfirmed_prove_before_any_msf_call(client):
    db = SessionLocal()
    try:
        scan = _make_scan(db, mode="prove", confirmed=False,
                          confirm_target=None)
        fake = FakeMsfRpc()
        with pytest.raises(ValueError, match="confirmation"):
            run_metasploit_stage(db, scan, _hosts_445_22_21_80(), client=fake)
        assert fake.logins == 0, "no msf call before the gate"
    finally:
        db.close()


def test_stage_accepts_public_target_and_calls_msf(client):
    # Public scope checks were removed 2026-11-29: a public target no
    # longer raises before any msf call — the stage runs in check mode
    # against the fake framework exactly as for a LAN target.
    db = SessionLocal()
    try:
        scan = _make_scan(db, mode="check", targets=("8.8.8.8",))
        fake = FakeMsfRpc()
        out = run_metasploit_stage(db, scan, [{"ip": "8.8.8.8", "ports": [
            {"port": 445, "protocol": "tcp", "state": "open",
             "service": "microsoft-ds"}]}], client=fake)
        assert fake.logins == 1, "framework must be contacted for a public target now"
        assert out["modules_run"] == 2, out  # ms17_010 + smb_version
        assert out["findings"] == 2, out
        assert out["errors"] == []
    finally:
        db.close()


def test_framework_unreachable_fails_loudly(client):
    db = SessionLocal()
    try:
        scan = _make_scan(db, mode="check")
        fake = FakeMsfRpc(unreachable=True)
        with pytest.raises(RuntimeError, match="Cannot reach Metasploit framework"):
            run_metasploit_stage(db, scan, _hosts_445_22_21_80(), client=fake)
        assert db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.scan_id == scan.id).count() == 0
    finally:
        db.close()


def test_framework_auth_failure_fails_loudly(client):
    db = SessionLocal()
    try:
        scan = _make_scan(db, mode="check")
        fake = FakeMsfRpc(fail_login=True)
        with pytest.raises(RuntimeError, match="Cannot reach Metasploit framework"):
            run_metasploit_stage(db, scan, _hosts_445_22_21_80(), client=fake)
    finally:
        db.close()


def test_per_module_error_is_recorded_and_stage_continues(client, monkeypatch):
    """One module raising must not kill the stage: the error is
    recorded, the other modules still run, findings still land."""
    db = SessionLocal()
    try:
        scan = _make_scan(db, mode="check")
        fake = FakeMsfRpc()

        orig_write = fake.console_write

        def flaky_write(console_id, data):
            if "auxiliary/scanner/ssl/ssl_version" in data:
                raise MsfRpcError("Metasploit RPC module.execute error: no such module")
            return orig_write(console_id, data)

        monkeypatch.setattr(fake, "console_write", flaky_write)
        hosts = [{"ip": "192.168.1.10", "ports": [
            {"port": 445, "protocol": "tcp", "state": "open", "service": "microsoft-ds"},
            {"port": 443, "protocol": "tcp", "state": "open", "service": "https"},
        ]}]
        out = run_metasploit_stage(db, scan, hosts, client=fake)
        assert out["findings"] == 2, out  # ms17_010 + smb_version still land
        assert len(out["errors"]) == 1
        assert "ssl_version" in out["errors"][0]
        assert "module error(s) recorded" in out["progress_note"]
    finally:
        db.close()


def test_no_applicable_modules_is_not_an_error(client):
    db = SessionLocal()
    try:
        scan = _make_scan(db, mode="check")
        fake = FakeMsfRpc()
        out = run_metasploit_stage(db, scan, [{"ip": "192.168.1.10", "ports": [
            {"port": 53, "protocol": "udp", "state": "open", "service": "domain"},
        ]}], client=fake)
        assert out == {"findings": 0, "sessions": 0,
                       "progress_note": "Metasploit (check): no applicable checks "
                                        "for the discovered services — nothing to run",
                       "modules_run": 0, "errors": []}
        assert fake.logins == 0  # framework never contacted: nothing to run
    finally:
        db.close()


# --- Full pipeline ---------------------------------------------------------------

def _setup_fake_nmap(tmp_path, monkeypatch):
    xml_path = tmp_path / "fake.xml"
    xml_path.write_text(FAKE_NMAP_XML)
    script = tmp_path / "fake-nmap"
    script.write_text(FAKE_NMAP % str(xml_path))
    script.chmod(0o755)
    monkeypatch.setenv("NMAP_PATH", str(script))
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))


def test_full_scan_pipeline_with_metasploit_stage(client, tmp_path, monkeypatch):
    """run_scan with fake nmap + fake msf: device upserted, Metasploit
    stage runs on the discovered ports, scan COMPLETES with findings
    source=metasploit and recorded sessions."""
    _setup_fake_nmap(tmp_path, monkeypatch)
    import scanner.metasploit_runner as msf_runner
    FakeMsfRpc.instances.clear()
    monkeypatch.setattr(msf_runner, "MsfRpcClient", FakeMsfRpc)
    from scanner.nmap_runner import run_scan as _run_scan
    db = SessionLocal()
    try:
        scan = Scan(scan_type="standard", targets=["192.168.1.10"],
                    status=ScanStatus.PENDING, metasploit_checks=True,
                    metasploit_mode="prove", metasploit_confirmed=True,
                    metasploit_confirm_target="192.168.1.10")
        db.add(scan)
        db.commit()
        scan_id = scan.id
        out = _run_scan(scan_id)
        assert out["hosts"] == 1 and out["ports"] == 4, out
        db.expire_all()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        assert scan.status == ScanStatus.COMPLETED, scan.error
        assert scan.stage == "completed"
        assert "Metasploit (prove)" in (scan.progress_note or ""), scan.progress_note
        rows = db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.scan_id == scan_id).all()
        assert len(rows) == 5, [(r.module, r.session_id) for r in rows]
        assert {r.source for r in rows} == {"metasploit"}
        assert len([r for r in rows if r.session_id is not None]) == 2
        sess = db.query(MetasploitSession).filter(
            MetasploitSession.scan_id == scan_id).all()
        assert len(sess) == 2
        assert FakeMsfRpc.instances and FakeMsfRpc.instances[0].logins == 1
    finally:
        db.close()


def test_full_scan_pipeline_metasploit_unreachable_fails_scan(
        client, tmp_path, monkeypatch):
    """Framework unreachable -> scan FAILED with a clear message, never
    a silent skip or a false COMPLETED."""
    _setup_fake_nmap(tmp_path, monkeypatch)
    import scanner.metasploit_runner as msf_runner

    class _Unreachable(FakeMsfRpc):
        def __init__(self, *a, **k):
            super().__init__(*a, unreachable=True, **k)

    monkeypatch.setattr(msf_runner, "MsfRpcClient", _Unreachable)
    from scanner.nmap_runner import run_scan as _run_scan
    db = SessionLocal()
    try:
        scan = Scan(scan_type="standard", targets=["192.168.1.10"],
                    status=ScanStatus.PENDING, metasploit_checks=True,
                    metasploit_mode="check")
        db.add(scan)
        db.commit()
        scan_id = scan.id
        with pytest.raises(RuntimeError, match="Metasploit stage failed"):
            _run_scan(scan_id)
        db.expire_all()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        assert scan.status == ScanStatus.FAILED
        assert "Metasploit stage failed" in (scan.error or "")
        assert "Cannot reach Metasploit framework" in (scan.error or "")
    finally:
        db.close()


def test_scan_without_metasploit_flag_never_runs_runner(
        client, tmp_path, monkeypatch):
    """Default-off: even with the RPC client exploding on construction,
    a scan without metasploit_checks completes and stores no findings."""
    _setup_fake_nmap(tmp_path, monkeypatch)
    import scanner.metasploit_runner as msf_runner
    monkeypatch.setattr(msf_runner, "MsfRpcClient", ExplodingMsfRpc)
    from scanner.nmap_runner import run_scan as _run_scan
    db = SessionLocal()
    try:
        scan = Scan(scan_type="standard", targets=["192.168.1.10"],
                    status=ScanStatus.PENDING)
        db.add(scan)
        db.commit()
        scan_id = scan.id
        out = _run_scan(scan_id)
        assert out["hosts"] == 1
        db.expire_all()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        assert scan.status == ScanStatus.COMPLETED, scan.error
        assert db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.scan_id == scan_id).count() == 0
        assert db.query(MetasploitSession).filter(
            MetasploitSession.scan_id == scan_id).count() == 0
    finally:
        db.close()
