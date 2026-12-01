"""Unit tests for the nmap runner: arg building, target validation,
XML parsing of the sample fixture. No live nmap needed for these.
One test runs `nmap --version` if the binary is present, skipped otherwise."""
import shutil
import subprocess
from pathlib import Path

import pytest

from scanner.nmap_runner import (
    TargetValidationError, build_nmap_args, probed_ports_for_scan, validate_targets,
)
from scanner.xml_parser import parse_nmap_xml

FIXTURE = Path(__file__).parent / "fixtures" / "sample_nmap.xml"


def test_validate_private_targets_ok():
    # Small networks only: the default host-count cap is 1024, so a
    # /12 (1M hosts) would fail here on the cap, not the allowlist.
    validate_targets(["192.168.1.0/24", "10.0.0.5", "172.16.0.5", "192.168.1.1"])


def test_validate_loopback_blocked():
    # Scanning scope (2026-11-28): loopback is ALWAYS blocked, even
    # though the default allowlist still lists 127.0.0.0/8 — nmap
    # against localhost from inside the scanner container is meaningless.
    # "localhost" resolves to 127.0.0.1 / ::1, so it is blocked too.
    for target in ("127.0.0.1", "127.0.0.0/8", "localhost", "::1"):
        with pytest.raises(TargetValidationError):
            validate_targets([target])


def test_validate_public_target_accepted():
    # Public scope checks were removed 2026-11-29: public IPs and
    # ranges are accepted like any other target. Blocked ranges
    # (loopback etc.) are still refused — see the test above.
    validate_targets(["8.8.8.8"])  # no raise
    validate_targets(["1.2.3.0/24"])  # no raise
    with pytest.raises(TargetValidationError):
        validate_targets(["127.0.0.1"])


def test_validate_bad_targets_rejected():
    with pytest.raises(TargetValidationError):
        validate_targets([])
    with pytest.raises(TargetValidationError):
        validate_targets(["192.168.1.1; rm -rf /"])
    with pytest.raises(TargetValidationError):
        validate_targets(["999.999.999.999"])
    with pytest.raises(TargetValidationError):
        validate_targets(["0.0.0.0/0"])  # too large


def test_build_args_quick():
    args = build_nmap_args(targets=["192.168.1.1"], scan_type="quick")
    assert "-sn" in args and "192.168.1.1" in args
    assert "-oX" not in args  # runner adds -oX itself; never from user args


def test_build_args_service_os():
    args = build_nmap_args(targets=["192.168.1.0/24"], scan_type="standard",
                           service_detection=True, os_detection=True,
                           traceroute=True, ports="top-1000")
    assert "-sV" in args and "-O" in args and "--traceroute" in args
    assert "--top-ports" in args and "1000" in args


def test_build_args_rejects_output_flags_and_script_args():
    with pytest.raises(TargetValidationError):
        build_nmap_args(targets=["192.168.1.1"], extra_args=["-oX", "/tmp/x"])
    with pytest.raises(TargetValidationError):
        build_nmap_args(targets=["192.168.1.1"], extra_args=["--script-args", "x=1"])
    with pytest.raises(TargetValidationError):
        build_nmap_args(targets=["192.168.1.1"], extra_args=["--bad-flag"])
    with pytest.raises(TargetValidationError):
        build_nmap_args(targets=["192.168.1.1"], nse_scripts=["http-vuln-cve2017-5638"])


def test_build_args_allows_whitelisted_nse_and_flags():
    args = build_nmap_args(targets=["192.168.1.1"], nse_scripts=["default", "banner"],
                           extra_args=["-sV", "-T4"])
    assert "--script" in args and "default,banner" in args
    assert "-T4" in args


def test_parse_sample_xml():
    result = parse_nmap_xml(FIXTURE.read_text())
    hosts = result["hosts"]
    assert len(hosts) == 2  # third host is down
    h1 = next(h for h in hosts if h["ip"] == "192.168.1.1")
    assert h1["hostname"] == "router.local"
    assert h1["mac"] == "AA:BB:CC:DD:EE:01"
    assert h1["os_name"] == "Linux 5.15"
    assert h1["os_confidence"] == 95
    open_ports = {p["port"]: p for p in h1["ports"] if p["state"] == "open"}
    assert set(open_ports) == {22, 80}
    assert open_ports[22]["service"] == "ssh"
    assert open_ports[22]["product"] == "OpenSSH"
    assert open_ports[80]["banner"] == "http-title: Welcome"
    h2 = next(h for h in hosts if h["ip"] == "192.168.1.2")
    assert h2["ports"][0]["port"] == 9100


def test_parse_empty_and_invalid_xml():
    assert parse_nmap_xml("") == {"hosts": []}
    with pytest.raises(ValueError):
        parse_nmap_xml("<not-xml")


@pytest.mark.skipif(not shutil.which("nmap"), reason="nmap binary not installed")
def test_nmap_binary_present():
    out = subprocess.run(["nmap", "--version"], capture_output=True, text=True, timeout=10)
    assert out.returncode == 0 and "Nmap version" in out.stdout


def test_build_args_vuln_runs_nse_vuln():
    args = build_nmap_args(targets=["192.168.1.1"], scan_type="vuln")
    assert "--script" in args and "vuln" in args
    assert "-sV" in args
    assert "--script-timeout" in args and "10m" in args
    assert "-sn" not in args  # a vuln scan is a port scan, never a ping sweep
    # "vulnerability" is the alias the UI sometimes sends.
    args2 = build_nmap_args(targets=["192.168.1.1"], scan_type="vulnerability")
    assert "--script" in args2 and "vuln" in args2


def test_build_args_vuln_with_explicit_ports():
    args = build_nmap_args(targets=["192.168.1.1"], scan_type="vuln", ports="22,80")
    assert "-p" in args and "22,80" in args
    assert "--script" in args and "vuln" in args


def _profile(name: str) -> dict:
    """One of the built-in seed profiles, by name (the real rows)."""
    from backend.app.services.seed import BUILTIN_PROFILES

    return next(p for p in BUILTIN_PROFILES if p["name"] == name)


def test_build_args_full_tcp_scan_emits_one_p():
    # 1.17.1: Full TCP Scan used to carry ports="1-65535" AND
    # extra_args ["-sS", "-p", "1-65535"], so nmap got -p twice and
    # quit with "Only 1 -p option allowed". Exactly one -p now.
    args = build_nmap_args(targets=["192.168.1.1"], profile=_profile("Full TCP Scan"))
    assert args.count("-p") == 1
    assert args[args.index("-p") + 1] == "1-65535"
    assert "--top-ports" not in args


def test_build_args_comprehensive_emits_one_p():
    args = build_nmap_args(targets=["192.168.1.1"], profile=_profile("Comprehensive Assessment"))
    assert args.count("-p") == 1
    assert args[args.index("-p") + 1] == "1-65535"
    assert "--top-ports" not in args


def test_build_args_user_ports_override_wins():
    # An explicit ports override replaces the profile's ports — the
    # profile's 1-65535 must not survive alongside the override.
    args = build_nmap_args(targets=["192.168.1.1"], profile=_profile("Full TCP Scan"),
                           ports="22,80")
    assert args.count("-p") == 1
    assert args[args.index("-p") + 1] == "22,80"
    assert "1-65535" not in args


def test_build_args_top_ports_profiles_emit_one_flag():
    # Same duplicate pattern, --top-ports flavour: Network Inventory,
    # Standard TCP Scan and UDP Discovery all carried the flag in both
    # `ports` and `extra_args`.
    for name, want in (("Network Inventory", "100"),
                       ("Standard TCP Scan", "1000"),
                       ("UDP Discovery", "100")):
        args = build_nmap_args(targets=["192.168.1.1"], profile=_profile(name))
        assert args.count("--top-ports") == 1, name
        assert args[args.index("--top-ports") + 1] == want, name
        assert "-p" not in args, name


def test_build_args_stale_port_flag_in_extra_is_stripped():
    # Defence in depth: a profile already stored in the DB with the
    # duplicate (the seed fix alone cannot reach stored rows) is
    # cured at build time — the ports field wins.
    stale = dict(_profile("Full TCP Scan"))
    stale["extra_args"] = ["-sS", "-p", "1-65535"]
    args = build_nmap_args(targets=["192.168.1.1"], profile=stale)
    assert args.count("-p") == 1
    assert args[args.index("-p") + 1] == "1-65535"


def test_probed_ports_explicit_and_range():
    assert probed_ports_for_scan("standard", "22") == {(22, "tcp")}
    assert probed_ports_for_scan("standard", "22,80,443") == {(22, "tcp"), (80, "tcp"), (443, "tcp")}
    assert probed_ports_for_scan("standard", "1-3") == {(1, "tcp"), (2, "tcp"), (3, "tcp")}
    assert probed_ports_for_scan("udp", "U:53,161") == {(53, "udp"), (161, "udp")}
    assert probed_ports_for_scan("full", "1-65535") is not None
    assert len(probed_ports_for_scan("full", "1-65535")) == 65535


def test_probed_ports_ping_only_probes_nothing():
    # Quick ping sweep: empty set — _upsert_results must close nothing.
    assert probed_ports_for_scan("quick", None) == set()
    assert probed_ports_for_scan("quick", "") == set()


def test_probed_ports_top_n_is_unknown():
    # top-N: exact membership is not derivable — caller falls back to the
    # ports nmap reported in the XML for that host.
    assert probed_ports_for_scan("standard", "top-1000") is None
    assert probed_ports_for_scan("standard", None) is None
    assert probed_ports_for_scan("standard", "top-100-udp") is None
