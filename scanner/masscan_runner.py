"""Masscan 1.3.2 fast port-scan runner (MosNIC 1.10.0).

Install: Debian bookworm ``masscan`` + ``libpcap0.8`` via apt in the
scanner image (the .deb does NOT declare its libpcap dependency — a
bare dpkg -i fails at runtime with "failed to load libpcap shared
library"; apt resolves the chain). Flags verified against the real
1.3.2 binary + man page (masscan brief §2); re-verify if the pin
changes.

Exit-code quirk: ``masscan --version`` / ``-h`` / ``--nmap`` exit 1,
not 0. Only a real scan invocation's exit code is judged (0 =
success); the version probe parses stdout regardless of exit code.

Output: ``-oJ`` JSON array, one object per (host, port) event; banner
records are separate objects for the same (ip, port) and must be
merged. An all-closed scan writes a valid empty array. Schemas are
from the 1.3.2 emitter source (out-json.c / out-xml.c) — NO genuine
captured sample exists yet (raw sockets are denied on the build environment),
so the parser MUST be re-checked against a live LAN capture at
deploy time; do not freeze it silently.

NO LIMITS (user correction 13:45): --rate is user-settable with no
MosNIC cap (stock default 100 pps; blank = omit --rate). The run form
carries a plain-language note only.

Upsert rule (brief §5): masscan gives NO negative evidence — it
reports only open ports and no host records for hosts with zero open
ports. The upsert therefore only ADDS/confirms open ports (and
refreshes last_seen); it never closes ports and never marks a host
inactive. That is the masscan_mode path in nmap_runner._upsert_results.

IPv6 (1.14.3): masscan is IPv4-only here — a hostname target
resolves to A + AAAA and the mixed list would make 1.3.2 demand an
IPv6 source address the scanner container does not have (eth0 is
IPv4-only). Targets are filtered to IPv4 in run_masscan_scan (and at
creation); a run whose targets are all IPv6 fails with a
plain-language error instead of masscan's cryptic exit 1.
"""
from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime
from pathlib import Path

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, _env, cancel_scan_row,
    check_cancelled, engine_setting, fail_scan_row, finish_scan_row,
    is_cancelled, ipv4_only_targets, record_engine_version, run_process,
)

_ensure_project_root()

MASSCAN_VERSION = "1.3.2"


def resolve_masscan_timeout(db) -> int | None:
    """Effective masscan wall-clock timeout in seconds, or None.

    1.10.1 (item 7): NO timeout by default. The old code read
    MASSCAN_TIMEOUT_SECONDS from the environment with a 3600 s
    default, and the shipped docker-compose defaulted it to 1800 —
    which killed the user's 44-minute stock-rate /24 run at 30
    minutes. The env var is no longer read at all, so no deployment
    default can re-impose a kill. The timeout is user-settable in
    Settings (`masscan_timeout_seconds`, 0 = no timeout, no upper
    bound); a set value is honoured exactly. Any unparseable value
    is treated as no timeout rather than inventing a bound.
    """
    try:
        raw = engine_setting(db, "masscan_timeout_seconds", "0")
        n = int(str(raw or "0").strip() or "0")
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


def masscan_bin() -> str:
    return _env("MASSCAN_PATH", "masscan")


def parse_masscan_version(stdout: str) -> str | None:
    """Parse 'Masscan version 1.3.2 (...)' from stdout. The exit code
    is ignored on purpose (masscan --version exits 1)."""
    m = re.search(r"Masscan version\s+([0-9.]+)", stdout or "")
    return m.group(1) if m else None


def build_masscan_args(*, targets: list[str], ports: str, rate: float | None,
                       banners: bool, retries: int = 1, wait: int = 10,
                       exclude: list[str] | None = None,
                       adapter_port: int | None = None,
                       output_file: str) -> list[str]:
    """argv list for a masscan scan. Never shell=True. No -S/--source-ip,
    no --spoof-mac, no --resume, no --offline, no user-supplied -o*."""
    if not targets:
        raise ValueError("masscan needs at least one target IP")
    if not ports or not str(ports).strip():
        raise ValueError("masscan needs a ports spec (-p) — it has no default ports")
    args = [masscan_bin(), *targets, "-p", str(ports).strip()]
    if banners:
        args.append("--banners")
    if rate is not None:
        if float(rate) <= 0:
            raise ValueError("--rate must be a positive number")
        args += ["--rate", str(rate)]
    args += ["--retries", str(int(retries)), "--wait", str(int(wait))]
    if exclude:
        args += ["--exclude", ",".join(exclude)]
    if adapter_port:
        args += ["--adapter-port", str(int(adapter_port))]
    args += ["-oJ", output_file]
    return args


def adapter_port_for(run_id: str) -> int:
    """Deterministic per-run --adapter-port in 40000-60000 so two
    concurrent masscan runs never share a source port."""
    return 40000 + (uuid.UUID(str(run_id)).int % 20000)


def parse_masscan_json(text: str) -> list[dict]:
    """Parse masscan -oJ output. Returns merged [{ip, port, proto,
    status, reason, ttl, service_name, banner}] — one row per
    (ip, port, proto). Strict: top level must be a list; each item
    needs a valid ip + non-empty ports list; each port needs int port,
    proto tcp/udp, and either status or service. Anything else raises
    ValueError naming the problem (never silently import partial data).
    """
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ValueError(f"masscan JSON output is not valid JSON: {e}")
    if not isinstance(data, list):
        raise ValueError("masscan JSON output must be a JSON array")
    merged: dict[tuple[str, int, str], dict] = {}
    for idx, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"masscan record {idx}: not an object")
        ip = item.get("ip")
        ports = item.get("ports")
        if not isinstance(ip, str) or not ip:
            raise ValueError(f"masscan record {idx}: missing 'ip'")
        if not isinstance(ports, list) or not ports:
            raise ValueError(f"masscan record {idx}: missing 'ports'")
        for port in ports:
            if not isinstance(port, dict):
                raise ValueError(f"masscan record {idx}: port is not an object")
            pnum = port.get("port")
            proto = port.get("proto")
            if not isinstance(pnum, int) or not 1 <= pnum <= 65535:
                raise ValueError(f"masscan record {idx}: bad port {pnum!r}")
            if proto not in ("tcp", "udp"):
                raise ValueError(f"masscan record {idx}: bad proto {proto!r}")
            key = (ip, pnum, proto)
            row = merged.setdefault(key, {"ip": ip, "port": pnum, "proto": proto,
                                          "status": None, "reason": None, "ttl": None,
                                          "service_name": None, "banner": None})
            if "status" in port:
                row["status"] = port.get("status")
                row["reason"] = port.get("reason")
                row["ttl"] = port.get("ttl")
            service = port.get("service")
            if isinstance(service, dict):
                row["service_name"] = service.get("name")
                row["banner"] = service.get("banner")
            if "status" not in port and not isinstance(service, dict):
                raise ValueError(
                    f"masscan record {idx}: port {pnum} has neither status nor service")
    return [r for r in merged.values() if r["status"] == "open" or r["service_name"]]


def parse_masscan_xml(text: str) -> list[dict]:
    """Parse masscan -oX output (nmap-inspired, one <host> per
    (host, port) event). Root must be <nmaprun>; malformed XML or
    missing elements raise ValueError naming the problem."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ValueError(f"masscan XML output is not valid XML: {e}")
    if root.tag != "nmaprun":
        raise ValueError("masscan XML root must be <nmaprun>")
    merged: dict[tuple[str, int, str], dict] = {}
    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        ports_el = host_el.find("ports")
        if addr_el is None or ports_el is None:
            raise ValueError("masscan XML <host> is missing <address> or <ports>")
        ip = addr_el.get("addr")
        if not ip:
            raise ValueError("masscan XML <address> is missing addr")
        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            if state_el is None:
                raise ValueError("masscan XML <port> is missing <state>")
            try:
                pnum = int(port_el.get("portid"))
            except (TypeError, ValueError):
                raise ValueError("masscan XML <port> has a bad portid")
            proto = port_el.get("protocol")
            if proto not in ("tcp", "udp"):
                raise ValueError(f"masscan XML bad protocol {proto!r}")
            key = (ip, pnum, proto)
            row = merged.setdefault(key, {"ip": ip, "port": pnum, "proto": proto,
                                          "status": state_el.get("state"),
                                          "reason": state_el.get("reason"),
                                          "ttl": None, "service_name": None,
                                          "banner": None})
            ttl = state_el.get("reason_ttl")
            if ttl is not None:
                try:
                    row["ttl"] = int(ttl)
                except ValueError:
                    pass
            svc_el = port_el.find("service")
            if svc_el is not None:
                row["service_name"] = svc_el.get("name")
                row["banner"] = svc_el.get("banner")
    return [r for r in merged.values() if r["status"] == "open"]


def _output_dir() -> Path:
    return Path(os.environ.get("SCAN_OUTPUT_DIR", "/app/reports/scans"))


def run_masscan_scan(scan_id: str, *, db_factory=None) -> dict:
    """Run a scans-table row with scan_type='masscan' to completion."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import Scan, ScanStatus
    from scanner.nmap_runner import (
        _parse_ports_spec, _upsert_results, probed_ports_for_scan,
    )
    db = (db_factory or SessionLocal)()
    try:
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(str(scan_id))).first()
        if scan is None:
            raise RuntimeError(f"scan {scan_id} not found")
        scan.status = ScanStatus.RUNNING
        scan.stage = "masscan"
        scan.start_time = datetime.utcnow()
        scan.error = None
        db.commit()
        # Re-validate targets at execution time (scope.enforce — the
        # same bound as nmap: blocked ranges + 1024-host cap).
        from backend.app.services.scope import enforce, expand_targets
        targets = list(scan.expanded_targets or []) or expand_targets(
            list(scan.targets or []), db=db)
        enforce(targets, db=db)
        # 1.14.3: masscan is IPv4-only in this deployment — a hostname
        # that resolves to AAAA records hands masscan IPv6 targets
        # and 1.3.2 hard-fails at startup demanding an IPv6 source
        # address the scanner container does not have (eth0 is
        # IPv4-only). Drop them here (the safety net for legacy rows
        # and restarts — creation already filters) and say so on the
        # run; an IPv6-only target fails plainly instead of with
        # masscan's cryptic exit 1.
        targets, dropped_v6 = ipv4_only_targets(targets)
        if dropped_v6:
            scan.progress_note = (
                f"Skipped {dropped_v6} IPv6 address"
                f"{'es' if dropped_v6 != 1 else ''} — masscan scans IPv4 only")
            db.commit()
        if not targets:
            names = ", ".join(str(t) for t in (scan.targets or [])) or "target"
            raise RuntimeError(
                f"{names} resolved only to IPv6 addresses; "
                f"masscan scans IPv4 only")
        ports_spec = scan.ports or "1-1024"
        rate = scan.masscan_rate
        out_dir = _output_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = str(out_dir / f"{scan.id}.masscan.json")
        scan.raw_output_path = out_file
        db.commit()
        argv = build_masscan_args(
            targets=targets, ports=ports_spec, rate=rate,
            banners=bool(scan.masscan_banners), retries=1, wait=10,
            exclude=list(scan.exclude or []),
            adapter_port=adapter_port_for(str(scan.id)),
            output_file=out_file)
        try:
            proc = run_process(db, scan, argv, resolve_masscan_timeout(db))
        except RunCancelled:
            return cancel_scan_row(db, scan)
        if proc.returncode != 0:
            raise RuntimeError(
                f"masscan exited {proc.returncode}: {(proc.stderr or proc.stdout or '')[-800:]}")
        if not os.path.exists(out_file):
            raise RuntimeError("masscan finished but wrote no -oJ output file")
        text = Path(out_file).read_text(errors="replace")
        if len(text) < 5 * 1024 * 1024:
            scan.masscan_output = text
        ports_found = parse_masscan_json(text)
        hosts = {}
        for p in ports_found:
            hosts.setdefault(p["ip"], []).append({
                "port": p["port"], "protocol": p["proto"], "state": "open",
                "service": p.get("service_name"), "banner": p.get("banner")})
        result = {"hosts": [{"ip": ip, "ports": ps} for ip, ps in hosts.items()]}
        # Masscan mode: add/confirm open ports only — never close a
        # port, never mark a host inactive (no negative evidence).
        probed = _parse_ports_spec(ports_spec) or set()
        summary = _upsert_results(db, scan, result, probed_ports=probed,
                                  close_ports=False, host_lost=False)
        record_engine_version(db, "masscan", MASSCAN_VERSION,
                              f"Masscan {MASSCAN_VERSION}", status="current")
        return finish_scan_row(db, scan, hosts=summary["hosts"], ports=summary["ports"])
    except RunCancelled:
        return cancel_scan_row(db, scan)
    except Exception as e:
        record_engine_version(db, "masscan", MASSCAN_VERSION,
                              f"Masscan {MASSCAN_VERSION}", status="failed",
                              error=str(e)[:500])
        return fail_scan_row(db, scan, str(e))
    finally:
        db.close()
