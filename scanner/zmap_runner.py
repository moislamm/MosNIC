"""ZMap 2.1.1 fast single-port scanner runner (MosNIC 1.10.0).

Install: apt zmap 2.1.1 in the scanner image (noble). Upstream latest
is 4.4.0 — 2.1.1 is the starting pin (small, in-archive); revisit 4.x
if a needed flag is missing. Flags/output fields below are from the
real 2.1.1 binary (--list-output-fields / --list-output-modules).

CLI: ``zmap -p <ports> -r <rate> -t <max-runtime> -c <cooldown>
--blacklist-file=<file> --retries 1 -O json
-f saddr,daddr,ttl,sport,dport,classification,success,timestamp-str
-o <file> <targets>``.

Blacklist trap: ZMap's DEFAULT blacklist excludes all locally
scoped networks (10/8, 127/8, 192.168/16) and refuses to start
without an explicit blacklist/whitelist file. For MosNIC's
own-network use the runner always passes an explicit (empty, MosNIC
managed) blacklist file — never relies on the default — and the
MosNIC-side scope guard (blocked ranges + 1024-host cap) still
applies to the targets first.

HANG trap (probe): ZMap 2.1.1 hung indefinitely here even with
-t 5; the runner enforces a HARD subprocess timeout + SIGKILL
(engine_common.run_process) and never relies on -t alone — when
one is configured (Settings `zmap_timeout_seconds`, 0 = none by
default since 1.10.1). A timeout is a FAILED run ("timed out"),
never silently empty. Masscan fails fast on the same block; zmap
hangs — test both failure paths. With no timeout configured, a
hung ZMap runs until the user cancels the run (cancel polling
still applies).

Output: -O json, one JSON object per responding host per line
(NDJSON). Schema is from the field list, NOT a live run (no live run
was possible on the build environment — raw sockets denied): {"saddr",
"daddr", "ttl", "sport", "dport", "classification": "tcp_synack",
"success": 1, ...}. Re-check against a live LAN capture at deploy
time. Only success==1 rows are open ports.

Upsert: same as masscan (no negative evidence — add/confirm only,
never close ports, never mark hosts inactive).
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime
from pathlib import Path

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, _env, cancel_scan_row,
    check_cancelled, engine_setting, fail_scan_row, finish_scan_row,
    is_cancelled, ipv4_only_targets, record_engine_version, run_process,
)

_ensure_project_root()

ZMAP_VERSION = "2.1.1"
ZMAP_OUTPUT_FIELDS = ("saddr", "daddr", "ttl", "sport", "dport",
                      "classification", "success", "timestamp-str")


def resolve_zmap_timeout(db) -> int | None:
    """Effective ZMap wall-clock timeout in seconds, or None.

    1.10.1 (item 7): NO timeout by default, same as masscan. The
    old code read ZMAP_TIMEOUT_SECONDS from the environment (3600 s
    default, 1800 s in the shipped compose) — the env var is no
    longer read at all. The timeout is user-settable in Settings
    (`zmap_timeout_seconds`, 0 = no timeout, no upper bound).
    Unparseable values mean no timeout, never an invented bound.
    """
    try:
        raw = engine_setting(db, "zmap_timeout_seconds", "0")
        n = int(str(raw or "0").strip() or "0")
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


def zmap_bin() -> str:
    return _env("ZMAP_PATH", "zmap")


def build_zmap_args(*, targets: list[str], ports: str, rate: int | None,
                    max_runtime: int = 0, cooldown: int = 5,
                    blacklist_file: str, output_file: str) -> list[str]:
    """argv list. Never shell=True. No -S/--source-ip, no --dryrun
    in production runs. --blacklist-file is ALWAYS passed explicitly
    (the default blacklist excludes the user's own LAN).

    max_runtime is ZMap's own -t cap: 0 (the default since 1.10.1)
    OMITS -t entirely, so ZMap itself imposes no cap — the old
    default of 300 s stopped long low-rate runs after 5 minutes.
    Only a positive value passes -t. The MosNIC-side wall-clock
    timeout is separate (resolve_zmap_timeout, also none by
    default); a run with neither set runs until it finishes or
    the user cancels it.
    """
    if not targets:
        raise ValueError("zmap needs at least one target")
    if not ports or not str(ports).strip():
        raise ValueError("zmap needs a target port set (-p)")
    args = [zmap_bin(), "-p", str(ports).strip()]
    if rate is not None:
        if int(rate) <= 0:
            raise ValueError("zmap rate must be a positive number")
        args += ["-r", str(int(rate))]
    if int(max_runtime) > 0:
        args += ["-t", str(int(max_runtime))]
    args += ["-c", str(int(cooldown)),
             "--retries", "1",
             "--blacklist-file", blacklist_file,
             "-O", "json", "-f", ",".join(ZMAP_OUTPUT_FIELDS),
             "-o", output_file, *targets]
    return args


def parse_zmap_json(text: str) -> list[dict]:
    """Parse zmap -O json output (one JSON object per line). Returns
    [{ip, port, proto, ttl, classification, timestamp}] for
    success==1 rows only. Malformed lines raise ValueError naming
    the line (a corrupt output file is a loud failure)."""
    rows: list[dict] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError as e:
            raise ValueError(f"zmap JSON line {lineno} is not valid JSON: {e}")
        if not isinstance(obj, dict):
            raise ValueError(f"zmap JSON line {lineno}: not an object")
        if obj.get("success") != 1:
            continue
        ip = obj.get("saddr")
        port = obj.get("sport")
        if not isinstance(ip, str) or not ip:
            raise ValueError(f"zmap JSON line {lineno}: missing 'saddr'")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError(f"zmap JSON line {lineno}: bad 'sport' {port!r}")
        rows.append({"ip": ip, "port": port, "proto": "tcp",
                     "ttl": obj.get("ttl"),
                     "classification": obj.get("classification"),
                     "timestamp": obj.get("timestamp-str")})
    return rows


def _output_dir() -> Path:
    return Path(os.environ.get("SCAN_OUTPUT_DIR", "/app/reports/scans"))


def run_zmap_scan(scan_id: str, *, db_factory=None) -> dict:
    """Run a scans-table row with scan_type='zmap' to completion."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import Scan, ScanStatus
    from scanner.nmap_runner import _parse_ports_spec, _upsert_results
    db = (db_factory or SessionLocal)()
    try:
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(str(scan_id))).first()
        if scan is None:
            raise RuntimeError(f"scan {scan_id} not found")
        scan.status = ScanStatus.RUNNING
        scan.stage = "zmap"
        scan.start_time = datetime.utcnow()
        scan.error = None
        db.commit()
        from backend.app.services.scope import enforce, expand_targets
        targets = list(scan.expanded_targets or []) or expand_targets(
            list(scan.targets or []), db=db)
        enforce(targets, db=db)
        # 1.14.3: ZMap is IPv4-only, same trap as masscan — a hostname
        # resolving to AAAA records would hand it IPv6 targets.
        # Drop them here (the safety net for legacy rows and
        # restarts — creation already filters) and say so on the run;
        # an IPv6-only target fails plainly.
        targets, dropped_v6 = ipv4_only_targets(targets)
        if dropped_v6:
            scan.progress_note = (
                f"Skipped {dropped_v6} IPv6 address"
                f"{'es' if dropped_v6 != 1 else ''} — ZMap scans IPv4 only")
            db.commit()
        if not targets:
            names = ", ".join(str(t) for t in (scan.targets or [])) or "target"
            raise RuntimeError(
                f"{names} resolved only to IPv6 addresses; "
                f"ZMap scans IPv4 only")
        ports_spec = scan.ports or "22"
        rate = scan.masscan_rate
        out_dir = _output_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = str(out_dir / f"{scan.id}.zmap.json")
        blacklist_file = str(out_dir / f"{scan.id}.zmap-blacklist.txt")
        Path(blacklist_file).write_text("")  # empty, MosNIC-managed
        scan.raw_output_path = out_file
        db.commit()
        # Max runtime / cooldown come from Settings. Since 1.10.1
        # both default to NO cap: zmap_max_runtime_seconds 0 omits
        # ZMap's own -t, and resolve_zmap_timeout returns None unless
        # the user set a timeout. A run with neither set runs until
        # it finishes or the user cancels it.
        try:
            max_runtime = int(engine_setting(db, "zmap_max_runtime_seconds", "0") or 0)
        except (TypeError, ValueError):
            max_runtime = 0
        try:
            cooldown = int(engine_setting(db, "zmap_cooldown_seconds", "5") or 5)
        except (TypeError, ValueError):
            cooldown = 5
        argv = build_zmap_args(
            targets=targets, ports=ports_spec, rate=int(rate) if rate else None,
            max_runtime=max_runtime, cooldown=cooldown,
            blacklist_file=blacklist_file, output_file=out_file)
        try:
            proc = run_process(db, scan, argv, resolve_zmap_timeout(db))
        except RunCancelled:
            return cancel_scan_row(db, scan)
        if proc.returncode != 0:
            raise RuntimeError(
                f"zmap exited {proc.returncode}: {(proc.stderr or proc.stdout or '')[-800:]}")
        if not os.path.exists(out_file):
            raise RuntimeError("zmap finished but wrote no output file")
        text = Path(out_file).read_text(errors="replace")
        if len(text) < 5 * 1024 * 1024:
            scan.masscan_output = text
        ports_found = parse_zmap_json(text)
        hosts: dict[str, list[dict]] = {}
        for p in ports_found:
            hosts.setdefault(p["ip"], []).append({
                "port": p["port"], "protocol": "tcp", "state": "open",
                "service": None, "banner": None})
        result = {"hosts": [{"ip": ip, "ports": ps} for ip, ps in hosts.items()]}
        probed = _parse_ports_spec(ports_spec) or set()
        summary = _upsert_results(db, scan, result, probed_ports=probed,
                                  close_ports=False, host_lost=False)
        record_engine_version(db, "zmap", ZMAP_VERSION,
                              f"ZMap {ZMAP_VERSION}", status="current")
        return finish_scan_row(db, scan, hosts=summary["hosts"], ports=summary["ports"])
    except RunCancelled:
        return cancel_scan_row(db, scan)
    except Exception as e:
        record_engine_version(db, "zmap", ZMAP_VERSION,
                              f"ZMap {ZMAP_VERSION}", status="failed",
                              error=str(e)[:500])
        return fail_scan_row(db, scan, str(e))
    finally:
        db.close()
