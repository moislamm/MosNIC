"""Shared helpers for the 1.10.0 engine runners (scanner/*_runner.py).

Every engine runner follows the nuclei/nmap pattern:
- argv is a LIST, never shell=True; user input never reaches a shell.
- Fail loudly: a missing binary, a non-zero exit, a missing or
  unparseable output file, or a run where every source failed marks
  the run FAILED with the real error — never silently COMPLETED.
- Cancel is a DB flag polled between steps and while a subprocess
  runs (terminate, 10 s grace, then kill — the same shape as
  nmap_runner._finish_cancelled; never os.kill from the backend).
- A hard wall-clock timeout bounds every subprocess (ZMap 2.1.1 hangs
  indefinitely even with -t, so the timeout is a safety bound, not a
  scan cap, and is labelled as such in the UI).
"""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

logger = logging.getLogger("mosnic.engines")


class RunCancelled(Exception):
    """Raised when the run row's status flag says CANCELLED."""


def _ensure_project_root() -> None:
    root = str(Path(__file__).resolve().parents[1])
    if root not in sys.path:
        sys.path.insert(0, root)


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def engine_setting(db, key: str, default: str) -> str:
    """One settings-table value for an engine (default when absent)."""
    try:
        from backend.app.models import Setting
        row = db.query(Setting).filter(Setting.key == key).first()
        if row is not None and row.value not in (None, ""):
            return row.value
    except Exception:
        pass
    return default


def record_engine_version(db, slug: str, version: str, detail: str,
                          status: str = "current", error: str | None = None) -> None:
    """Record one engine's version/last-run fact for the Updates page.

    Merges into the vuln_updates last-run blob's ``engines`` dict
    (``_data_sources`` renders one row per engine from it). Best
    effort — a failure here must never fail a run.

    NOTE: this must NEVER call db.rollback(). A rollback here
    discarded pending work in the caller — masscan/zmap assign
    scan.masscan_output and upsert devices/ports without committing
    before calling this, and the rollback silently dropped both
    while the run still reported success (found live 2026-11-29,
    Pass 2). On a poisoned session this simply logs a warning and
    the caller's fail_run (which does roll back) still marks the
    run failed.
    """
    try:
        from backend.app.services import vuln_updates as vu
        raw = vu.get_setting(db, vu.LAST_RUN_KEY)
        blob = json.loads(raw) if raw else {}
        if not isinstance(blob, dict):
            blob = {}
        engines = blob.get("engines")
        if not isinstance(engines, dict):
            engines = {}
        engines[slug] = {
            "version": version, "detail": detail, "status": status,
            "last_run": datetime.now().isoformat(timespec="seconds"),
            "error": error,
        }
        blob["engines"] = engines
        vu.set_setting(db, vu.LAST_RUN_KEY, json.dumps(blob))
    except Exception:
        logger.warning("record_engine_version failed for %s", slug, exc_info=True)


def is_cancelled(db, run) -> bool:
    """Re-read the run row's status from the DB (fresh read, not the
    session's cached copy)."""
    try:
        db.expire(run, ["status"])
        return run.status == "cancelled"
    except Exception:
        return False


def check_cancelled(db, run) -> None:
    if is_cancelled(db, run):
        raise RunCancelled("run cancelled")


def ipv4_only_targets(targets: list[str]) -> tuple[list[str], int]:
    """Drop IPv6 targets for IPv4-only tools (masscan, ZMap).

    Masscan 1.3.2 hard-fails at startup when handed any IPv6 target:
    it demands an IPv6 source address on the adapter, and the
    scanner container's eth0 is IPv4-only (1.14.3). ZMap is IPv4-only
    too. A target containing ':' is an IPv6 literal — bare IPv4,
    CIDRs and ranges never contain one. Returns (ipv4_targets,
    dropped_count). The caller notes the dropped count on the run
    and fails plainly when nothing is left.
    """
    kept = [t for t in (targets or []) if ":" not in str(t)]
    return kept, len(targets or []) - len(kept)


def run_process(db, run, argv: list[str], timeout: int | None,
                *, cwd: str | None = None) -> subprocess.CompletedProcess:
    """Run argv (list) with a hard timeout and cancel polling.

    Polls every 0.5 s so a cancel lands promptly. On cancel: SIGTERM,
    10 s grace, then SIGKILL, and RunCancelled is raised (the caller
    marks the run CANCELLED and writes no results). On timeout: kill
    the process group and raise RuntimeError. FileNotFoundError (binary
    missing) is re-raised as a loud RuntimeError naming the Dockerfile.
    stdout/stderr are captured (capped) for the run log.

    timeout=None means NO hard deadline (1.10.1: masscan/ZMap run
    without one by default — a user-set timeout is the only bound,
    and the caller must resolve it before calling). Cancel polling
    still applies, so a run with no timeout can always be stopped
    by cancelling it.
    """
    binary = argv[0]
    try:
        proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, cwd=cwd,
            start_new_session=True,
        )
    except FileNotFoundError:
        raise RuntimeError(
            f"{binary} is not installed — rebuild the scanner image "
            f"(scanner/Dockerfile)")
    deadline = time.monotonic() + timeout if timeout is not None else None
    try:
        while True:
            try:
                stdout, stderr = proc.communicate(timeout=0.5)
                return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                pass
            if is_cancelled(db, run):
                _terminate(proc)
                raise RunCancelled("run cancelled")
            if deadline is not None and time.monotonic() > deadline:
                _terminate(proc)
                raise RuntimeError(
                    f"{binary} timed out after {timeout}s (hard timeout — "
                    f"the tool was killed; this is a safety bound, not a "
                    f"scan cap)")
    finally:
        if proc.poll() is None:
            _terminate(proc)


def _terminate(proc: subprocess.Popen) -> None:
    try:
        proc.terminate()
        proc.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass


def store_results(db, run, rows: list[dict], result_model) -> int:
    """Insert result rows for a run, skipping exact duplicates
    (the (run_id, kind, value, source) unique constraint). Returns
    the number of NEW rows stored.

    NOTE: the DB existence check cannot see rows added earlier in
    this same batch (they are pending, not committed), so an
    in-batch ``seen`` set is kept too — without it, two rows with
    the same key in one batch crash the commit with a
    UniqueViolation and leave the run stuck ``running`` (found live
    2026-11-29: Nikto emits three distinct ``GET /`` findings)."""
    stored = 0
    seen: set[tuple[str, str, str | None]] = set()
    for row in rows or []:
        kind = str(row.get("kind") or "host")
        value = str(row.get("value") or "").strip()
        if not value:
            continue
        source = row.get("source")
        key = (kind, value, source)
        if key in seen:
            continue
        seen.add(key)
        existing = db.query(result_model).filter(
            result_model.run_id == run.id,
            result_model.kind == kind,
            result_model.value == value,
            result_model.source == source).first()
        if existing is not None:
            continue
        db.add(result_model(
            run_id=run.id, kind=kind, value=value, source=source,
            extra=dict(row.get("extra") or {})))
        stored += 1
    db.commit()
    return stored


def finish_run(db, run, *, counts: dict | None = None) -> dict:
    """Mark a run COMPLETED with counts and elapsed time."""
    now = datetime.utcnow()
    run.status = "completed"
    run.stage = "completed"
    run.ended_at = now
    if run.started_at:
        run.elapsed_seconds = (now - run.started_at).total_seconds()
    counts = counts or {}
    run.emails_found = int(counts.get("emails", 0))
    run.hosts_found = int(counts.get("hosts", 0))
    run.ips_found = int(counts.get("ips", 0))
    run.results_count = int(counts.get("results", 0))
    db.commit()
    return {"status": "completed", "run_id": str(run.id), **counts}


def fail_run(db, run, error: str) -> dict:
    # The session may be poisoned by the exception that got us here
    # (e.g. an IntegrityError mid-flush leaves PendingRollbackError);
    # roll back first or this commit fails and the run stays
    # ``running`` forever (found live 2026-11-29, Nikto).
    db.rollback()
    run.status = "failed"
    run.stage = "failed"
    run.error = str(error)[:2000]
    run.ended_at = datetime.utcnow()
    if run.started_at:
        run.elapsed_seconds = (run.ended_at - run.started_at).total_seconds()
    db.commit()
    return {"status": "failed", "run_id": str(run.id), "error": str(error)}


def cancel_run(db, run) -> dict:
    run.status = "cancelled"
    run.stage = "cancelled"
    run.ended_at = datetime.utcnow()
    if run.started_at:
        run.elapsed_seconds = (run.ended_at - run.started_at).total_seconds()
    db.commit()
    return {"cancelled": True, "run_id": str(run.id)}


def store_findings_for_engine(db, rows: list[dict], source: str,
                              engine_run_id=None) -> int:
    """Write VulnerabilityFinding rows for an engine run (WhatWeb,
    Nikto, Gobuster sensitive paths, ffuf, SNMP community hits).

    Unlike nmap_runner._store_findings these findings belong to NO
    scan (scan_id is NULL — the finding's run lives in its own engine
    table, and pointing scan_id at a run UUID would violate the FK).
    Since Alembic 0048 the finding DOES carry engine_run_id — the
    UUID of the engine run row — so a master-scan report can
    attribute findings exactly (services/reports.py _finding_rows).
    Callers without a run (the MISP IOC backfill in services/ioc.py)
    leave it NULL. device_id is resolved from the finding's host IP
    when it is in the inventory. Severity is normalised to the five
    known values. No CVSS is ever invented here — callers leave it
    empty.
    """
    from backend.app.models import Device, VulnerabilityFinding
    count = 0
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        template_id = row.get("template_id")
        host = row.get("host")
        if not template_id or not host:
            continue
        sev = str(row.get("severity") or "info").strip().lower()
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "info"
        device = db.query(Device).filter(Device.ip == str(host)).first()
        db.add(VulnerabilityFinding(
            scan_id=None,
            engine_run_id=engine_run_id,
            device_id=device.id if device else None,
            host=str(host), port=row.get("port"),
            protocol=str(row.get("protocol") or "tcp").lower(),
            template_id=str(template_id), name=str(row.get("name") or template_id),
            severity=sev, description=row.get("description"),
            matched_at=row.get("matched_at"), reference=row.get("reference"),
            remediation=row.get("remediation"), source=source,
            plain_summary=row.get("plain_summary"), module=row.get("module"),
            session_id=None,
        ))
        count += 1
    db.commit()
    try:
        from backend.app.services.posture import record_posture_after_scan
        record_posture_after_scan(db)
    except Exception:
        logger.warning("posture recording after engine findings failed",
                       exc_info=True)
    return count


def finish_scan_row(db, scan, *, hosts: int, ports: int) -> dict:
    """Mark a scans-table row COMPLETED (ScanStatus enum). Shared by
    the masscan and zmap runners — engine_common.finish_run is for
    engine run rows, not Scan rows."""
    from backend.app.models import ScanStatus
    now = datetime.utcnow()
    scan.status = ScanStatus.COMPLETED
    scan.stage = "completed"
    scan.ended_at = now
    scan.hosts_discovered = hosts
    scan.ports_found = ports
    if scan.start_time:
        scan.elapsed_seconds = (now - scan.start_time).total_seconds()
    db.commit()
    return {"status": "completed", "scan_id": str(scan.id),
            "hosts": hosts, "ports": ports}


def fail_scan_row(db, scan, error: str) -> dict:
    from backend.app.models import ScanStatus
    now = datetime.utcnow()
    scan.status = ScanStatus.FAILED
    scan.stage = "failed"
    scan.error = str(error)[:2000]
    scan.ended_at = now
    if scan.start_time:
        scan.elapsed_seconds = (now - scan.start_time).total_seconds()
    db.commit()
    return {"status": "failed", "scan_id": str(scan.id), "error": str(error)}


def cancel_scan_row(db, scan) -> dict:
    from backend.app.models import ScanStatus
    now = datetime.utcnow()
    scan.status = ScanStatus.CANCELLED
    scan.stage = "cancelled"
    scan.ended_at = now
    if scan.start_time:
        scan.elapsed_seconds = (now - scan.start_time).total_seconds()
    db.commit()
    return {"cancelled": True, "scan_id": str(scan.id)}


def load_run(db, run_model, run_id):
    import uuid as _uuid
    run = db.query(run_model).filter(run_model.id == _uuid.UUID(str(run_id))).first()
    if run is None:
        raise RuntimeError(f"run {run_id} not found")
    return run


# Secret-shaped values that must never be stored in a result row's
# `extra` (1.14.0 Prowler: cloud configuration data can contain
# secret-looking values in resource configuration). Keys matching
# these names, or string values matching these shapes, are replaced
# with "[redacted]". The same scrubber idea as the syslog brief.
_SECRET_KEY_NAMES = (
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "access_key", "private_key", "client_secret", "session_token",
    "auth", "credential", "bearer",
)
_SECRET_VALUE_PATTERNS = (
    # AWS-style keys, generic 32+ char base64-ish tokens, Bearer
    # tokens, basic-auth URLs, private-key blocks.
    re.compile(r"(?i)(AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"[A-Za-z0-9/+=]{32,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/=]+"),
    re.compile(r"(?i)://[^/\s:]+:[^/\s@]+@"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def scrub_secrets(value):
    """Recursively scrub secret-shaped values from a JSON-able
    structure (dict/list/str). Returns a scrubbed copy; the input
    is never mutated. A string is replaced whole when it looks like
    a secret; dict keys matching a secret name have their value
    replaced (recursing into dicts/lists first so structure is kept
    where it is safe)."""
    if isinstance(value, dict):
        out = {}
        for key, val in value.items():
            lowered = str(key).lower()
            if any(name in lowered for name in _SECRET_KEY_NAMES):
                out[key] = "[redacted]"
            else:
                out[key] = scrub_secrets(val)
        return out
    if isinstance(value, (list, tuple)):
        return [scrub_secrets(v) for v in value]
    if isinstance(value, str):
        for pattern in _SECRET_VALUE_PATTERNS:
            if pattern.search(value):
                return "[redacted]"
        return value
    return value


def start_run(db, run) -> None:
    run.status = "running"
    run.stage = "starting"
    run.started_at = datetime.utcnow()
    run.error = None
    db.commit()
