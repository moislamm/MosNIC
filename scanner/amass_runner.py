"""Amass v4.2.0 subdomain-enumeration runner (MosNIC 1.10.0).

Version decision (brief 2026-11-29): pin v4.2.0, NOT v5.1.3 — v5 is
a client + engine-daemon split and the engine would not start in the
probe sandbox (upstream issue #1082: "failed to obtain the BGPTools
IP address"). v4 is a single static binary, keyless by default
(53 of 99 sources available without keys; keyed sources self-disable
with a log line, no config needed).

CLI (verified against the real v4.2.0 `amass enum -h`):
``amass enum -d <domain> -o <txt> -timeout <minutes> -log <log>``
``-o`` writes ONE FQDN PER LINE, plain text (0 bytes when nothing is
found). The ``-oA`` JSON file is NOT written when zero assets are
found, so the runner never depends on it. ``-ip`` does NOT exist in
the v4.2.0 binary (guide lists it; the binary rejects it, exit 1) —
IPs are resolved by MosNIC itself. ``-include``/``-exclude`` flag
forms were INERT in the probe (still queried every source) — the
runner must not depend on them for source selection.

Probe caveat: Amass found 0 subdomains in every probe run because
this sandbox's egress breaks Amass's own HTTP/DNS clients (curl to
the same hosts works). A 0-result run is therefore COMPLETED with a
note, not a failure — but the first LIVE run must be passive-only
against the user's own domain and must show non-zero results before
Amass is called done. -brute / -active were NOT run in the probe.
"""
from __future__ import annotations

import os
import re
from datetime import datetime
from pathlib import Path

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, _env, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run,
    record_engine_version, run_process, start_run, store_results,
)

_ensure_project_root()

AMASS_VERSION = "4.2.0"


def amass_bin() -> str:
    return _env("AMASS_PATH", "amass")


def build_amass_args(*, domain: str, output_file: str, log_file: str,
                     timeout_minutes: int = 30, passive: bool = True,
                     brute: bool = False, active: bool = False,
                     wordlist: str | None = None) -> list[str]:
    """argv list for `amass enum`. Never shell=True. -brute/-active
    are user-chosen options only (never default); -passive is the
    default mode."""
    args = [amass_bin(), "enum", "-d", domain, "-o", output_file,
            "-timeout", str(int(timeout_minutes)), "-log", log_file,
            "-silent", "-nocolor"]
    if passive and not brute and not active:
        args.append("-passive")
    if brute:
        args.append("-brute")
        if wordlist:
            args += ["-w", wordlist]
    if active:
        args.append("-active")
    return args


def parse_amass_txt(text: str) -> list[str]:
    """Parse Amass -o output: one FQDN per line. Blank lines and
    comment lines are skipped; anything that is not a plausible
    hostname is skipped (never stored)."""
    out: list[str] = []
    for line in text.splitlines():
        name = line.strip().lower().rstrip(".")
        if not name or name.startswith("#"):
            continue
        if re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", name):
            out.append(name)
    return sorted(set(out))


def _resolve_ips(name: str) -> list[str]:
    """Resolve a subdomain to IPs with MosNIC's own resolver (Amass
    v4.2.0 prints no IPs). Best-effort: unresolvable names resolve to
    [] and are still stored as subdomains."""
    try:
        from backend.app.services.scope import default_resolver, dns_config_for_scope, load_scope
        cfg = dns_config_for_scope(load_scope(None))
        return default_resolver(name, cfg) or []
    except Exception:
        return []


def run_amass_run(run_id: str, *, db_factory=None, secrets: dict | None = None) -> dict:
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("amass")
    result_model = engine_result_model("amass")
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        timeout_minutes = int(options.get("timeout_minutes",
                                          engine_setting(db, "amass_timeout_minutes", "30") or 30))
        passive = bool(options.get("passive", engine_setting(db, "amass_passive", "true") == "true"))
        brute = bool(options.get("brute", engine_setting(db, "amass_brute", "false") == "true"))
        active = bool(options.get("active", engine_setting(db, "amass_active", "false") == "true"))
        out_dir = Path(os.environ.get("SCAN_OUTPUT_DIR", "/app/reports/scans"))
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = str(out_dir / f"{run.id}.amass.txt")
        log_file = str(out_dir / f"{run.id}.amass.log")
        run.raw_output_path = out_file
        db.commit()
        argv = build_amass_args(domain=run.target, output_file=out_file,
                                log_file=log_file, timeout_minutes=timeout_minutes,
                                passive=passive, brute=brute, active=active,
                                wordlist=options.get("wordlist"))
        try:
            proc = run_process(db, run, argv,
                               timeout_minutes * 60 + 300)
        except RunCancelled:
            return cancel_run(db, run)
        if proc.returncode != 0:
            raise RuntimeError(
                f"amass exited {proc.returncode}: {(proc.stderr or proc.stdout or '')[-800:]}")
        if not os.path.exists(out_file):
            raise RuntimeError("amass finished but wrote no output file")
        names = parse_amass_txt(Path(out_file).read_text(errors="replace"))
        rows: list[dict] = []
        ips_total = 0
        for name in names:
            check_cancelled(db, run)
            ips = _resolve_ips(name)
            ips_total += len(ips)
            rows.append({"kind": "host", "value": name, "source": "amass",
                         "extra": {"ips": ips}})
        stored = store_results(db, run, rows, result_model)
        run.progress_note = (
            f"{len(names)} subdomains" + (
                "" if names else
                " — 0 subdomains found. The keyless data sources "
                "returned nothing on this run (see the run log for "
                "per-source failures); a 0 here means 'nothing found "
                "by these sources', not 'the domain has no subdomains'."))
        # Commit here so the note is durable even if a later step
        # in this run fails before finish_run's commit.
        db.commit()
        record_engine_version(db, "amass", AMASS_VERSION,
                              f"Amass {AMASS_VERSION} · 53 keyless sources",
                              status="current")
        return finish_run(db, run, counts={
            "hosts": stored, "ips": ips_total, "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "amass", AMASS_VERSION,
                              f"Amass {AMASS_VERSION}", status="failed",
                              error=str(e)[:500])
        return fail_run(db, run, str(e))
    finally:
        db.close()
