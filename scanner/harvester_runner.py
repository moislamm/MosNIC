"""theHarvester 5.0.0 OSINT runner (MosNIC 1.10.0).

Install choice (probe report 2026-11-29, the design notes/engine-briefs/
harvester-probe-report.md): theHarvester 5.0.0 needs Python >=3.14,
so the scanner base image is python:3.14-slim and theHarvester is
installed from the GitHub source (``pip install theHarvester`` is a
stale 0.0.1 placeholder — do not use). Flags verified against the
real 5.0.0 binary's -h in the probe; re-verify if the pin changes.

CLI: ``theHarvester -d <domain> -b <source,...> -l <limit> -f <stem>``
writes <stem>.json / .xml / .jsonl. The JSONL is the canonical machine
format — parse THAT (the XML is lossy: standalone ips/urls/asns are
silently dropped). The XML is read ONLY for host<->IP pairings, which
exist there (``<host><ip/><hostname/></host>``) when -r is passed.

Exit-code trap: the CLI exits 0 even when EVERY source fails — success
lives in the JSONL summary line (evidence_status + per-source
statuses), never in the exit code. A run where all sources failed or
were skipped with zero results FAILS loudly.

Cancel: sources run one at a time (one -b invocation per source) and
the cancel flag is checked between sources, so a run stuck in one
source for minutes can still be cancelled promptly.

DNS lookup: the settings toggle maps to ``-r`` (resolve found names),
which is what produces host->IP pairings. ``-n`` is a PTR sweep of
each found IPv4's /24 — noisier and not what the graph needs. (The
design brief left the exact flag open pending the pinned -h; the probe
confirms -r is the resolver.)
"""
from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, _env, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, is_cancelled, load_run,
    record_engine_version, run_process, start_run, store_results,
)

_ensure_project_root()

HARVESTER_VERSION = "5.0.0"

# Default source set (probe §8): the 10 sources that completed cleanly
# with real or honestly-empty results, keyless, no browser, no scraping.
# crtsh and commoncrawl are opt-in (flaky/slow on the probe day).
DEFAULT_SOURCES = (
    "certspotter", "crt-name", "shodanct", "thc", "hackertarget",
    "rapiddns", "robtex", "urlscan", "haveibeenpwned", "hudsonrock",
)
# Sources theHarvester 5.0.0 knows (from `theHarvester -h`, probe §2):
# the full list is long; the allowlist below is the union of the
# probe's 67 sources plus the capability selectors. Anything else is
# rejected 400 at creation time, never passed to the binary.
KNOWN_SOURCES = set(DEFAULT_SOURCES) | {
    "crtsh", "commoncrawl", "apis-guru", "duckduckgo", "yahoo", "baidu",
    "otx", "sourcegraph", "gitlab", "waybackarchive", "subdomaincenter",
    "arquivo", "scanmalware", "subdomainapi", "shodan", "virustotal",
    "hunter", "brave", "github-code", "anubis", "certspotter",
    "all", "subdomains", "emails", "ips", "asns", "urls", "people",
    "breaches",
}
# JSONL type -> result kind (brief §1 schema).
_TYPE_KIND = {"hostname": "host", "ip": "ip", "email": "email",
              "url": "url", "person": "name"}


def harvester_bin() -> str:
    return _env("HARVESTER_PATH", "theHarvester")


def harvester_timeout_seconds(db=None) -> int:
    if db is not None:
        try:
            return int(engine_setting(db, "harvester_timeout_seconds", "1800"))
        except ValueError:
            pass
    return int(_env("HARVESTER_TIMEOUT_SECONDS", "1800"))


def build_harvester_args(*, domain: str, sources: list[str], limit: int,
                         dns_lookup: bool, output_stem: str) -> list[str]:
    """argv list for ONE source (sources run one at a time so cancel
    checks land between them). Never shell=True."""
    args = [harvester_bin(), "-d", domain, "-b", ",".join(sources),
            "-l", str(limit), "-f", output_stem]
    if dns_lookup:
        args.append("-r")
    return args


def validate_sources(sources: list[str]) -> list[str]:
    """Normalise + allowlist the requested sources (400-style
    ValueError on anything unknown)."""
    cleaned = [str(s).strip().lower() for s in sources if str(s).strip()]
    if not cleaned:
        raise ValueError("at least one source is required")
    unknown = sorted(set(cleaned) - KNOWN_SOURCES)
    if unknown:
        raise ValueError(f"unknown theHarvester source(s): {', '.join(unknown)}")
    if "all" in cleaned and len(cleaned) > 1:
        raise ValueError("'all' cannot be combined with other sources")
    return cleaned


def parse_harvester_jsonl(text: str) -> tuple[list[dict], dict]:
    """Parse theHarvester JSONL (canonical format, probe §4).

    Returns (rows, summary): rows are {kind, value, source, extra};
    summary is the final {"type": "summary", ...} line ({} when absent).
    Malformed lines are counted and skipped, never fatal.
    """
    rows: list[dict] = []
    summary: dict = {}
    malformed = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            malformed += 1
            continue
        if not isinstance(obj, dict):
            malformed += 1
            continue
        if obj.get("type") == "summary":
            summary = obj
            continue
        kind = _TYPE_KIND.get(str(obj.get("type") or ""))
        value = obj.get("value")
        if kind is None or not isinstance(value, str) or not value.strip():
            continue
        sources = obj.get("sources") or []
        rows.append({"kind": kind, "value": value.strip(),
                     "source": sources[0] if sources else None,
                     "extra": {"sources": sources} if len(sources) > 1 else {}})
    summary["_malformed_lines"] = malformed
    return rows, summary


def parse_harvester_json(text: str) -> list[dict]:
    """Fallback parser for theHarvester -f .json output (flat lists;
    source is unknown, so None). Used only when the .jsonl is missing."""
    try:
        obj = json.loads(text)
    except ValueError as e:
        raise ValueError(f"theHarvester JSON output is not valid JSON: {e}")
    if not isinstance(obj, dict):
        raise ValueError("theHarvester JSON output is not an object")
    rows: list[dict] = []
    for key, kind in (("hosts", "host"), ("ips", "ip"),
                      ("emails", "email"), ("urls", "url")):
        for value in obj.get(key) or []:
            if isinstance(value, str) and value.strip():
                rows.append({"kind": kind, "value": value.strip(),
                             "source": None, "extra": {}})
    return rows


def parse_harvester_xml_pairs(text: str) -> dict[str, str]:
    """Host -> IP pairings from the -f .xml output (only present when
    -r was passed). Returns {hostname: ip}. The XML is lossy for
    standalone ips/urls — it is read ONLY for these pairings."""
    pairs: dict[str, str] = {}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return pairs
    for host_el in root.findall("host"):
        ip_el = host_el.find("ip")
        name_el = host_el.find("hostname")
        if ip_el is not None and name_el is not None:
            ip = (ip_el.text or "").strip()
            name = (name_el.text or "").strip()
            if ip and name:
                pairs[name] = ip
    return pairs


def _output_dir() -> Path:
    return Path(os.environ.get("SCAN_OUTPUT_DIR", "/app/reports/scans"))


def run_harvester_run(run_id: str, *, db_factory=None, secrets: dict | None = None) -> dict:
    """Run one harvester run row to completion. Raises on failure
    (the Celery task marks the row FAILED); returns the summary dict."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("harvester")
    result_model = engine_result_model("harvester")
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        sources = validate_sources(options.get("sources") or list(DEFAULT_SOURCES))
        limit = int(options.get("limit", 500) or 500)
        dns_lookup = bool(options.get("dns_lookup", False))
        timeout = harvester_timeout_seconds(db)
        out_dir = _output_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        # NOTE: the stem must contain NO dots. theHarvester derives its
        # output filenames from -f via splitext, so a stem like
        # "<id>.harvester-crtsh" makes it write "<id>.jsonl" instead of
        # "<id>.harvester-crtsh.jsonl" — every source overwrote the
        # same files and the runner found none of them, so a live
        # 10-source run returned 0 rows (found live 2026-11-29).
        stem = str(out_dir / f"{run.id}-harvester")
        run.raw_output_path = f"{stem}.jsonl"
        db.commit()
        all_rows: list[dict] = []
        summaries: list[dict] = []
        failed_sources: list[str] = []
        for source in sources:
            check_cancelled(db, run)
            run.stage = f"source:{source}"
            db.commit()
            argv = build_harvester_args(domain=run.target, sources=[source],
                                        limit=limit, dns_lookup=dns_lookup,
                                        output_stem=f"{stem}-{source}")
            try:
                proc = run_process(db, run, argv, timeout)
            except RunCancelled:
                return cancel_run(db, run)
            jsonl_path = Path(f"{stem}-{source}.jsonl")
            if jsonl_path.exists():
                rows, summary = parse_harvester_jsonl(jsonl_path.read_text(errors="replace"))
            elif Path(f"{stem}-{source}.json").exists():
                rows = parse_harvester_json(Path(f"{stem}-{source}.json").read_text(errors="replace"))
                summary = {}
            else:
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"theHarvester source {source} failed (exit {proc.returncode}): "
                        f"{(proc.stderr or proc.stdout or '')[-500:]}")
                rows, summary = [], {}
            summaries.append(summary)
            executions = (summary.get("source_executions") or []) if summary else []
            for ex in executions:
                if ex.get("status") in ("failed", "rate-limited"):
                    failed_sources.append(f"{ex.get('source')}: {ex.get('status')}"
                                          f" ({ex.get('stop_reason') or ex.get('error_type') or '?'})")
            all_rows.extend(rows)
        # Host->IP pairings from the XML files (only when -r ran).
        pairs: dict[str, str] = {}
        if dns_lookup:
            for source in sources:
                xml_path = Path(f"{stem}-{source}.xml")
                if xml_path.exists():
                    pairs.update(parse_harvester_xml_pairs(
                        xml_path.read_text(errors="replace")))
        for row in all_rows:
            if row["kind"] == "ip" and pairs:
                host = next((h for h, ip in pairs.items() if ip == row["value"]), None)
                if host:
                    row.setdefault("extra", {})["resolves_host"] = host
        stored = store_results(db, run, all_rows, result_model)
        # Merge the per-source JSONL files into the run's canonical file.
        try:
            with open(f"{stem}.jsonl", "w") as fh:
                for source in sources:
                    p = Path(f"{stem}-{source}.jsonl")
                    if p.exists():
                        fh.write(p.read_text(errors="replace"))
        except OSError:
            pass
        counts = {
            "emails": sum(1 for r in all_rows if r["kind"] == "email"),
            "hosts": sum(1 for r in all_rows if r["kind"] == "host"),
            "ips": sum(1 for r in all_rows if r["kind"] == "ip"),
            "results": stored,
        }
        if stored == 0:
            # Zero results is only a failure when every source failed
            # or was skipped (theHarvester exits 0 regardless — the
            # summary is the authority, not the exit code).
            statuses = []
            for s in summaries:
                for ex in s.get("source_executions") or []:
                    statuses.append(ex.get("status"))
            if summaries and statuses and all(
                    st in ("failed", "skipped", "rate-limited") for st in statuses):
                raise RuntimeError(
                    "theHarvester found nothing: every source failed or "
                    f"was skipped ({'; '.join(failed_sources) or 'no per-source detail'})")
        record_engine_version(db, "harvester", HARVESTER_VERSION,
                              f"theHarvester {HARVESTER_VERSION} · {len(sources)} sources",
                              status="current")
        return finish_run(db, run, counts=counts)
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "harvester", HARVESTER_VERSION,
                              f"theHarvester {HARVESTER_VERSION}", status="failed",
                              error=str(e)[:500])
        return fail_run(db, run, str(e))
    finally:
        db.close()
