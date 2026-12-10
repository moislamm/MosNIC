"""Nikto 2.6.1 web vulnerability scanner runner (MosNIC 1.10.0).

Install: git 2.6.1 + libxml-writer-perl + libjson-perl (apt 2.1.5 has
two output bugs 2.6.1 fixes: scanend stuck at epoch, and the CSV IP
column rendered as a stringified Perl reference) + libnet-ssleay-perl
+ libio-socket-ssl-perl (1.17.15: Nikto's TLS/SSL support REQUIRES
Net::SSLeay — without it every HTTPS scan fails with "TLS/SSL support
not available" and no XML output, while HTTP scans work fine; the
missing packages shipped unnoticed from 1.10.0 until a user hit it
live 2026-12-01. The scanner/Dockerfile now probes for SSL support
at build time, and this runner turns that failure into a plain-words
error instead of Nikto's Perl warning).

CLI: ``nikto -h <url> -Format xml -o <file> [-Tuning <cats>]
[-timeout <s>]``. There is NO JSON output (-Format json errors but
still exits 0 — never trust the exit code alone; the runner validates
the output file exists, is non-empty and parses). Multiple -o/-Format
pairs do NOT work (only the last is honoured) — one output file per
run. Parse XML, never CSV.

XML: <niktoscan><scandetails targetip targethostname targetport
targetbanner ...><item id osvdbid method><description><uri>
<namelink><iplink>. 2.6.1 fixes the 2.1.5 scanend epoch bug.

Severity is a MOSNIC decision, not a Nikto fact (Nikto reports an
OSVDB id and NOTHING ELSE — no severity, no CVE, no CVSS; do not
invent any). Decided mapping (parent, 2026-11-29): Tuning 8/9/4 →
high, 5/6/7/0/a → medium, 2/3 → low, 1/b → info. The XML carries NO
tuning category per item, so the runner applies the table when the
run used a SINGLE tuning category, and keyword rules (below) on
all-tuning runs; unknown defaults to info. OSVDB links point at
osvdb.org, dead since 2016 — the UI links the finding URI, never
osvdblink.
"""
from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, _env, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run,
    record_engine_version, run_process, start_run, store_results,
    store_findings_for_engine,
)

_ensure_project_root()

NIKTO_VERSION = "2.6.1"

# 1.17.15: Nikto's marker when the scanner image has no TLS/SSL
# support (Net::SSLeay missing). Without it, an HTTPS scan fails
# with a Perl warning about an uninitialised $LW2::_SSL_LIBRARY
# and no XML output — the runner turns that into a plain-words
# error naming the missing piece, so the cause is obvious.
SSL_UNAVAILABLE_RE = re.compile(r"TLS/SSL support not available", re.I)


def nikto_ssl_unavailable(output: str) -> bool:
    """True when Nikto's output says TLS/SSL support is missing."""
    return bool(output) and bool(SSL_UNAVAILABLE_RE.search(output))

# Decided severity mapping, by Nikto tuning category (see module
# docstring): 8 Command Execution / 9 SQL Injection / 4 Injection →
# high; 5 Remote File Retrieval (in web root) / 6 DoS / 7 Remote File
# Retrieval (server wide) / 0 File Upload / a Authentication Bypass →
# medium; 2 Misconfiguration / 3 Information Disclosure → low;
# 1 Interesting File / b Software Identification → info.
TUNING_SEVERITY = {
    "8": "high", "9": "high", "4": "high",
    "5": "medium", "6": "medium", "7": "medium", "0": "medium", "a": "medium",
    "2": "low", "3": "low",
    "1": "info", "b": "info",
}
# Keyword rules for all-tuning runs (XML carries no per-item category).
_HIGH_RE = re.compile(r"sql injection|command execution|remote shell|remote file inclusion|code execution|arbitrary file", re.I)
_MEDIUM_RE = re.compile(r"cross-site scripting|\bxss\b|authentication bypass|file upload|denial of service|remote file retrieval", re.I)
_LOW_RE = re.compile(r"misconfiguration|default file|information disclosure|directory listing|interesting file", re.I)


def nikto_bin() -> str:
    return _env("NIKTO_PATH", "nikto")


def build_nikto_args(*, url: str, tuning: str = "", timeout: int = 10,
                     output_file: str) -> list[str]:
    """argv list. Never shell=True. One -Format xml output only."""
    args = [nikto_bin(), "-h", url, "-Format", "xml", "-o", output_file,
            "-timeout", str(int(timeout))]
    tuning = (tuning or "").strip().lower()
    if tuning:
        if not re.fullmatch(r"[0-9abx]+", tuning):
            raise ValueError(f"invalid nikto tuning categories: {tuning!r}")
        args += ["-Tuning", tuning]
    return args


def nikto_severity_for(description: str, tuning: str = "") -> str:
    """Severity for one Nikto item. Single-category runs use the
    decided tuning table; all-tuning runs use the keyword rules;
    unknown defaults to info. OSVDB-0 header findings (e.g. missing
    X-Frame-Options) fall through to info."""
    tuning = (tuning or "").strip().lower()
    if len(tuning) == 1 and tuning in TUNING_SEVERITY:
        return TUNING_SEVERITY[tuning]
    desc = description or ""
    if _HIGH_RE.search(desc):
        return "high"
    if _MEDIUM_RE.search(desc):
        return "medium"
    if _LOW_RE.search(desc):
        return "low"
    return "info"


def parse_nikto_xml(text: str) -> tuple[dict, list[dict]]:
    """Parse Nikto -Format xml output. Returns (scan_details, items):
    details = {target_ip, target_hostname, target_port, target_banner,
    errors, checks}; items = [{id, osvdbid, method, description, uri,
    namelink}]. Raises ValueError on malformed XML or a missing
    <scandetails> (an empty/invalid file is a loud failure, never a
    silent empty run — Nikto exits 0 on invalid -Format)."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ValueError(f"nikto XML output is not valid XML: {e}")
    details_el = root.find(".//scandetails")
    if details_el is None:
        raise ValueError("nikto XML output has no <scandetails> element")
    details = {
        "target_ip": details_el.get("targetip") or "",
        "target_hostname": details_el.get("targethostname") or "",
        "target_port": details_el.get("targetport") or "",
        "target_banner": details_el.get("targetbanner") or "",
        "errors": details_el.get("errors") or "",
        "checks": details_el.get("checks") or "",
    }
    items: list[dict] = []
    for item in root.findall(".//item"):
        desc_el = item.find("description")
        uri_el = item.find("uri")
        name_el = item.find("namelink")
        items.append({
            "id": item.get("id") or "",
            "osvdbid": item.get("osvdbid") or "0",
            "method": item.get("method") or "",
            "description": (desc_el.text or "").strip() if desc_el is not None else "",
            "uri": (uri_el.text or "").strip() if uri_el is not None else "",
            "namelink": (name_el.text or "").strip() if name_el is not None else "",
        })
    return details, items


def _first_clause(description: str) -> str:
    """First clause of a description, for the finding name."""
    text = (description or "").strip().split(".")[0].strip()
    return text[:200] if text else "Nikto finding"


def run_nikto_run(run_id: str, *, db_factory=None, secrets: dict | None = None) -> dict:
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("nikto")
    result_model = engine_result_model("nikto")
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        tuning = str(options.get("tuning") or engine_setting(db, "nikto_tuning", "") or "")
        timeout = int(options.get("timeout_seconds",
                                  engine_setting(db, "nikto_timeout_seconds", "10") or 10))
        out_dir = os.environ.get("SCAN_OUTPUT_DIR", "/app/reports/scans")
        os.makedirs(out_dir, exist_ok=True)
        out_file = os.path.join(out_dir, f"{run.id}.nikto.xml")
        run.raw_output_path = out_file
        db.commit()
        argv = build_nikto_args(url=run.target, tuning=tuning,
                                timeout=timeout, output_file=out_file)
        try:
            proc = run_process(db, run, argv, 3600)
        except RunCancelled:
            return cancel_run(db, run)
        # Exit code is NOT trusted (invalid -Format still exits 0):
        # the output file must exist, be non-empty and parse.
        if not os.path.exists(out_file) or os.path.getsize(out_file) == 0:
            tail = (proc.stderr or proc.stdout or "")[-800:]
            if nikto_ssl_unavailable(tail):
                # 1.17.15: plain-words error — the Perl warning alone
                # ("Use of uninitialized value $LW2::_SSL_LIBRARY")
                # does not say what is actually wrong.
                raise RuntimeError(
                    "Nikto cannot scan this HTTPS target: TLS/SSL "
                    "support is not available in the scanner image "
                    "(Net::SSLeay is missing). Rebuild the scanner "
                    "image with libnet-ssleay-perl installed. "
                    f"Nikto said: {tail[-400:]}")
            raise RuntimeError(
                f"nikto wrote no XML output (exit {proc.returncode}): "
                f"{tail}")
        details, items = parse_nikto_xml(open(out_file, errors="replace").read())
        host = details["target_ip"] or details["target_hostname"] or urlparse(run.target).hostname or run.target
        try:
            port = int(details["target_port"]) if details["target_port"] else (urlparse(run.target).port or 80)
        except ValueError:
            port = 80
        rows: list[dict] = []
        findings: list[dict] = []
        for item in items:
            check_cancelled(db, run)
            template_id = (f"OSVDB-{item['osvdbid']}" if item["osvdbid"] != "0"
                           else f"nikto-{item['id'] or 'unknown'}")
            severity = nikto_severity_for(item["description"], tuning)
            name = _first_clause(item["description"])
            uri = item["uri"] or "/"
            # Value must distinguish distinct findings: Nikto emits
            # several items with the same method+URI (e.g. three
            # missing-header findings, all ``GET /`` with the same
            # check id) — the (run_id, kind, value, source) unique
            # constraint crashed the run live 2026-11-29. The first
            # clause of the description is the discriminator.
            rows.append({"kind": "finding", "value": f"{item['method']} {uri} — {name}",
                         "source": "nikto",
                         "extra": {"osvdbid": item["osvdbid"], "method": item["method"],
                                   "description": item["description"],
                                   "severity": severity}})
            findings.append({
                "template_id": template_id, "name": name,
                "severity": severity, "host": host, "port": port,
                "description": item["description"],
                "matched_at": item["namelink"] or None,
                "reference": item["namelink"] or uri,
                "remediation": ("Nikto ships no fix guidance. Review the "
                                "finding URI on your own host and apply the "
                                "usual hardening for this class of issue "
                                "(headers, default files, input handling)."),
                "plain_summary": f"Nikto found: {name} ({item['method']} {uri}).",
                "module": template_id,
            })
        stored = store_results(db, run, rows, result_model)
        store_findings_for_engine(db, findings, "nikto", engine_run_id=run.id)
        record_engine_version(db, "nikto", NIKTO_VERSION,
                              f"Nikto {NIKTO_VERSION} · db_tests 7,286",
                              status="current")
        return finish_run(db, run, counts={"hosts": 1 if items else 0,
                                            "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "nikto", NIKTO_VERSION,
                              f"Nikto {NIKTO_VERSION}", status="failed",
                              error=str(e)[:500])
        return fail_run(db, run, str(e))
    finally:
        db.close()
