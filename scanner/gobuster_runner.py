"""Gobuster 3.8.2 content-discovery runner (MosNIC 1.10.0).

Install: GitHub release tarball (static Go binary, ~9.6 MB) + sha256
in the scanner image. No JSON output mode — -o writes only result
lines (banner goes to stdout/stderr, not the file). Sample:
``api                  (Status: 301) [Size: 0] [--> /api/]``

Modes: dir / dns / vhost (fuzz/tftp/s3/gcs are out of scope for
own-network use). dir: -u URL, -w wordlist, -t threads (default 10),
-x extensions, -s status codes. dns: --domain, -w, -t, --wildcard.
vhost: -u, -w, -t, --append-domain. Flag trap: dns uses --domain/--do,
NOT -d (-d is delay — passing a domain to -d is a parse error, exit 1).

Exit codes: 0 = finished (even with 0 hits — 0 results is a completed
run, not an error); 1 = usage / DNS-wildcard abort / precheck failure.
The DNS wildcard guard aborts when the resolver returns the same IP
for every name — the runner surfaces that as a loud failure naming
the --wildcard option instead of importing 10/10 fake hits.

Wordlists: no default ships with gobuster. MosNIC ships a modest
curated default in-repo (scanner/wordlists/) and accepts user uploads
(stored in the nnic_wordlists volume, listed with line counts).

Findings: found paths are discovery, not vulnerabilities — only paths
matching a sensitive-name list (admin/login/backup/.env/config/...)
become low-severity findings ("Sensitive path found: /admin").
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, _env, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run,
    record_engine_version, run_process, start_run, store_results,
    store_findings_for_engine,
)

_ensure_project_root()

GOBUSTER_VERSION = "3.8.2"

DIR_LINE_RE = re.compile(
    r"^(\S+)\s+\(Status:\s*(\d+)\)\s+\[Size:\s*(\d+)\](?:\s+\[-->\s*(\S+)\])?")
DNS_LINE_RE = re.compile(r"^(\S+)\s+(\S+)$")
SENSITIVE_PATHS = ("admin", "login", "backup", ".env", "config", "passwd",
                   "secret", "private", "db", "sql", "wp-admin", "phpmyadmin")


def gobuster_bin() -> str:
    return _env("GOBUSTER_PATH", "gobuster")


def wordlist_dir() -> Path:
    return Path(os.environ.get("WORDLIST_DIR", "/app/wordlists"))


def default_wordlist(mode: str) -> Path:
    """The in-repo curated default for a mode (scanner/wordlists/)."""
    name = "subdomains.txt" if mode in ("dns", "vhost") else "common.txt"
    here = Path(__file__).resolve().parent / "wordlists" / name
    if here.exists():
        return here
    return wordlist_dir() / name


def resolve_wordlist(name: str | None, mode: str) -> str:
    """Resolve a wordlist choice to a path: 'default' (or empty) ->
    the curated in-repo list; otherwise a file in the wordlists
    volume (uploaded lists). Raises ValueError when missing."""
    if not name or name == "default":
        path = default_wordlist(mode)
    else:
        base = Path(name).name  # never a path traversal
        path = wordlist_dir() / base
        if not path.exists():
            path = Path(__file__).resolve().parent / "wordlists" / base
    if not path.exists():
        raise ValueError(f"wordlist not found: {name or 'default'}")
    return str(path)


def build_gobuster_args(*, mode: str, target: str, wordlist: str,
                        threads: int = 10, extensions: str = "",
                        status_codes: str = "", wildcard: bool = False,
                        append_domain: bool = False,
                        output_file: str) -> list[str]:
    """argv list for one gobuster mode. Never shell=True."""
    if mode not in ("dir", "dns", "vhost"):
        raise ValueError(f"unsupported gobuster mode: {mode!r}")
    args = [gobuster_bin(), mode]
    if mode == "dir":
        args += ["-u", target, "-w", wordlist, "-t", str(int(threads)),
                 "-o", output_file, "-q", "--no-progress"]
        if extensions:
            args += ["-x", extensions]
        if status_codes:
            args += ["-s", status_codes]
    elif mode == "dns":
        args += ["--domain", target, "-w", wordlist, "-t", str(int(threads)),
                 "-o", output_file, "-q", "--no-progress"]
        if wildcard:
            args.append("--wildcard")
    else:  # vhost
        args += ["-u", target, "-w", wordlist, "-t", str(int(threads)),
                 "-o", output_file, "-q", "--no-progress"]
        if append_domain:
            args.append("--append-domain")
    return args


def parse_gobuster_dir(text: str) -> list[dict]:
    """Parse gobuster dir -o lines: 'path (Status: NNN) [Size: N]
    [--> /target/]'. Lines that do not match are skipped (the file
    has no other content by construction)."""
    rows: list[dict] = []
    for line in text.splitlines():
        m = DIR_LINE_RE.match(line.strip())
        if not m:
            continue
        path, status, size, redirect = m.groups()
        # Gobuster prints paths with a leading slash ("/admin"); the
        # stored value drops it — the sensitive-path finding formats
        # "/{value}", and _is_sensitive() strips it too.
        path = path.lstrip("/")
        rows.append({"kind": "path", "value": path, "source": "gobuster",
                     "extra": {"status": int(status), "size": int(size),
                               "redirect": redirect}})
    return rows


def parse_gobuster_dns(text: str) -> list[dict]:
    """Parse gobuster dns -o lines: 'subdomain  IP'. (Wildcard runs
    that return the same IP for everything are a probe artefact, not
    real data — the caller must have passed --wildcard explicitly.)"""
    rows: list[dict] = []
    for line in text.splitlines():
        m = DNS_LINE_RE.match(line.strip())
        if not m:
            continue
        name, ip = m.groups()
        rows.append({"kind": "host", "value": name, "source": "gobuster",
                     "extra": {"ip": ip}})
    return rows


def _is_sensitive(path: str) -> bool:
    lowered = path.strip("/").lower()
    return any(lowered == s or lowered.startswith(s + "/") or s in lowered.split("/")
               for s in SENSITIVE_PATHS)


def run_gobuster_run(run_id: str, *, db_factory=None, secrets: dict | None = None) -> dict:
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("gobuster")
    result_model = engine_result_model("gobuster")
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        mode = str(options.get("mode") or "dir")
        threads = int(options.get("threads",
                                  engine_setting(db, "gobuster_threads", "10") or 10))
        wordlist = resolve_wordlist(
            options.get("wordlist") or engine_setting(db, "gobuster_wordlist", "default"),
            mode)
        out_dir = os.environ.get("SCAN_OUTPUT_DIR", "/app/reports/scans")
        os.makedirs(out_dir, exist_ok=True)
        out_file = os.path.join(out_dir, f"{run.id}.gobuster.txt")
        run.raw_output_path = out_file
        db.commit()
        argv = build_gobuster_args(
            mode=mode, target=run.target, wordlist=wordlist, threads=threads,
            extensions=str(options.get("extensions") or ""),
            status_codes=str(options.get("status_codes") or ""),
            wildcard=bool(options.get("wildcard", False)),
            append_domain=bool(options.get("append_domain", False)),
            output_file=out_file)
        try:
            proc = run_process(db, run, argv, 3600)
        except RunCancelled:
            return cancel_run(db, run)
        stderr = (proc.stderr or "") + (proc.stdout or "")
        if proc.returncode != 0:
            if "same IP for every domain" in stderr:
                raise RuntimeError(
                    "gobuster aborted: the DNS server returned the same IP "
                    "for every name (wildcard DNS). Re-run with the "
                    "'wildcard' option to force processing, or use a "
                    "resolver without wildcard answers.")
            raise RuntimeError(
                f"gobuster exited {proc.returncode}: {stderr[-800:]}")
        if not os.path.exists(out_file):
            raise RuntimeError("gobuster finished but wrote no output file")
        text = open(out_file, errors="replace").read()
        if mode == "dns":
            rows = parse_gobuster_dns(text)
        else:
            rows = parse_gobuster_dir(text)
        stored = store_results(db, run, rows, result_model)
        # Sensitive paths become low findings (discovery, not vulns).
        findings: list[dict] = []
        if mode in ("dir", "vhost"):
            from urllib.parse import urlparse
            host = urlparse(run.target).hostname or run.target
            for row in rows:
                if row["kind"] == "path" and _is_sensitive(row["value"]):
                    findings.append({
                        "template_id": "gobuster-sensitive-path",
                        "name": f"Sensitive path found: /{row['value']}",
                        "severity": "low", "host": host, "port": None,
                        "description": (f"The path /{row['value']} responds "
                                        f"({row['extra'].get('status')}) — it looks like an "
                                        f"admin/login/backup area. Check it is meant to be reachable."),
                        "matched_at": row["value"],
                        "reference": row["value"],
                        "remediation": "Restrict access to this path or remove it if it is not needed.",
                        "plain_summary": f"Sensitive path found: /{row['value']}.",
                        "module": "gobuster-sensitive-path",
                    })
        if findings:
            store_findings_for_engine(db, findings, "gobuster", engine_run_id=run.id)
        record_engine_version(db, "gobuster", GOBUSTER_VERSION,
                              f"Gobuster {GOBUSTER_VERSION}", status="current")
        return finish_run(db, run, counts={
            "hosts": sum(1 for r in rows if r["kind"] == "host"),
            "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "gobuster", GOBUSTER_VERSION,
                              f"Gobuster {GOBUSTER_VERSION}", status="failed",
                              error=str(e)[:500])
        return fail_run(db, run, str(e))
    finally:
        db.close()
