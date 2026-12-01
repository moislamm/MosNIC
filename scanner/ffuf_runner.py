"""ffuf 2.3.0 fuzzing runner (MosNIC 1.10.0).

Install: GitHub release tarball (static Go binary, ~10.5 MB) + sha256
in the scanner image. Verified against a local HTTP server: dir fuzz
found the same 4/9 paths as gobuster in 1.06 s; param fuzz without
calibration matched 5/5 identical responses (the server ignores the
query string) — auto-calibration (-ac) correctly filtered all 5.

CLI: ``ffuf -u <url-with-FUZZ> -w <wordlist> -mc <codes> -t <threads>
[-ac] -o <file> -of json -s -noninteractive``. -noninteractive is
mandatory (ffuf has an interactive console; without it the runner
can block waiting on stdin). -s silent. -of json (file output) — NOT
-json (NDJSON to stdout, a different shape).

Output JSON: {"commandline", "time", "results": [{"input": {"FUZZ":
payload}, "position", "status", "length", "words", "lines",
"content-type", "redirectlocation", "duration" (ns), "url", "host"}],
"config": {...full effective config...}}.

Threads: ffuf's own default is 40 — MosNIC ships 10 with a
plain-language note (user-settable, no cap). -ac defaults ON.
0 results (e.g. after -ac) is a completed run, not an error.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import urlparse

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, _env, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run,
    record_engine_version, run_process, start_run, store_results,
)
from scanner.gobuster_runner import default_wordlist, resolve_wordlist

_ensure_project_root()

FFUF_VERSION = "2.3.0"


def ffuf_bin() -> str:
    return _env("FFUF_PATH", "ffuf")


def build_ffuf_args(*, url: str, wordlist: str, match_codes: str = "200,301,302,403",
                    threads: int = 10, auto_calibrate: bool = True,
                    filter_size: str = "", max_time: int | None = None,
                    recursion: bool = False,
                    output_file: str) -> list[str]:
    """argv list. Never shell=True. -s -noninteractive always."""
    if "FUZZ" not in url:
        raise ValueError("ffuf URL must contain the FUZZ keyword")
    args = [ffuf_bin(), "-u", url, "-w", wordlist,
            "-mc", match_codes, "-t", str(int(threads)),
            "-o", output_file, "-of", "json", "-s", "-noninteractive"]
    if auto_calibrate:
        args.append("-ac")
    if filter_size:
        args += ["-fs", filter_size]
    if max_time:
        args += ["-maxtime", str(int(max_time))]
    if recursion:
        args.append("-recursion")
    return args


def parse_ffuf_json(text: str) -> list[dict]:
    """Parse ffuf -of json output. Returns [{kind, value, source,
    extra}]: kind 'host' when FUZZ is in the hostname, 'param' when
    FUZZ is in the query string, else 'path'. A payload hit is
    *accepted*, not *vulnerable* — the value/label says so."""
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ValueError(f"ffuf JSON output is not valid JSON: {e}")
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("ffuf JSON output must be an object with a 'results' list")
    rows: list[dict] = []
    for item in data["results"]:
        if not isinstance(item, dict):
            continue
        payload = str((item.get("input") or {}).get("FUZZ") or "")
        url = str(item.get("url") or "")
        if not payload and not url:
            continue
        parsed = urlparse(url)
        if "FUZZ" in (parsed.hostname or "") or (payload and payload in (parsed.hostname or "")):
            kind, value = "host", payload or parsed.hostname or url
        elif parsed.query:
            kind, value = "param", f"?{payload}=" if payload else url
        else:
            kind, value = "path", parsed.path.lstrip("/") or payload or url
        rows.append({"kind": kind, "value": value, "source": "ffuf",
                     "extra": {"status": item.get("status"),
                               "length": item.get("length"),
                               "words": item.get("words"),
                               "lines": item.get("lines"),
                               "content_type": item.get("content-type"),
                               "redirect": item.get("redirectlocation"),
                               "duration_ns": item.get("duration"),
                               "url": url, "host": item.get("host"),
                               "payload": payload}})
    return rows


def run_ffuf_run(run_id: str, *, db_factory=None, secrets: dict | None = None) -> dict:
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("ffuf")
    result_model = engine_result_model("ffuf")
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        threads = int(options.get("threads",
                                  engine_setting(db, "ffuf_threads", "10") or 10))
        match_codes = str(options.get("match_codes") or
                          engine_setting(db, "ffuf_match_codes", "200,301,302,403"))
        auto_calibrate = bool(options.get("auto_calibrate",
                                          engine_setting(db, "ffuf_auto_calibrate", "true") == "true"))
        wordlist = resolve_wordlist(
            options.get("wordlist") or engine_setting(db, "ffuf_wordlist", "default"),
            "dir")
        out_dir = os.environ.get("SCAN_OUTPUT_DIR", "/app/reports/scans")
        os.makedirs(out_dir, exist_ok=True)
        out_file = os.path.join(out_dir, f"{run.id}.ffuf.json")
        run.raw_output_path = out_file
        db.commit()
        argv = build_ffuf_args(
            url=run.target, wordlist=wordlist, match_codes=match_codes,
            threads=threads, auto_calibrate=auto_calibrate,
            filter_size=str(options.get("filter_size") or ""),
            max_time=options.get("max_time"),
            recursion=bool(options.get("recursion", False)),
            output_file=out_file)
        try:
            proc = run_process(db, run, argv, 3600)
        except RunCancelled:
            return cancel_run(db, run)
        if proc.returncode != 0:
            raise RuntimeError(
                f"ffuf exited {proc.returncode}: {(proc.stderr or proc.stdout or '')[-800:]}")
        if not os.path.exists(out_file):
            raise RuntimeError("ffuf finished but wrote no output file")
        rows = parse_ffuf_json(open(out_file, errors="replace").read())
        stored = store_results(db, run, rows, result_model)
        record_engine_version(db, "ffuf", FFUF_VERSION,
                              f"ffuf {FFUF_VERSION}", status="current")
        return finish_run(db, run, counts={
            "hosts": sum(1 for r in rows if r["kind"] == "host"),
            "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "ffuf", FFUF_VERSION,
                              f"ffuf {FFUF_VERSION}", status="failed",
                              error=str(e)[:500])
        return fail_run(db, run, str(e))
    finally:
        db.close()
