"""WhatWeb 0.6.4 web-fingerprinting runner (MosNIC 1.10.0).

Install: git tag v0.6.4 + system Ruby (apt 0.5.5 is the fallback).
Verified end-to-end against a local fingerprint-rich server
(WordPress 6.5, jQuery 3.7.1, PHP 8.1.2 all detected; --log-json
schema captured in /tmp/whatweb-probe/). External runs were blocked
by sandbox DNS in the probe — re-run live.

CLI: ``whatweb --log-json <file> -a <aggression> <url>``.
--log-json is a JSON array, one object per target:
``{"target": url, "http_status": 200, "plugins": {"WordPress":
{"version": ["6.5"]}, "PHP": {"version": ["8.1.2"]}, "HTML5": {}, ...}}``
Plugin value keys: string[] / version[] / os[] / module[]; a plugin
with no match detail is {} (e.g. HTML5, Script).

Findings mapping: WhatWeb reports technology identification, NOT
vulnerabilities — no severity, no CVE, no CVSS. Every plugin WITH a
value becomes one VulnerabilityFinding, severity info, source
whatweb, template_id = plugin name. Bare {} plugins are stored as
run results and shown on the run page, but do NOT become finding
rows (they would be noise). Version strings can be dirty
("3.12.3,") — trailing punctuation is stripped before storing.
"""
from __future__ import annotations

import json
import os
import re
from urllib.parse import urlparse

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, _env, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run,
    record_engine_version, run_process, start_run, store_results,
    store_findings_for_engine,
)

_ensure_project_root()

WHATWEB_VERSION = "0.6.4"


def whatweb_bin() -> str:
    return _env("WHATWEB_PATH", "whatweb")


def build_whatweb_args(*, url: str, aggression: int, output_file: str) -> list[str]:
    """argv list. Never shell=True. Aggression 1/3/4 (2 exists in
    code but is not described in --help); default 1 (stealthy)."""
    if int(aggression) not in (1, 2, 3, 4):
        raise ValueError("whatweb aggression must be 1, 2, 3 or 4")
    return [whatweb_bin(), "--log-json", output_file,
            "-a", str(int(aggression)), url]


def clean_version(value: str) -> str:
    """Strip trailing punctuation/whitespace from a version string
    (WhatWeb reported Python as "3.12.3," — trailing comma)."""
    return re.sub(r"[,;\s]+$", "", str(value).strip())


def parse_whatweb_json(text: str) -> list[dict]:
    """Parse --log-json output. Returns [{plugin, values, display}]
    — one entry per plugin that has string/version/os/module values.
    Bare {} plugins are returned with values={} so the caller can
    store them as run results without making findings from them.
    An empty array [] is a valid result (no technologies detected /
    target unreachable) — the caller surfaces the log, not silence.
    """
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ValueError(f"whatweb JSON output is not valid JSON: {e}")
    if not isinstance(data, list):
        raise ValueError("whatweb JSON output must be a JSON array")
    out: list[dict] = []
    for target in data:
        if not isinstance(target, dict):
            continue
        plugins = target.get("plugins") or {}
        if not isinstance(plugins, dict):
            continue
        for name, detail in plugins.items():
            values: dict[str, list[str]] = {}
            if isinstance(detail, dict):
                for key in ("string", "version", "os", "module"):
                    vals = detail.get(key)
                    if isinstance(vals, list):
                        cleaned = [clean_version(v) for v in vals
                                   if isinstance(v, str) and v.strip()]
                        if cleaned:
                            values[key] = cleaned
            display = " ".join(values.get("version") or values.get("string") or [])
            out.append({"plugin": str(name), "values": values,
                        "display": display,
                        "target": str(target.get("target") or "")})
    return out


def _host_port(url: str) -> tuple[str, int | None]:
    parts = urlparse(url if "://" in url else f"http://{url}")
    host = parts.hostname or url
    port = parts.port
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return host, port


def run_whatweb_run(run_id: str, *, db_factory=None, secrets: dict | None = None) -> dict:
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("whatweb")
    result_model = engine_result_model("whatweb")
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        aggression = int(options.get("aggression",
                                     engine_setting(db, "whatweb_aggression", "1") or 1))
        out_dir = os.environ.get("SCAN_OUTPUT_DIR", "/app/reports/scans")
        os.makedirs(out_dir, exist_ok=True)
        out_file = os.path.join(out_dir, f"{run.id}.whatweb.json")
        run.raw_output_path = out_file
        db.commit()
        argv = build_whatweb_args(url=run.target, aggression=aggression,
                                  output_file=out_file)
        try:
            proc = run_process(db, run, argv, 1800)
        except RunCancelled:
            return cancel_run(db, run)
        if proc.returncode != 0:
            raise RuntimeError(
                f"whatweb exited {proc.returncode}: {(proc.stderr or proc.stdout or '')[-800:]}")
        if not os.path.exists(out_file):
            raise RuntimeError("whatweb finished but wrote no --log-json file")
        plugins = parse_whatweb_json(open(out_file, errors="replace").read())
        host, port = _host_port(run.target)
        rows: list[dict] = []
        findings: list[dict] = []
        for p in plugins:
            label = p["plugin"] + (f" {p['display']}" if p["display"] else "")
            rows.append({"kind": "technology", "value": label,
                         "source": "whatweb",
                         "extra": {"plugin": p["plugin"], "values": p["values"],
                                   "url": p["target"] or run.target}})
            if p["values"]:
                findings.append({
                    "template_id": p["plugin"],
                    "name": f"{label} detected",
                    "severity": "info", "host": host, "port": port,
                    "description": f"The website runs {label}.",
                    "matched_at": p["target"] or run.target,
                    "reference": label,
                    "remediation": ("WhatWeb identifies a technology, not a "
                                    "vulnerability — no fix applies. Check "
                                    "whether this version has known issues."),
                    "plain_summary": f"Website technology identified: {label}.",
                    "module": p["plugin"],
                })
        stored = store_results(db, run, rows, result_model)
        store_findings_for_engine(db, findings, "whatweb", engine_run_id=run.id)
        record_engine_version(db, "whatweb", WHATWEB_VERSION,
                              f"WhatWeb {WHATWEB_VERSION} · 1,835 plugins",
                              status="current")
        return finish_run(db, run, counts={"hosts": 1 if rows else 0,
                                            "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "whatweb", WHATWEB_VERSION,
                              f"WhatWeb {WHATWEB_VERSION}", status="failed",
                              error=str(e)[:500])
        return fail_run(db, run, str(e))
    finally:
        db.close()
