"""subfinder 2.17.0 passive subdomain-enumeration runner (MosNIC 1.14.0).

Install choice: prebuilt Go binary (GitHub release zip, sha256
verified in scanner/Dockerfile — the Gobuster/ffuf pattern). No Go
toolchain in the image.

CLI (verified against the real 2.17.0 binary's -h in the probe,
the design notes/engine-briefs/ — re-verify if the pin changes):
``subfinder -d <domain> -oJ -o <out.jsonl> -silent -duc [-all]
[-recursive] [-s <sources>] [-pc <provider-config.yaml>]
[-timeout <seconds>] [-max-time <minutes>]``
-oJ is JSONL (one object per subdomain, {"host": ..., "source": ...});
-cs adds "sources": [...] with every source that reported it.
-all queries every source, not only the fast ones (default is the
fast set). -recursive enumerates under found subdomains (default
OFF). API keys come from a provider-config.yaml the runner writes
per run from the vault (never from a file baked into the image,
never from environment variables that persist).

Sources (from `subfinder -ls` on the pinned version — 54 total):
12 keyless, 5 optional-key (~), 37 keyed (*). The allowlist below
is that -ls output; an unknown source is a 400 at creation time,
never passed to the binary. The run summary records how many
sources answered vs how many were skipped for lack of a key.

Exit-code trap (same family as theHarvester): subfinder exits 0
even when EVERY source fails or is skipped — success lives in the
output + the -stats table, never in the exit code. A run that
returns 0 because every source needed a key, or because every
source that ran errored, FAILS loudly with that reason. A run
where sources ran cleanly and the domain genuinely has no public
subdomains COMPLETES with 0 (a legitimate empty result — the
Amass rule).
"""
from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from datetime import datetime
from pathlib import Path

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, _env, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, is_cancelled, load_run,
    record_engine_version, run_process, start_run, store_results,
)

_ensure_project_root()

SUBFINDER_VERSION = "2.17.0"

# The pinned version's `-ls` output (probe 2026-11-30): 54 sources.
# Keyless (12): work with no keys. Optional-key (5, `~`): work
# without a key, better with one. Keyed (37, `*`): skipped without
# a key — the runner's fail-loud logic names them.
KEYLESS_SOURCES = (
    "anubis", "commoncrawl", "crtsh", "digitorus", "hudsonrock",
    "rapiddns", "scanmalware", "shodanct", "sitedossier", "thc",
    "threatcrowd", "waybackarchive",
)
OPTIONAL_KEY_SOURCES = (
    "crtname", "hackertarget", "reconeer", "subdomaincenter", "submd",
)
KEYED_SOURCES = (
    "alienvault", "bevigil", "bufferover", "builtwith", "c99", "censys",
    "certspotter", "chaos", "chinaz", "digitalyama", "dnsdb",
    "dnsdumpster", "dnsrepo", "domainsproject", "driftnet", "fofa",
    "fullhunt", "github", "intelx", "leakix", "merklemap", "netlas",
    "onyphe", "profundis", "pugrecon", "quake", "redhuntlabs", "robtex",
    "rsecloud", "securitytrails", "shodan", "threatbook", "urlscan",
    "virustotal", "whoisxmlapi", "windvane", "zoomeyeapi",
)
KNOWN_SOURCES = set(KEYLESS_SOURCES) | set(OPTIONAL_KEY_SOURCES) | set(KEYED_SOURCES)


def subfinder_bin() -> str:
    return _env("SUBFINDER_PATH", "subfinder")


def subfinder_timeout_seconds(db=None) -> int:
    if db is not None:
        try:
            return int(engine_setting(db, "subfinder_timeout_seconds", "0"))
        except ValueError:
            pass
    return int(_env("SUBFINDER_TIMEOUT_SECONDS", "0"))


def validate_sources(sources: list[str]) -> list[str]:
    """Normalise + allowlist the requested sources (400-style
    ValueError on anything unknown). An empty list means the pinned
    version's fast set (subfinder's own default)."""
    cleaned = [str(s).strip().lower() for s in sources if str(s).strip()]
    unknown = sorted(set(cleaned) - KNOWN_SOURCES)
    if unknown:
        raise ValueError(f"unknown subfinder source(s): {', '.join(unknown)}")
    return sorted(set(cleaned))


def build_subfinder_args(*, domain: str, output_file: str,
                         sources: list[str] | None = None,
                         all_sources: bool = False,
                         recursive: bool = False,
                         provider_config: str | None = None,
                         timeout_seconds: int = 30,
                         max_time_minutes: int = 10) -> list[str]:
    """argv list for one subfinder run. Never shell=True. -duc
    disables the update check (no network call to GitHub at run
    time); -silent keeps stdout parseable (only subdomains +
    the -stats table)."""
    args = [subfinder_bin(), "-d", domain, "-oJ", "-o", output_file,
            "-silent", "-duc", "-stats",
            "-timeout", str(int(timeout_seconds)),
            "-max-time", str(int(max_time_minutes))]
    if all_sources:
        args.append("-all")
    if recursive:
        args.append("-recursive")
    if sources:
        args += ["-s", ",".join(sources)]
    if provider_config:
        args += ["-pc", provider_config]
    return args


def parse_subfinder_json(text: str) -> list[dict]:
    """Parse subfinder -oJ JSONL output (one object per subdomain).
    Tolerant of both shapes: {"host", "source"} and -cs output
    {"host", "sources": [...]}. Malformed lines are counted and
    skipped, never fatal."""
    rows: list[dict] = []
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
        host = obj.get("host")
        if not isinstance(host, str) or not host.strip():
            continue
        sources = obj.get("sources") or []
        source = obj.get("source")
        if not source and sources:
            source = sources[0]
        rows.append({"kind": "host", "value": host.strip(),
                     "source": source or "subfinder",
                     "extra": {"sources": list(sources)} if len(sources) > 1 else {}})
    return rows


def parse_subfinder_txt(text: str) -> list[str]:
    """Parse a plain list (one subdomain per line) — the import
    fallback. Returns the subdomain strings."""
    names: list[str] = []
    for line in text.splitlines():
        name = line.strip().rstrip(".")
        if name and re.fullmatch(r"[A-Za-z0-9_.*-]+(\.[A-Za-z0-9_.*-]+)*", name):
            names.append(name)
    return names


_STATS_ROW = re.compile(
    r"^\s*(\S+)\s+\S+\s+(\d+)\s+(\d+)\s+(\d+)\s*$")


def parse_subfinder_stats(stdout: str) -> tuple[dict[str, dict], list[str]]:
    """Parse the -stats table + the skipped-sources section from
    subfinder's stdout.

    Returns ({source: {results, requests, errors}}, [skipped]).
    The stats table lists per-source results/requests/errors; the
    skipped section lists the keyed sources that never ran. Both
    are best-effort — an unparseable stdout yields ({}, []) and the
    caller falls back to the row count alone."""
    stats: dict[str, dict] = {}
    skipped: list[str] = []
    in_stats = False
    in_skipped = False
    for line in (stdout or "").splitlines():
        if "Printing source statistics" in line:
            in_stats = True
            in_skipped = False
            continue
        if "sources were included but skipped" in line:
            in_skipped = True
            in_stats = False
            continue
        if in_stats:
            m = _STATS_ROW.match(line)
            if m:
                stats[m.group(1)] = {
                    "results": int(m.group(2)),
                    "requests": int(m.group(3)),
                    "errors": int(m.group(4)),
                }
            elif line.strip() == "" and stats:
                in_stats = False
        elif in_skipped:
            name = line.strip()
            if name and re.fullmatch(r"[a-z0-9]+", name):
                skipped.append(name)
            elif name == "":
                in_skipped = False
    return stats, skipped


def _write_provider_config(db, sources: list[str]) -> str | None:
    """Assemble a provider-config.yaml from the vault for the
    requested keyed sources. Returns the temp path (0600, deleted
    by the caller) or None when no keyed source has a stored key.
    The runner reads the vault rows itself — the secret never
    travels in a Celery task arg."""
    from backend.app.models import EngineCredential
    from backend.app.services.secrets import decrypt_secret
    wanted = [s for s in (sources or []) if s in KEYED_SOURCES or s in OPTIONAL_KEY_SOURCES]
    if not wanted:
        return None
    keys: dict[str, list[str]] = {}
    for row in db.query(EngineCredential).filter(
            EngineCredential.kind == "subfinder",
            EngineCredential.provider.in_(wanted)).all():
        secret = decrypt_secret(row.secret_encrypted)
        if secret:
            keys.setdefault(row.provider, []).append(secret)
    if not keys:
        return None
    fd, path = tempfile.mkstemp(prefix="subfinder-pc-", suffix=".yaml")
    try:
        os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w") as fh:
            for provider in sorted(keys):
                fh.write(f"{provider}:\n")
                for key in keys[provider]:
                    fh.write(f"  - {json.dumps(key)}\n")
    except Exception:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return path


def _output_dir() -> Path:
    return Path(os.environ.get("SCAN_OUTPUT_DIR", "/app/reports/scans"))


def run_subfinder_run(run_id: str, *, db_factory=None, secrets: dict | None = None) -> dict:
    """Run one subfinder run row to completion. Raises on failure
    (the Celery task marks the row FAILED); returns the summary dict."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("subfinder")
    result_model = engine_result_model("subfinder")
    provider_config = None
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        sources = validate_sources(options.get("sources") or [])
        all_sources = bool(options.get("all", False))
        recursive = bool(options.get("recursive", False))
        timeout = subfinder_timeout_seconds(db)
        out_dir = _output_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = str(out_dir / f"{run.id}-subfinder.jsonl")
        run.raw_output_path = out_path
        db.commit()
        provider_config = _write_provider_config(db, sources)
        run.stage = "enumerating"
        db.commit()
        argv = build_subfinder_args(
            domain=run.target, output_file=out_path, sources=sources,
            all_sources=all_sources, recursive=recursive,
            provider_config=provider_config,
            timeout_seconds=30 if timeout == 0 else min(timeout, 30),
            max_time_minutes=10 if timeout == 0 else max(1, timeout // 60))
        try:
            proc = run_process(db, run, argv, timeout if timeout > 0 else None)
        except RunCancelled:
            return cancel_run(db, run)
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        if proc.returncode != 0:
            raise RuntimeError(
                f"subfinder failed (exit {proc.returncode}): "
                f"{(stderr or stdout)[-500:]}")
        rows: list[dict] = []
        if Path(out_path).exists():
            rows = parse_subfinder_json(Path(out_path).read_text(errors="replace"))
        stored = store_results(db, run, rows, result_model)
        stats, skipped = parse_subfinder_stats(stdout)
        keyed_configured = 0
        if provider_config:
            try:
                from backend.app.models import EngineCredential
                keyed_configured = db.query(EngineCredential).filter(
                    EngineCredential.kind == "subfinder").count()
            except Exception:
                keyed_configured = 0
        counts = {
            "emails": 0,
            "hosts": sum(1 for r in rows if r["kind"] == "host"),
            "ips": 0,
            "results": stored,
        }
        if stored == 0:
            # Fail loud when the zero is explained by the sources,
            # not by the domain: every source that ran errored, or
            # every source was skipped for lack of a key. A domain
            # with no public subdomains (sources ran clean, 0
            # results) completes honestly with 0.
            attempted = {s: v for s, v in stats.items() if v["requests"] > 0}
            all_failed = bool(attempted) and all(
                v["errors"] > 0 and v["results"] == 0 for v in attempted.values())
            none_ran = not attempted
            if all_failed or none_ran:
                detail = []
                if skipped:
                    detail.append(f"skipped for lack of a key: {', '.join(sorted(skipped))}")
                if all_failed:
                    detail.append(
                        "every keyless source that ran errored "
                        f"({len(attempted)} source(s): "
                        + ", ".join(sorted(attempted)) + ")")
                raise RuntimeError(
                    "subfinder found nothing: " + "; ".join(detail)
                    + ". Add API keys in Settings → Engine credentials, "
                      "or check the domain has public records.")
        record_engine_version(
            db, "subfinder", SUBFINDER_VERSION,
            f"subfinder {SUBFINDER_VERSION} · {len(stats)} sources ran, "
            f"{len(skipped)} skipped for lack of a key, "
            f"{keyed_configured} keyed source(s) configured",
            status="current")
        return finish_run(db, run, counts=counts)
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "subfinder", SUBFINDER_VERSION,
                              f"subfinder {SUBFINDER_VERSION}", status="failed",
                              error=str(e)[:500])
        return fail_run(db, run, str(e))
    finally:
        if provider_config:
            try:
                os.unlink(provider_config)
            except OSError:
                pass
        db.close()


def test_subfinder_credential(db, cred) -> tuple[bool, str | None]:
    """Probe one subfinder API key: run subfinder against the
    user's own domain (example.com) with ONLY this credential's
    source, and read that source's row in the -stats table.
    Returns (ok, error).

    Pass = the source ran with zero errors (results do not matter —
    the domain may simply have no subdomains on that source).
    Fail = the source errored (a bad key is the usual cause), was
    skipped, or never reported. The key is passed via a 0600
    provider-config temp file, deleted after — never on a command
    line, never in a log.
    """
    import subprocess

    provider = str(cred.provider or "").strip()
    if provider not in KNOWN_SOURCES:
        return False, f"unknown subfinder source {provider!r}"
    if provider in KEYLESS_SOURCES:
        # A keyless source needs no key — there is nothing to test.
        # (An earlier version fell through to the provider-config
        # write, which returns None for keyless sources, and the
        # caller misreported that as "cannot be decrypted".)
        return False, f"source {provider} needs no API key — nothing to test"
    provider_config = None
    try:
        provider_config = _write_provider_config(db, [provider])
        if provider_config is None:
            return False, (
                f"credential {cred.name!r} cannot be decrypted — it "
                "needs re-entering in Settings → Engine credentials")
        argv = [
            subfinder_bin(), "-d", "example.com", "-s", provider,
            "-oJ", "-o", "-", "-silent", "-duc", "-stats",
            "-timeout", "30", "-max-time", "10",
            "-pc", provider_config,
        ]
        try:
            proc = subprocess.run(
                argv, capture_output=True, text=True, timeout=300,
                start_new_session=True)
        except FileNotFoundError:
            return False, ("subfinder is not installed — rebuild the "
                           "scanner image (scanner/Dockerfile)")
        except subprocess.TimeoutExpired:
            return False, "subfinder timed out after 300s"
        if proc.returncode != 0:
            tail = ((proc.stderr or proc.stdout or "").strip()
                    .splitlines() or ["subfinder failed"])[-1][:500]
            return False, f"subfinder exited {proc.returncode}: {tail}"
        stats, skipped = parse_subfinder_stats(proc.stdout or "")
        if provider in skipped:
            return False, (
                f"source {provider} was skipped — the key was not "
                "accepted")
        row = stats.get(provider)
        if row is None:
            return False, (
                f"source {provider} did not report — see the scanner logs")
        if row["requests"] == 0:
            return False, f"source {provider} did not run"
        if row["errors"] > 0:
            return False, (
                f"source {provider} errored ({row['errors']} error(s)) — "
                "the key was rejected or the source is down")
        return True, None
    finally:
        if provider_config:
            try:
                os.unlink(provider_config)
            except OSError:
                pass
