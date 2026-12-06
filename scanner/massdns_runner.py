"""massdns 1.1.0 bulk-DNS-resolution runner (MosNIC 1.14.0).

Install choice: built from source (GitHub release tarball, sha256
verified in scanner/Dockerfile — Debian bookworm ships no massdns
package). Binary is ~1 MB.

CLI (verified against the real 1.1.0 binary's -h in the probe,
the design notes/engine-briefs/ — re-verify if the pin changes):
``massdns -r <resolvers-file> -t <type> -o Je -w <out.ndjson>
<input-names-file>``
-o J is NDJSON (one JSON object per response packet); `e` also
writes a record for each terminal failure (timeout / NXDOMAIN-as-
failure), which the runner needs — without `e`, a name that never
answers simply vanishes and the run cannot distinguish "no answer"
from "not asked". -t takes ONE record type, so a run with several
types runs one invocation per type (cancel is checked between
them, the harvester pattern). --root is passed because the scanner
container runs as root and massdns would otherwise drop to the
nobody user and fail to write the output file into /app/reports
(single-purpose root container, no web port — same reasoning as
the scanner running as root at all).

Resolvers: system (the container's own resolvers, parsed out of
/etc/resolv.conf into a temp file — massdns wants bare IPs, one
per line), public (1.1.1.1 / 8.8.8.8 / 9.9.9.9, shipped in
scanner/resolvers/public-resolvers.txt), or custom (a user-pasted
list from Settings). Resolving against public resolvers at high
volume can look like abuse from the home IP; the default (system
DNS) is the polite one.

Results: one row per (name, record type). A name with no answer
is stored as kind "nxdomain" — the "does not exist" answer is
evidence, not a dropped row. A name that timed out on every
resolver is kind "timeout". massdns produces NO findings — a
resolved name is not a vulnerability — so nothing goes to
vulnerability_findings.

NDJSON shape (probe-verified): a success is
{"name": "example.com.", "type": "A", "class": "IN",
 "status": "NOERROR", "data": {"answers": [{"name": ...,
 "type": "A", "class": "IN", "ttl": 300, "data": "93.184.216.34"}]},
 "resolver": "1.1.1.1"}; a terminal failure is
{"name": "...", "type": "A", "class": "IN", "error": "TIMEOUT"}
(no "data" key). NXDOMAIN arrives as status NXDOMAIN with an
empty answers list.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime
from pathlib import Path

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, _env, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, is_cancelled, load_run,
    record_engine_version, run_process, start_run, store_results,
)

_ensure_project_root()

MASSDNS_VERSION = "1.1.0"

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS")

# The curated public resolver list (brief §2.2) — the file lives in
# scanner/resolvers/public-resolvers.txt, not in code.
PUBLIC_RESOLVERS_FILE = Path(__file__).resolve().parent / "resolvers" / "public-resolvers.txt"
PUBLIC_RESOLVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")

MAX_NAMES_PER_RUN = 10000


def massdns_bin() -> str:
    return _env("MASSDNS_PATH", "massdns")


def massdns_timeout_seconds(db=None) -> int:
    if db is not None:
        try:
            return int(engine_setting(db, "massdns_timeout_seconds", "0"))
        except ValueError:
            pass
    return int(_env("MASSDNS_TIMEOUT_SECONDS", "0"))


def split_names(target: str) -> list[str]:
    """The run target: one domain, or a list of names (one per line
    or comma-separated). Trailing dots are stripped (massdns prints
    them back on output; the stored rows keep the un-dotted form)."""
    names: list[str] = []
    for raw in re.split(r"[\s,;]+", target or ""):
        name = raw.strip().rstrip(".")
        if name:
            names.append(name)
    seen: set[str] = set()
    out: list[str] = []
    for name in names:
        if name.lower() not in seen:
            seen.add(name.lower())
            out.append(name)
    return out


def build_massdns_args(*, resolvers_file: str, record_type: str,
                       output_file: str, names_file: str,
                       resolve_count: int = 50) -> list[str]:
    """argv list for one record type. Never shell=True."""
    return [massdns_bin(), "-r", resolvers_file, "-t", record_type,
            "-o", "Je", "-w", output_file, "--root",
            "-c", str(int(resolve_count)), names_file]


def parse_massdns_ndjson(text: str) -> tuple[list[dict], dict]:
    """Parse massdns -o J NDJSON output.

    Returns (rows, summary): rows are {kind, value, source, extra};
    summary is {resolved, nxdomain, timeout, malformed}. A NOERROR
    packet with answers becomes one row per (name, type) with
    extra.answers; NXDOMAIN becomes kind "nxdomain"; a packet with
    an "error" (TIMEOUT, ...) becomes kind "timeout". Malformed
    lines are counted and skipped, never fatal."""
    rows: list[dict] = []
    summary = {"resolved": 0, "nxdomain": 0, "timeout": 0, "malformed": 0}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            summary["malformed"] += 1
            continue
        if not isinstance(obj, dict):
            summary["malformed"] += 1
            continue
        name = str(obj.get("name") or "").rstrip(".")
        rtype = str(obj.get("type") or "A").upper()
        if not name:
            continue
        error = obj.get("error")
        if error:
            rows.append({"kind": "timeout", "value": name, "source": "massdns",
                         "extra": {"rcode": str(error), "record_type": rtype}})
            summary["timeout"] += 1
            continue
        status = str(obj.get("status") or "").upper()
        data = obj.get("data") or {}
        answers = []
        ttl = None
        for ans in data.get("answers") or []:
            if not isinstance(ans, dict):
                continue
            value = ans.get("data")
            if isinstance(value, str) and value:
                answers.append(value.rstrip(".") if ans.get("type") in ("CNAME", "NS") else value)
                if ttl is None and isinstance(ans.get("ttl"), int):
                    ttl = ans["ttl"]
        if status == "NXDOMAIN" or (status == "NOERROR" and not answers):
            if status == "NXDOMAIN":
                rows.append({"kind": "nxdomain", "value": name, "source": "massdns",
                             "extra": {"rcode": "NXDOMAIN", "record_type": rtype}})
                summary["nxdomain"] += 1
            # NOERROR with no answers and no error is an empty answer:
            # it is evidence of nothing, so no row (unlike NXDOMAIN,
            # which is a definite "does not exist").
            continue
        if not answers:
            # Any other terminal status (SERVFAIL, REFUSED, ...) with
            # no answers is still evidence — stored under its own
            # status as the kind, never silently dropped.
            rows.append({"kind": status.lower(), "value": name, "source": "massdns",
                         "extra": {"rcode": status, "record_type": rtype}})
            summary["timeout"] += 1
            continue
        rows.append({"kind": rtype.lower(), "value": name, "source": "massdns",
                     "extra": {"answers": answers, "rcode": status or "NOERROR",
                               "ttl": ttl, "record_type": rtype}})
        summary["resolved"] += 1
    return rows, summary


_SIMPLE_LINE = re.compile(
    r"^(\S+)\s+(A|AAAA|CNAME|MX|TXT|NS)\s+(.+?)\s*$", re.IGNORECASE)


def parse_massdns_simple(text: str) -> tuple[list[dict], dict]:
    """Parse massdns -o S simple output: one "name TYPE data" line
    per answer (a name with no answer prints just the name, which
    is skipped — the simple format cannot distinguish NXDOMAIN from
    timeout, so imported simple files never invent those rows)."""
    rows: list[dict] = []
    summary = {"resolved": 0, "nxdomain": 0, "timeout": 0, "malformed": 0}
    grouped: dict[tuple[str, str], list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = _SIMPLE_LINE.match(line)
        if not m:
            summary["malformed"] += 1
            continue
        name = m.group(1).rstrip(".")
        rtype = m.group(2).upper()
        grouped.setdefault((name, rtype), []).append(m.group(3).strip())
    for (name, rtype), answers in sorted(grouped.items()):
        rows.append({"kind": rtype.lower(), "value": name, "source": "massdns",
                     "extra": {"answers": answers, "rcode": "NOERROR",
                               "ttl": None, "record_type": rtype}})
        summary["resolved"] += 1
    return rows, summary


def _system_resolvers() -> list[str]:
    """The container's own resolvers, parsed out of
    /etc/resolv.conf (massdns wants bare IPs, one per line)."""
    out: list[str] = []
    try:
        for line in Path("/etc/resolv.conf").read_text(errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                out.append(parts[1].strip())
    except OSError:
        pass
    return out


def _resolvers_file(options: dict, db=None) -> tuple[str, Path]:
    """Write the chosen resolver list to a temp file. Returns
    (mode, path); the caller deletes the file."""
    mode = str(options.get("resolvers") or "system").strip().lower()
    if mode == "public":
        resolvers = list(PUBLIC_RESOLVERS)
        if PUBLIC_RESOLVERS_FILE.exists():
            resolvers = [ln.strip() for ln in
                         PUBLIC_RESOLVERS_FILE.read_text().splitlines()
                         if ln.strip() and not ln.strip().startswith("#")]
    elif mode == "custom":
        raw = options.get("custom_resolvers")
        if raw is None and db is not None:
            raw = engine_setting(db, "massdns_custom_resolvers", "")
        if isinstance(raw, str):
            resolvers = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        else:
            resolvers = [str(r).strip() for r in (raw or []) if str(r).strip()]
        if not resolvers:
            raise ValueError("custom resolvers selected but no resolver list supplied")
    else:
        resolvers = _system_resolvers()
        if not resolvers:
            raise ValueError("no system resolvers found in /etc/resolv.conf")
    tmp = Path(os.environ.get("TMPDIR", "/tmp")) / f"massdns-resolvers-{os.getpid()}.txt"
    tmp.write_text("\n".join(resolvers) + "\n")
    return mode, tmp


def _output_dir() -> Path:
    return Path(os.environ.get("SCAN_OUTPUT_DIR", "/app/reports/scans"))


def run_massdns_run(run_id: str, *, db_factory=None, secrets: dict | None = None) -> dict:
    """Run one massdns run row to completion. Raises on failure
    (the Celery task marks the row FAILED); returns the summary dict."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("massdns")
    result_model = engine_result_model("massdns")
    resolvers_path: Path | None = None
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        names = split_names(run.target)
        if not names:
            raise RuntimeError("massdns run has no names to resolve")
        if len(names) > MAX_NAMES_PER_RUN:
            raise RuntimeError(
                f"massdns takes at most {MAX_NAMES_PER_RUN} names per run ({len(names)} given)")
        record_types = [str(t).upper() for t in (options.get("record_types") or ["A", "AAAA"])]
        unknown = sorted(set(record_types) - set(RECORD_TYPES))
        if unknown:
            raise RuntimeError(f"unknown massdns record type(s): {', '.join(unknown)}")
        try:
            resolve_count = int(options.get("retries", 50) or 50)
        except (TypeError, ValueError):
            resolve_count = 50
        timeout = massdns_timeout_seconds(db)
        mode, resolvers_path = _resolvers_file(options, db)
        out_dir = _output_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        names_file = out_dir / f"{run.id}-massdns-names.txt"
        names_file.write_text("\n".join(names) + "\n")
        run.raw_output_path = str(out_dir / f"{run.id}-massdns.ndjson")
        db.commit()
        all_rows: list[dict] = []
        total = {"resolved": 0, "nxdomain": 0, "timeout": 0, "malformed": 0}
        for rtype in record_types:
            check_cancelled(db, run)
            run.stage = f"resolving:{rtype}"
            db.commit()
            out_path = out_dir / f"{run.id}-massdns-{rtype.lower()}.ndjson"
            argv = build_massdns_args(
                resolvers_file=str(resolvers_path), record_type=rtype,
                output_file=str(out_path), names_file=str(names_file),
                resolve_count=resolve_count)
            try:
                proc = run_process(db, run, argv, timeout if timeout > 0 else None)
            except RunCancelled:
                return cancel_run(db, run)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"massdns ({rtype}) failed (exit {proc.returncode}): "
                    f"{((proc.stderr or '') + (proc.stdout or ''))[-500:]}")
            if not out_path.exists():
                raise RuntimeError(f"massdns ({rtype}) produced no output file")
            rows, summary = parse_massdns_ndjson(out_path.read_text(errors="replace"))
            for key in total:
                total[key] += summary.get(key, 0)
            all_rows.extend(rows)
        # Merge the per-type files into the run's canonical file.
        try:
            with open(run.raw_output_path, "w") as fh:
                for rtype in record_types:
                    p = out_dir / f"{run.id}-massdns-{rtype.lower()}.ndjson"
                    if p.exists():
                        fh.write(p.read_text(errors="replace"))
        except OSError:
            pass
        stored = store_results(db, run, all_rows, result_model)
        resolved_names = {r["value"] for r in all_rows if r["kind"] not in ("nxdomain", "timeout")}
        answer_ips = set()
        for r in all_rows:
            for ans in (r.get("extra") or {}).get("answers") or []:
                if re.fullmatch(r"[0-9a-fA-F:.]+", ans) and ("." in ans or ":" in ans):
                    answer_ips.add(ans)
        counts = {
            "emails": 0,
            "hosts": len(resolved_names),
            "ips": len(answer_ips),
            "results": stored,
        }
        if total["timeout"] == len(names) * len(record_types):
            # Every name timed out on every resolver: the resolvers
            # are unreachable, not the names unresolvable — fail
            # loudly with the reason instead of a silent green zero.
            # (The timeout rows ARE stored above as evidence; the
            # run still fails. An earlier version also required
            # `stored == 0`, which could never be true — the timeout
            # rows are stored — so the check never fired. Found by
            # the 1.14.0 tests.)
            raise RuntimeError(
                "massdns resolved nothing: every name timed out on every "
                f"resolver ({mode} resolvers) — check the resolver "
                "setting and that the scanner can reach DNS")
        record_engine_version(
            db, "massdns", MASSDNS_VERSION,
            f"massdns {MASSDNS_VERSION} · {mode} resolvers · "
            f"{total['resolved']} resolved, {total['nxdomain']} NXDOMAIN, "
            f"{total['timeout']} timed out or failed",
            status="current")
        return finish_run(db, run, counts=counts)
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "massdns", MASSDNS_VERSION,
                              f"massdns {MASSDNS_VERSION}", status="failed",
                              error=str(e)[:500])
        return fail_run(db, run, str(e))
    finally:
        if resolvers_path is not None:
            try:
                resolvers_path.unlink()
            except OSError:
                pass
        db.close()
