"""Metasploit stage — runs AFTER nmap (and Nuclei/ZAP) in the scan
pipeline, ONLY when the scan asked for it (metasploit_checks=true).

Runner choice (recorded 2026-11-28, see the project notes + compose file):
msfrpc is the transport — the scanner container talks MessagePack-RPC
to an msfrpcd daemon (scanner/metasploit_rpc.py, stdlib-only, no new
dependency) at METASPLOIT_RPC_URL (default http://metasploit:55553,
the commented-out compose service). There is NO msfconsole fallback:
running msfconsole would need `docker exec` into the msf container,
which the scanner deliberately does not have. If the framework does
not answer, the stage FAILS LOUDLY (scan FAILED) — never silently
skipped. The daemon runs `msfrpcd -S` (SSL off, verified flag) so
the RPC is plain HTTP, reachable ONLY inside the mosnic-net Docker
network (no host port), authenticated by METASPLOIT_RPC_USER /
METASPLOIT_RPC_PASSWORD (install.sh generates the password; never
hardcoded, never logged).

DISK (measured 2026-11-28, Docker Hub API): the official
metasploitframework/metasploit-framework image is 888,038,316 bytes
(~847 MB compressed, tag 6.5.13/latest, pushed 2026-11-26); unpacked
size is not published, ~2–2.5 GB by the usual ratio, so a pull peaks
at ~3 GB. Live disk was last verified 4.3 GB free on a 15 GB disk
(2026-11-28 ~04:09, scope deploy — down from 4.7 GB at the ZAP
measurement). An SSH re-check in this task timed out and was NOT
retried, so the 4.3 GB figure is the latest verified, not re-verified
here. ~3 GB might fit alone, but NOT provably safely alongside ZAP's
pending ~4.9 GB pull peak (combined ~7.9 GB > 4.3 GB free), so the
compose service ships COMMENTED OUT
and the operator must free/expand disk first (need >= ~6 GB
free). Installing msf into the scanner image instead was rejected:
Ruby + gems + tools is ~1 GB+ and a fragile build, no lighter than
the official image. No image was pulled here (no Docker on the
build environment).

SAFETY (enforced here, not just documented):
- Targets are ONLY this scan's discovered hosts (the `hosts` the
  pipeline passes in); every host IP is re-validated with
  validate_targets BEFORE any msf call, and the tier + confirmation
  gate is re-validated with validate_metasploit_request.
- Modules come ONLY from scanner/metasploit_modules.MODULE_CATALOGUE
  (11 curated modules), selected data-driven from discovered open
  ports. Before running ANY module or payload, check_module_allowed
  is called for it — an uncatalogued or out-of-tier module raises
  and is never sent to msf.
- check tier: auxiliary probes only, no session. prove: exploits
  ONLY after the matching check reported this host vulnerable in
  this run, with BIND payloads (the scanner's Docker-internal IP is
  not reachable from LAN targets, so reverse callbacks could never
  arrive). full: plus post-exploitation gathering on opened
  sessions. NO credential dumping, NO lateral movement, NO brute
  force, NO DoS, NO destructive modules (policy rejects them in
  every tier).
- Per-module errors are recorded and the stage continues with the
  next module; a framework-level failure (RPC unreachable, login
  failure, console creation failure) raises and fails the scan.
- Every module's raw console output is appended to scan.live_output
  (capped) for the detail view; progress notes are plain words
  ("Trying the SMB check on 192.168.1.10…", "Got a session on
  192.168.1.10 — running sysinfo…").
- Sessions are closed at the end of the stage (session.stop) and
  their rows get closed_at; the session_id on a finding is the
  proof, not a live handle left behind.
"""
from __future__ import annotations

import logging
import os
import sys
import time
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from scanner.metasploit_modules import (  # noqa: E402
    post_entries_for_platform, select_modules,
)
from scanner.metasploit_policy import (  # noqa: E402
    check_module_allowed, validate_metasploit_request,
)
from scanner.metasploit_rpc import (  # noqa: E402
    DEFAULT_RPC_URL, MsfRpcClient, MsfRpcError, MsfRpcUnreachable,
)
from scanner.nmap_runner import validate_targets  # noqa: E402

logger = logging.getLogger("mosnic.metasploit")

# Bind-port the bind_tcp / bind_perl payloads listen on (on the TARGET).
BIND_LPORT = 4444
# Max evidence lines kept per finding description.
MAX_EVIDENCE_LINES = 5


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def rpc_url() -> str:
    return _env("METASPLOIT_RPC_URL", DEFAULT_RPC_URL)


def rpc_user() -> str:
    return _env("METASPLOIT_RPC_USER", "msf")


def rpc_password() -> str:
    return _env("METASPLOIT_RPC_PASSWORD", "")


def module_timeout_seconds() -> int:
    try:
        return int(_env("METASPLOIT_MODULE_TIMEOUT_SECONDS", "300"))
    except ValueError:
        return 300


def stage_timeout_seconds() -> int:
    try:
        return int(_env("METASPLOIT_STAGE_TIMEOUT_SECONDS", "1800"))
    except ValueError:
        return 1800


def _ensure_project_root() -> None:
    root = str(Path(__file__).resolve().parents[1])
    if root not in sys.path:
        sys.path.insert(0, root)


# --------------------------------------------------------------------------
# Output parsing
# --------------------------------------------------------------------------

def _parse_http_options(output: str) -> tuple[bool, list[str]]:
    """Dedicated parser for auxiliary/scanner/http/options: positive
    when an Allow line lists TRACE, PUT or DELETE."""
    evidence: list[str] = []
    for line in (output or "").splitlines():
        low = line.lower()
        if "allow:" in low and any(m in low for m in ("trace", "put", "delete")):
            evidence.append(line.strip())
    return bool(evidence), evidence[:MAX_EVIDENCE_LINES]


def parse_module_output(entry: dict, output: str) -> tuple[bool, list[str]]:
    """(positive, evidence_lines) for a check module's console output.
    Generic path: any lower-cased positive_marker substring present.
    A dedicated parser (entry["parser"]) overrides the generic path.
    A negative / empty output is NOT a finding — (False, [])."""
    parser = entry.get("parser")
    if parser == "http_options":
        return _parse_http_options(output)
    text = (output or "").lower()
    markers = entry.get("positive_markers") or ()
    if not markers:
        return False, []
    evidence: list[str] = []
    for line in (output or "").splitlines():
        low = line.lower()
        if any(m in low for m in markers):
            evidence.append(line.strip())
            if len(evidence) >= MAX_EVIDENCE_LINES:
                break
    return bool(evidence), evidence


def _finding_row(entry: dict, *, host: str, port: int | None,
                 description: str, session_id: int | None = None,
                 name: str | None = None) -> dict:
    """One _store_findings row for a Metasploit result. plain_summary
    is REQUIRED for metasploit rows (the contract)."""
    return {
        "template_id": entry["module"],
        "name": name or entry["name"],
        "severity": entry["severity"],
        "host": host,
        "port": port,
        "protocol": "tcp",
        "description": description,
        "matched_at": f"{host}:{port}" if port else host,
        "reference": entry.get("reference"),
        "remediation": entry.get("remediation"),
        "plain_summary": entry["plain_summary"].format(host=host, port=port),
        "module": entry["module"],
        "session_id": session_id,
    }


# --------------------------------------------------------------------------
# Console driving
# --------------------------------------------------------------------------

def _run_console_until_idle(client, console_id: str, *, timeout: int,
                            poll: float = 1.0) -> str:
    """Poll console.read until busy clears; returns accumulated output.
    Raises TimeoutError if the module never finishes in `timeout`."""
    deadline = time.monotonic() + timeout
    chunks: list[str] = []
    while True:
        data = client.console_read(console_id)
        if data.get("data"):
            chunks.append(data["data"])
        if not data.get("busy"):
            return "".join(chunks)
        if time.monotonic() >= deadline:
            raise TimeoutError(
                f"Metasploit module did not finish within {timeout}s")
        time.sleep(poll)


def _msf_payload_name(catalogue_payload: str) -> str:
    """Strip the "payload/" prefix the policy check needs: msf itself
    wants "windows/meterpreter/bind_tcp", not "payload/windows/..."."""
    return catalogue_payload[len("payload/"):] if catalogue_payload.startswith("payload/") else catalogue_payload


# --------------------------------------------------------------------------
# Stage
# --------------------------------------------------------------------------

def run_metasploit_stage(db, scan, hosts: list[dict], *,
                         client=None) -> dict:
    """Run the Metasploit stage for one scan and persist findings.

    db: SQLAlchemy session; scan: the Scan row (metasploit_mode /
    metasploit_confirmed / metasploit_confirm_target / targets);
    hosts: this scan's parsed-nmap host dicts. `client` is injectable
    for tests (a fake MsfRpcClient); production builds a real one
    from METASPLOIT_RPC_URL/USER/PASSWORD.

    Returns {"findings": n, "sessions": n, "progress_note": str,
    "modules_run": n, "errors": [...]}. Raises RuntimeError (or
    TargetValidationError) on framework failure — the caller marks
    the scan FAILED. A scan with no applicable modules returns 0/0
    (nothing to check is not an error). Per-module failures are
    recorded in "errors" and the stage continues.
    """
    _ensure_project_root()
    from scanner.nmap_runner import LIVE_OUTPUT_CAP, _store_findings, record_metasploit_session

    mode = getattr(scan, "metasploit_mode", "check") or "check"
    # Defence in depth behind the API 422 + the pipeline hook: the
    # tier/confirmation gate and the allowlist are re-validated HERE,
    # before any msf call.
    validate_metasploit_request(
        mode=mode,
        confirmed=bool(getattr(scan, "metasploit_confirmed", False)),
        confirm_target=getattr(scan, "metasploit_confirm_target", None),
        targets=list(scan.targets or []),
        metasploit_checks=True)
    host_ips = [str(h.get("ip")) for h in hosts or [] if (h or {}).get("ip")]
    if host_ips:
        validate_targets(host_ips)

    plan = select_modules(hosts, mode)
    if not plan:
        scan.progress_note = (
            f"Metasploit ({mode}): no applicable checks for the "
            "discovered services — nothing to run")
        db.commit()
        return {"findings": 0, "sessions": 0, "progress_note": scan.progress_note,
                "modules_run": 0, "errors": []}

    def note(text: str) -> None:
        scan.progress_note = text
        db.commit()

    def append_live(text: str) -> None:
        if not text:
            return
        scan.live_output = ((scan.live_output or "") + text + "\n")[-LIVE_OUTPUT_CAP:]
        db.commit()

    # Framework must answer before anything runs — a dead RPC fails
    # the scan loudly here, not after a silent no-op stage.
    if client is None:
        client = MsfRpcClient(rpc_url(), rpc_user(), rpc_password())
    try:
        client.login()
        console_id = client.console_create()
    except (MsfRpcUnreachable, MsfRpcError) as e:
        raise RuntimeError(f"Cannot reach Metasploit framework: {e}")

    findings_rows: list[dict] = []
    errors: list[str] = []
    modules_run = 0
    sessions_opened = 0
    check_results: dict[tuple[str, str], bool] = {}
    opened_sessions: list[tuple[str, object]] = []  # (msf id, DB row)
    known_session_ids: set[str] = set()
    stage_deadline = time.monotonic() + stage_timeout_seconds()
    timeout = module_timeout_seconds()

    def fresh_console() -> str:
        try:
            client.console_destroy(console_id)
        except Exception:
            pass
        return client.console_create()

    try:
        for item in plan:
            if time.monotonic() >= stage_deadline:
                raise RuntimeError(
                    f"Metasploit stage timed out after {stage_timeout_seconds()}s")
            host, port, entry = item["host"], item["port"], item["entry"]
            module = entry["module"]
            # Catalogue + tier gate, per module AND per payload, before
            # anything is sent to the framework.
            try:
                if mode not in entry["tiers"]:
                    raise ValueError(f"module {module!r} is not in tier {mode!r}")
                check_module_allowed(mode, module)
                payload = entry.get("payload")
                if payload:
                    check_module_allowed(mode, payload)
            except ValueError as e:
                errors.append(f"{module} on {host}: refused — {e}")
                continue
            kind = "exploit" if module.startswith("exploit/") else "auxiliary"
            # Prove/full exploits run ONLY when the matching check said
            # this host was vulnerable in THIS run.
            if kind == "exploit":
                required = entry.get("requires_check")
                if required and not check_results.get((host, required), False):
                    note(f"Skipping {module} on {host} — the check did not "
                         f"find it vulnerable")
                    continue
            note(f"Trying the {entry['name']} on {host}…")
            try:
                if kind == "exploit":
                    new_session = _run_exploit(
                        client, console_id, host, port, entry,
                        known_session_ids, timeout=timeout)
                    modules_run += 1
                    if new_session is None:
                        errors.append(
                            f"{module} on {host}: ran but no session opened")
                        append_live(f"[*] {module} on {host}: no session opened\n")
                        continue
                    sid, stype, sinfo = new_session
                    known_session_ids.add(sid)
                    sessions_opened += 1
                    row = record_metasploit_session(
                        db, scan, host=host, session_id=int(sid),
                        session_type=stype)
                    opened_sessions.append((sid, row))
                    note(f"Got a {stype or 'shell'} session on {host} — "
                         f"recording the proof…")
                    append_live(f"[+] {module} on {host}: session {sid} "
                                f"opened ({stype or 'shell'})\n")
                    findings_rows.append(_finding_row(
                        entry, host=host, port=port,
                        description=(
                            f"Exploit {module} opened a {stype or 'shell'} "
                            f"session (id {sid}) on {host}:{port}."
                            + (f" Target: {sinfo}" if sinfo else "")),
                        session_id=int(sid)))
                    if mode == "full":
                        _run_post_gathering(
                            client, console_id, db, scan, host, port, sid,
                            stype, entry.get("platform"),
                            findings_rows, append_live, note,
                            timeout=timeout)
                else:
                    output = _run_check(client, console_id, host, port, entry,
                                        timeout=timeout)
                    modules_run += 1
                    append_live(output)
                    positive, evidence = parse_module_output(entry, output)
                    check_results[(host, module)] = positive
                    if positive:
                        note(f"{entry['name']} on {host} found something — "
                             f"recording it…")
                        findings_rows.append(_finding_row(
                            entry, host=host, port=port,
                            description=(entry["description"] + "\nEvidence:\n"
                                         + "\n".join(evidence))))
                    else:
                        note(f"{entry['name']} on {host} came back clean")
            except MsfRpcUnreachable:
                raise  # framework died mid-stage: fail loudly
            except TimeoutError as e:
                errors.append(f"{module} on {host}: {e}")
                note(f"{entry['name']} on {host} timed out — continuing")
                try:
                    console_id = fresh_console()
                except (MsfRpcUnreachable, MsfRpcError) as ce:
                    raise RuntimeError(f"Cannot reach Metasploit framework: {ce}")
            except (MsfRpcError, RuntimeError, ValueError) as e:
                errors.append(f"{module} on {host}: {e}")
                note(f"{entry['name']} on {host} failed ({e}) — continuing")
    finally:
        # Close every session opened in this stage (proof is already
        # stored); a lingering session on a target is not left behind.
        for sid, row in opened_sessions:
            try:
                client.session_stop(sid)
            except Exception:
                pass
            try:
                from datetime import datetime as _dt
                if getattr(row, "closed_at", None) is None:
                    row.closed_at = _dt.utcnow()
                    db.commit()
            except Exception:
                pass
        try:
            client.console_destroy(console_id)
        except Exception:
            pass

    stored = 0
    if findings_rows:
        stored = _store_findings(db, scan, findings_rows, source="metasploit")
    db.commit()
    summary = (f"Metasploit ({mode}): {modules_run} module(s), {stored} "
               f"finding(s), {sessions_opened} session(s)")
    if errors:
        summary += f" — {len(errors)} module error(s) recorded (see scan output)"
        logger.warning("Metasploit stage for scan %s: %s", scan.id, errors)
    note(summary)
    logger.info("Metasploit stage for scan %s: %s", scan.id, summary)
    return {"findings": stored, "sessions": sessions_opened,
            "progress_note": summary, "modules_run": modules_run,
            "errors": errors}


def _run_check(client, console_id: str, host: str, port: int, entry: dict,
               *, timeout: int) -> str:
    """Run one auxiliary check module via the msf console; returns its
    raw console output."""
    module = entry["module"]
    commands = (f"use {module}\n"
                f"set RHOSTS {host}\n"
                f"set RPORT {port}\n"
                "set THREADS 1\n"
                "run\n")
    client.console_write(console_id, commands)
    return _run_console_until_idle(client, console_id, timeout=timeout)


def _run_exploit(client, console_id: str, host: str, port: int, entry: dict,
                 known_session_ids: set[str], *, timeout: int):
    """Run one exploit module as a background job (-j) and poll
    session.list for a NEW session on this host. Returns
    (session_id, session_type, session_info) or None when no session
    opened within the timeout. Bind payload: the target listens, msf
    connects — no LHOST is needed or set."""
    module = entry["module"]
    payload = _msf_payload_name(entry["payload"])
    commands = (f"use {module}\n"
                f"set RHOSTS {host}\n"
                f"set RPORT {port}\n"
                f"set PAYLOAD {payload}\n"
                f"set LPORT {BIND_LPORT}\n"
                "run -j\n")
    client.console_write(console_id, commands)
    deadline = time.monotonic() + timeout
    while True:
        # Drain whatever the console printed (session-open lines land here).
        try:
            client.console_read(console_id)
        except Exception:
            pass
        sessions = client.session_list()
        for sid, info in sessions.items():
            if sid in known_session_ids:
                continue
            target = str(info.get("session_host") or info.get("target_host") or "")
            if target == host:
                return (str(sid),
                        str(info.get("type") or ""),
                        str(info.get("info") or info.get("via_exploit") or ""))
        if time.monotonic() >= deadline:
            return None
        time.sleep(2.0)


def _run_post_gathering(client, console_id: str, db, scan, host: str,
                        port: int, session_id: str, session_type: str | None,
                        platform: str | None, findings_rows: list[dict],
                        append_live, note, *, timeout: int) -> None:
    """Full tier only: post modules + direct session commands on an
    opened session. Each post module that completes becomes one info
    finding (evidence, not an issue). Failures are recorded in the
    finding description / live output, never fatal to the stage."""
    note(f"Got a session on {host} — gathering system information…")
    for post in post_entries_for_platform(platform):
        try:
            check_module_allowed("full", post["module"])
        except ValueError:
            continue
        try:
            client.console_write(
                console_id,
                f"use {post['module']}\nset SESSION {session_id}\nrun\n")
            output = _run_console_until_idle(
                client, console_id, timeout=min(timeout, 120))
            append_live(output)
            excerpt = "\n".join(
                line.strip() for line in output.splitlines()
                if line.strip())[-1500:]
            findings_rows.append(_finding_row(
                post, host=host, port=port,
                description=(post["description"] + "\nOutput:\n" + excerpt),
                session_id=int(session_id),
                name=post["name"]))
        except Exception as e:  # per-post failure: record, continue
            append_live(f"[*] {post['module']} on session {session_id} failed: {e}\n")
    # Direct session commands — read-only inventory, never credentials.
    try:
        if (session_type or "").lower() == "meterpreter":
            for cmd in ("sysinfo", "getuid"):
                out = client.meterpreter_run_single(session_id, cmd)
                append_live(f"$ {cmd}\n{out}\n")
        else:
            client.shell_write(session_id, "id\nuname -a\nhostname\nls /tmp\n")
            time.sleep(2.0)
            out = client.shell_read(session_id)
            append_live(f"$ id; uname -a; hostname; ls /tmp\n{out}\n")
    except Exception as e:
        append_live(f"[*] session commands on {session_id} failed: {e}\n")
