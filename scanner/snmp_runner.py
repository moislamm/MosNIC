"""SNMP capability: snmpwalk (Net-SNMP 5.9.4) + onesixtyone 0.3.4
(MosNIC 1.10.0, one capability).

Install: apt snmp + onesixtyone in the scanner image. Versions
recorded at build time (onesixtyone's package is 0.3.4-1 but the
binary self-reports 0.3.3 — record both).

Probes were honestly negative on the build VM (ALL UDP sendto is
blocked there, even loopback): snmpwalk numeric-OID runs fail with
"Failure in sendto (Operation not permitted)", onesixtyone exits 0
with "Error in sendto" lines. The output shapes below are from the
tools' documented behaviour + observed CLI, NOT from a live walk —
verify on the live LAN against a real device (printer/router) before
calling this done.

CLI:
- onesixtyone: ``onesixtyone -c <communities-file> [-w timeout]
  <host>`` — one line per hit, e.g. ``192.168.1.1 [public] Linux …``
  (it prints the community that worked + the sysDescr it fetched).
  It EXITS 0 even when every send fails — judge by parsed output,
  never by exit code.
- snmpwalk: ``snmpwalk -v2c -c <community> -t <timeout> -r <retries>
  -On -Oq <host> 1.3.6.1.2.1.1`` — numeric OIDs, quick print
  (``1.3.6.1.2.1.1.1.0 Linux router ...``). Symbolic names like
  ``system`` do NOT resolve (SNMPv2-MIB.txt is not shipped in the
  base snmp package), so the runner always uses numeric OIDs.
  "Timeout: No Response" = completed run with 0 results (host has no
  agent / wrong community / filtered) — not an error, not a finding.
  "Failure in sendto" = a loud failure (send failure != no response).

Community-string rules (non-negotiable):
1. User-entered only. MosNIC ships a suggestion list of well-known
   defaults (public, private) the user explicitly opts into per run.
2. NEVER logged — not in Celery logs, runner output, run rows, audit
   log, reports or error messages. onesixtyone echoes the
   working string as ``[public]`` — it is REDACTED before persisting
   (store matched=true + sha256(community)[:12] for dedup only).
3. NEVER stored in plaintext in run rows or the DB. The run row
   stores only sha256 prefixes + whether the string came from the
   default list or was user-entered.
4. Passed to the tool via argv list only, never shell; onesixtyone
   gets the ``-c <file>`` form with the file written 0600 in a tmp
   dir and deleted after the run, so the string never appears in
   /proc/<pid>/cmdline either. (snmpwalk has no file form for the
   community, so argv is the only path there — documented.)
5. Findings name the FACT ("a default community string works") —
   never the string.

Findings: a onesixtyone hit is a finding in plain language —
default/known strings (public, private, community) → High;
user-supplied custom strings that work → Medium. sysDescr from the
hit is stored as device info.
"""
from __future__ import annotations

import hashlib
import os
import re
import tempfile
from pathlib import Path

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, _env, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run,
    record_engine_version, run_process, start_run, store_results,
    store_findings_for_engine,
)

_ensure_project_root()

SNMP_VERSION = "5.9.4 / onesixtyone 0.3.4"
DEFAULT_COMMUNITIES = ("public", "private")
SYSTEM_OID = "1.3.6.1.2.1.1"
# Numeric OIDs under system(1): sysDescr .1, sysObjectID .2,
# sysUpTime .3, sysContact .4, sysName .5, sysLocation .6.
SYSTEM_OIDS = {
    "1.3.6.1.2.1.1.1.0": "sysDescr",
    "1.3.6.1.2.1.1.2.0": "sysObjectID",
    "1.3.6.1.2.1.1.3.0": "sysUpTime",
    "1.3.6.1.2.1.1.4.0": "sysContact",
    "1.3.6.1.2.1.1.5.0": "sysName",
    "1.3.6.1.2.1.1.6.0": "sysLocation",
}
# onesixtyone hit line: "IP [community] sysDescr..." — the community
# is captured ONLY to redact it; it is never stored.
ONESIXTYONE_HIT_RE = re.compile(r"^(\S+)\s+\[([^\]]+)\]\s*(.*)$")
SNMPWALK_LINE_RE = re.compile(r"^\.?(\d+(?:\.\d+)+)\s+(.*)$")


def snmpwalk_bin() -> str:
    return _env("SNMPWALK_PATH", "snmpwalk")


def onesixtyone_bin() -> str:
    return _env("ONESIXTYONE_PATH", "onesixtyone")


def community_fingerprint(community: str) -> str:
    """Non-reversible dedup marker for a community string (first 12
    hex chars of its sha256). The string itself is never stored."""
    return hashlib.sha256(community.encode("utf-8")).hexdigest()[:12]


def build_onesixtyone_args(*, communities_file: str, host: str,
                           timeout: int = 5) -> list[str]:
    return [onesixtyone_bin(), "-c", communities_file, "-w", str(int(timeout)), host]


def build_snmpwalk_args(*, community: str, host: str, oid: str = SYSTEM_OID,
                        timeout: int = 5, retries: int = 1,
                        version: str = "2c") -> list[str]:
    if version not in ("1", "2c", "3"):
        raise ValueError(f"unsupported SNMP version: {version!r}")
    return [snmpwalk_bin(), f"-v{version}", "-c", community,
            "-t", str(int(timeout)), "-r", str(int(retries)),
            "-On", "-Oq", host, oid]


def parse_onesixtyone_output(text: str) -> list[dict]:
    """Parse onesixtyone output into hits. Each hit is {host,
    community_fingerprint, is_default, sysdescr}. The community
    string itself is NEVER returned. Lines without a [community]
    bracket (e.g. 'Scanning N hosts...' / 'Error in sendto...') are
    not hits."""
    hits: list[dict] = []
    for line in text.splitlines():
        m = ONESIXTYONE_HIT_RE.match(line.strip())
        if not m:
            continue
        host, community, sysdescr = m.groups()
        if host in ("Scanning",):
            continue
        hits.append({
            "host": host,
            "community_fingerprint": community_fingerprint(community),
            "is_default": community in DEFAULT_COMMUNITIES + ("community",),
            "sysdescr": sysdescr.strip(),
        })
    return hits


def parse_snmpwalk_output(text: str) -> list[dict]:
    """Parse snmpwalk -On -Oq output: 'OID value' lines. Returns
    [{oid, name, value}]. Lines that do not match are skipped (the
    walk prints errors like 'Timeout: No Response' on stderr, which
    the caller handles separately). NOTE: real Net-SNMP -On output
    prefixes every OID with a leading dot ('.1.3.6.1...') — the
    regex allows it; without that, every live walk parses to zero
    rows (found live 2026-11-29: the fake-binary tests used
    dot-less OIDs, so the suite never caught it)."""
    rows: list[dict] = []
    for line in text.splitlines():
        m = SNMPWALK_LINE_RE.match(line.strip())
        if not m:
            continue
        oid, value = m.groups()
        rows.append({"oid": oid, "name": SYSTEM_OIDS.get(oid, ""),
                     "value": value.strip()})
    return rows


def _redact(text: str, communities: list[str]) -> str:
    """Redact every community string from captured output before it
    is stored or logged."""
    out = text or ""
    for c in communities:
        if c:
            out = out.replace(c, "[redacted]")
    return out


def run_snmp_run(run_id: str, *, db_factory=None,
                 secrets: dict | None = None) -> dict:
    """Run one SNMP run: onesixtyone sweep first, then a system-OID
    walk with each community that worked. Communities arrive via the
    transient `secrets` task arg (never persisted) or from the
    `snmp_communities` settings key (masked secret); the run row
    stores only fingerprints."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import Device, engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("snmp")
    result_model = engine_result_model("snmp")
    communities_file = None
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        timeout = int(options.get("timeout_seconds",
                                  engine_setting(db, "snmp_timeout_seconds", "5") or 5))
        retries = int(options.get("retries",
                                  engine_setting(db, "snmp_retries", "1") or 1))
        version = str(options.get("version") or
                      engine_setting(db, "snmp_version", "2c") or "2c")
        use_defaults = bool(options.get("use_default_communities", False))
        # Communities: transient task secrets first (per-run entry),
        # then the saved masked setting when the run asked for it.
        communities: list[str] = []
        if secrets and isinstance(secrets.get("communities"), list):
            communities.extend(str(c) for c in secrets["communities"] if str(c).strip())
        if use_defaults:
            communities.extend(DEFAULT_COMMUNITIES)
        saved = engine_setting(db, "snmp_communities", "")
        if options.get("use_saved_communities") and saved:
            communities.extend(c.strip() for c in saved.split(",") if c.strip())
        communities = list(dict.fromkeys(communities))
        if not communities:
            raise ValueError(
                "no SNMP community strings supplied — enter one or more "
                "communities (or enable the well-known defaults) to run SNMP")
        out_dir = os.environ.get("SCAN_OUTPUT_DIR", "/app/reports/scans")
        os.makedirs(out_dir, exist_ok=True)
        out_file = os.path.join(out_dir, f"{run.id}.snmp.txt")
        run.raw_output_path = out_file
        run.options = {**options,
                       "community_fingerprints": [community_fingerprint(c) for c in communities],
                       "community_count": len(communities)}
        db.commit()
        # Step 1: onesixtyone sweep (communities via a 0600 file).
        fd, communities_file = tempfile.mkstemp(prefix="onesixtyone-", suffix=".txt")
        os.chmod(communities_file, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(communities) + "\n")
        try:
            proc = run_process(db, run, build_onesixtyone_args(
                communities_file=communities_file, host=run.target,
                timeout=timeout), timeout + 120)
        except RunCancelled:
            return cancel_run(db, run)
        # onesixtyone exits 0 even when every send fails — judge by
        # parsed output, never by exit code. Parse the RAW stdout:
        # _redact() would replace the [community] echo with
        # "[redacted]" and break the fingerprint -> community mapping
        # the walk step below depends on (the community string itself
        # is never stored — only its sha256 fingerprint leaves this
        # process, via parse_onesixtyone_output).
        hits = parse_onesixtyone_output(proc.stdout or "")
        rows: list[dict] = []
        findings: list[dict] = []
        walked: dict[str, list[dict]] = {}
        for hit in hits:
            check_cancelled(db, run)
            rows.append({"kind": "community", "value": hit["host"],
                         "source": "onesixtyone",
                         "extra": {"community_fingerprint": hit["community_fingerprint"],
                                   "is_default": hit["is_default"],
                                   "sysdescr": hit["sysdescr"]}})
            severity = "high" if hit["is_default"] else "medium"
            findings.append({
                "template_id": ("snmp-default-community" if hit["is_default"]
                                else "snmp-community-works"),
                "name": ("A default SNMP community string works on this device"
                         if hit["is_default"] else
                         "An SNMP community string works on this device"),
                "severity": severity, "host": hit["host"], "port": 161,
                "description": ("SNMP community authentication succeeded on "
                                f"{hit['host']} — anyone on the network who knows "
                                "the community string can read this device's "
                                "details without a password."),
                "matched_at": hit["host"],
                "reference": hit["sysdescr"] or None,
                "remediation": ("Change the community string to a long random "
                                "value, restrict SNMP to trusted hosts, or "
                                "disable SNMP if it is not needed."),
                "plain_summary": ("SNMP is readable on this device with a "
                                  "community string — no password needed."),
                "module": "onesixtyone",
            })
        # Step 2: walk the system OID tree with each working community
        # (re-derive the string from the sweep input by fingerprint —
        # the mapping never leaves this process).
        fp_to_community = {community_fingerprint(c): c for c in communities}
        for hit in hits:
            community = fp_to_community.get(hit["community_fingerprint"])
            if not community:
                continue
            check_cancelled(db, run)
            try:
                walk = run_process(db, run, build_snmpwalk_args(
                    community=community, host=hit["host"], timeout=timeout,
                    retries=retries, version=version), timeout + 120)
            except RunCancelled:
                return cancel_run(db, run)
            combined = _redact((walk.stdout or "") + (walk.stderr or ""), communities)
            if "Failure in sendto" in combined:
                raise RuntimeError(
                    f"snmpwalk send failure for {hit['host']} — UDP is blocked "
                    "in this environment (see SNMP brief §3)")
            walked_rows = parse_snmpwalk_output(combined)
            walked[hit["host"]] = walked_rows
            for w in walked_rows:
                rows.append({"kind": "oid", "value": w["oid"], "source": "snmpwalk",
                             "extra": {"name": w["name"], "value": w["value"],
                                       "host": hit["host"]}})
        # Inventory enrichment: sysDescr/sysName/sysObjectID onto the
        # device row (create the row when the IP is new; rogue
        # notification is NOT fired for SNMP-discovered hosts — same
        # treatment as harvester add-to-inventory).
        for host, wrows in walked.items():
            by_oid = {w["oid"]: w["value"] for w in wrows}
            dev = db.query(Device).filter(Device.ip == host).first()
            if dev is None:
                dev = Device(ip=host, status="active")
                db.add(dev)
                db.flush()
            dev.snmp_sysdescr = by_oid.get("1.3.6.1.2.1.1.1.0") or dev.snmp_sysdescr
            dev.snmp_sysname = by_oid.get("1.3.6.1.2.1.1.5.0") or dev.snmp_sysname
            dev.snmp_sysobjectid = by_oid.get("1.3.6.1.2.1.1.2.0") or dev.snmp_sysobjectid
        db.commit()
        with open(out_file, "w") as fh:
            for row in rows:
                fh.write(f"{row['kind']}\t{row['value']}\t{row.get('source') or ''}\n")
        stored = store_results(db, run, rows, result_model)
        if findings:
            store_findings_for_engine(db, findings, "snmp")
        record_engine_version(db, "snmp", SNMP_VERSION,
                              f"snmpwalk {SNMP_VERSION}", status="current")
        return finish_run(db, run, counts={
            "hosts": len(hits), "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "snmp", SNMP_VERSION,
                              f"snmpwalk {SNMP_VERSION}", status="failed",
                              error=str(e)[:500])
        return fail_run(db, run, str(e))
    finally:
        if communities_file:
            try:
                os.unlink(communities_file)
            except OSError:
                pass
        db.close()
