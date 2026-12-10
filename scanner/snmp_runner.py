"""SNMP capability: snmpwalk (Net-SNMP 5.9.4) + onesixtyone 0.3.4
(MosNIC 1.10.0, one capability).

Install: apt snmp + onesixtyone in the scanner image. Versions
recorded at build time (onesixtyone's package is 0.3.4-1 but the
binary self-reports 0.3.3 — record both).

Probes were honestly negative on the build environment (ALL UDP sendto is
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
   log, the project notes, reports or error messages. onesixtyone echoes the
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

Deep Discovery 1.27.0 (Step 3 in run_snmp_run, additive only):
when the run asks for it (options deep_walk / mib_groups, or v3
credentials in the transient secrets), each host that answered the
legacy walk also gets pysnmp MIB-group walks via scanner/snmp_deep.py
(all §2.1 groups selectable, v3 USM incl. 3DES) plus the §7 findings
(snmp-v3-noauth, snmp-v3-weak-auth, snmp-public-readable). Steps 1–2
above are UNCHANGED; the seed stage's stdlib codec is untouched.
A deep-walk timeout is a completed 0-result host, never an error.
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
    record_engine_version, run_process, scrub_secrets, start_run, store_results,
    store_findings_for_engine,
)

_ensure_project_root()

# Deep Discovery 1.27.0: pysnmp walks live in scanner/snmp_deep.py.
# Imported at module level — snmp_deep only imports pysnmp lazily
# inside its functions, so this never breaks the legacy path when
# pysnmp is absent.
try:
    from scanner import snmp_deep as _snmp_deep
except ImportError:  # pragma: no cover — pysnmp missing
    _snmp_deep = None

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


# ---------------------------------------------------------------------------
# Deep Discovery 1.27.0 — Step 3: pysnmp MIB-group walks
# ---------------------------------------------------------------------------

_DEEP_TABLE_MODELS_MISSING = "device_interfaces / device_routes / device_vlans models not present yet (migration 0038 pending)"


def _store_deep_tables(db, host: str, interfaces: list[dict],
                       routes: list[dict], vlans: list[dict],
                       notes: list[str]) -> None:
    """Upsert device_interfaces / device_routes / device_vlans for
    one host (migration 0038, coordinator-owned). Missing models ->
    one note, rows stay in the run results — never invented."""
    try:
        from backend.app.models import (Device, DeviceInterface,
                                        DeviceRoute, DeviceVlan)
    except (ImportError, AttributeError):
        if _DEEP_TABLE_MODELS_MISSING not in notes:
            notes.append(_DEEP_TABLE_MODELS_MISSING + " — interface/route/"
                         "VLAN rows kept in run results only")
        return
    from datetime import datetime as _dt
    device = db.query(Device).filter(Device.ip == host).first()
    if device is None:
        return
    now = _dt.utcnow()
    for iface in interfaces:
        existing = db.query(DeviceInterface).filter(
            DeviceInterface.device_id == device.id,
            DeviceInterface.if_index == iface.get("if_index")).first()
        values = {"name": iface.get("name"), "description": iface.get("description"),
                  "mac_address": iface.get("mac_address"),
                  "ip_addresses": iface.get("ip_addresses") or [],
                  "speed": iface.get("speed"), "mtu": iface.get("mtu"),
                  "status": iface.get("status") or "unknown",
                  "vlan_id": iface.get("vlan_id"),
                  "in_octets": iface.get("in_octets"),
                  "out_octets": iface.get("out_octets"),
                  "in_errors": iface.get("in_errors"),
                  "out_errors": iface.get("out_errors"),
                  "last_polled_at": now}
        if existing:
            for k, v in values.items():
                setattr(existing, k, v)
        else:
            db.add(DeviceInterface(device_id=device.id,
                                   if_index=iface.get("if_index"), **values))
    for route in routes:
        existing = db.query(DeviceRoute).filter(
            DeviceRoute.device_id == device.id,
            DeviceRoute.destination == route.get("destination"),
            DeviceRoute.gateway == route.get("gateway")).first()
        values = {"netmask": route.get("netmask"),  # AS REPORTED — never /24
                  "interface": route.get("interface"),
                  "protocol": route.get("protocol"),
                  "metric": route.get("metric"), "last_seen_at": now}
        if existing:
            for k, v in values.items():
                setattr(existing, k, v)
        else:
            db.add(DeviceRoute(device_id=device.id,
                               destination=route.get("destination"), **values))
    for vlan in vlans:
        if vlan.get("vlan_id") is None:
            continue  # device_vlans.vlan_id is NOT NULL — skip unparseable rows
        existing = db.query(DeviceVlan).filter(
            DeviceVlan.device_id == device.id,
            DeviceVlan.vlan_id == vlan.get("vlan_id")).first()
        values = {"name": vlan.get("name"), "ports": vlan.get("ports") or [],
                  "status": str(vlan.get("status") or ""), "last_seen_at": now}
        if existing:
            for k, v in values.items():
                setattr(existing, k, v)
        else:
            db.add(DeviceVlan(device_id=device.id,
                              vlan_id=vlan.get("vlan_id"), **values))
    db.commit()


def _deep_walk_host(host: str, creds: list[dict], groups: list[str],
                    timeout: int, retries: int) -> tuple[list[dict], list[dict], list[str], dict]:
    """Walk the requested MIB groups on one host. Tries credentials
    in order until one answers. Returns (result rows, findings, notes,
    tables) where tables is {"interfaces": [...], "routes": [...],
    "vlans": [...]} for the caller to upsert. A timeout is a note
    with 0 rows — never an error."""
    rows: list[dict] = []
    findings: list[dict] = []
    notes: list[str] = []
    tables: dict = {"interfaces": [], "routes": [], "vlans": []}
    if _snmp_deep is None:
        return rows, findings, ["deep walk unavailable: pysnmp is not installed"], tables
    secret_values = _snmp_deep.collect_secrets_from_creds(creds)
    for cred in creds:
        if str(cred.get("version") or "").lower() == "v3":
            try:
                _snmp_deep.validate_v3_cred(cred)
            except ValueError as exc:
                notes.append(f"{host}: v3 credential skipped ({exc})")
                continue
        try:
            walked = _snmp_deep.walk_mib_groups(host, groups, cred,
                                                timeout=timeout, retries=retries)
        except Exception as exc:  # noqa: BLE001 — per-host, noted
            notes.append(f"{host}: deep walk failed "
                         f"({_snmp_deep.redact_secrets(str(exc), secret_values)})")
            continue
        answered = any(g.get("rows") for g in walked.values())
        timed_out = all(g.get("error") == "Timeout: No Response"
                        for g in walked.values() if g.get("error"))
        if not answered and timed_out:
            notes.append(f"{host}: deep walk — Timeout: No Response "
                         "(no SNMP agent answered; completed, 0 results)")
            continue
        if not answered:
            errs = "; ".join(_snmp_deep.redact_secrets(str(g.get("error") or ""), secret_values)
                             for g in walked.values() if g.get("error"))
            notes.append(f"{host}: deep walk returned nothing"
                         + (f" ({errs})" if errs else ""))
            continue
        # The credential worked: record v3 weakness findings (§7).
        if str(cred.get("version") or "").lower() == "v3":
            for wf in _snmp_deep.weak_v3_findings(cred):
                findings.append({**wf, "host": host, "port": 161,
                                 "description": wf["name"] + f" on {host}.",
                                 "matched_at": host,
                                 "remediation": ("Use authPriv with SHA-256+ and "
                                                 "AES-128+; disable noAuthNoPriv users."),
                                 "plain_summary": wf["name"] + ".",
                                 "module": "snmp-deep"})
        else:
            findings.append({
                "template_id": "snmp-public-readable", "severity": "low",
                "name": "SNMP answers from this device",
                "host": host, "port": 161,
                "description": f"SNMP answers on {host} with a community string — "
                               "the agent is reachable; anyone who knows the "
                               "community can read this device's details.",
                "matched_at": host,
                "remediation": ("Restrict SNMP to trusted hosts, or disable it "
                                "if it is not needed."),
                "plain_summary": "SNMP is readable on this device.",
                "module": "snmp-deep"})
        cred_summary = _snmp_deep.describe_auth_data(cred)
        interfaces: list[dict] = []
        routes: list[dict] = []
        vlans: list[dict] = []
        for group, data in walked.items():
            group_rows = data.get("rows") or []
            if not group_rows:
                continue
            if group == "interfaces":
                if_rows = _snmp_deep.group_walked_rows(
                    group_rows, _snmp_deep.OID_IF_ENTRY)
                ifx_rows = _snmp_deep.group_walked_rows(
                    group_rows, _snmp_deep.OID_IFX_ENTRY)
                interfaces = _snmp_deep.parse_interface_rows(if_rows, ifx_rows)
                for iface in interfaces:
                    rows.append({"kind": "interface", "value": iface["name"],
                                 "source": "snmp-deep",
                                 "extra": scrub_secrets({**iface, "host": host,
                                                         "credential": cred_summary})})
            elif group == "ip":
                route_rows = _snmp_deep.group_walked_rows(
                    group_rows, _snmp_deep.OID_IP_ROUTE_ENTRY)
                for _idx, cols in route_rows.items():
                    route = _snmp_deep.parse_route_row(cols)
                    if route["destination"]:
                        routes.append(route)
                        rows.append({"kind": "route", "value": route["destination"],
                                     "source": "snmp-deep",
                                     "extra": scrub_secrets({**route, "host": host,
                                                             "credential": cred_summary})})
                addr_rows = _snmp_deep.group_walked_rows(
                    group_rows, _snmp_deep.OID_IP_ADDR_ENTRY)
                for _idx, cols in addr_rows.items():
                    ip = str(cols.get("1") or "")
                    if ip:
                        rows.append({"kind": "address", "value": ip,
                                     "source": "snmp-deep",
                                     "extra": scrub_secrets({"host": host,
                                                             "netmask": str(cols.get("2") or ""),
                                                             "credential": cred_summary})})
            elif group == "arp":
                for arp in _snmp_deep.parse_arp_rows(
                        _snmp_deep.group_walked_rows(group_rows, _snmp_deep.OID_ARP_ENTRY)):
                    rows.append({"kind": "arp", "value": arp["ip"],
                                 "source": "snmp-deep",
                                 "extra": scrub_secrets({**arp, "host": host,
                                                         "arp_source": "snmp-table",
                                                         "credential": cred_summary})})
            elif group == "bridge":
                for fdb in _snmp_deep.parse_fdb_rows(
                        _snmp_deep.group_walked_rows(group_rows, _snmp_deep.OID_FDB_ENTRY)):
                    rows.append({"kind": "fdb", "value": fdb["mac"],
                                 "source": "snmp-deep",
                                 "extra": scrub_secrets({**fdb, "host": host,
                                                         "credential": cred_summary})})
            elif group == "vlan":
                vlans = _snmp_deep.parse_vlan_rows(
                    _snmp_deep.group_walked_rows(group_rows, _snmp_deep.OID_VLAN_STATIC_ENTRY))
                for vlan in vlans:
                    rows.append({"kind": "vlan", "value": str(vlan["vlan_id"]),
                                 "source": "snmp-deep",
                                 "extra": scrub_secrets({**vlan, "host": host,
                                                         "credential": cred_summary})})
            elif group == "system":
                for ent in _snmp_deep.parse_entity_rows(
                        _snmp_deep.group_walked_rows(group_rows, _snmp_deep.OID_ENTITY_ENTRY)):
                    if ent.get("model") or ent.get("name"):
                        rows.append({"kind": "entity",
                                     "value": ent.get("model") or ent.get("name") or "",
                                     "source": "snmp-deep",
                                     "extra": scrub_secrets({**ent, "host": host,
                                                             "credential": cred_summary})})
            elif group == "lldp_cdp":
                try:
                    from scanner import neighbours_runner as _nb
                    cdp_rows = _nb.parse_cdp_table(
                        [r for r in group_rows if r[0].startswith("1.3.6.1.4.1.9.9.23.")])
                    lldp_rows = _nb.parse_lldp_table(
                        [r for r in group_rows if r[0].startswith("1.0.8802.")])
                    for nb in cdp_rows + lldp_rows:
                        rows.append({"kind": "neighbour",
                                     "value": nb.get("device_id") or nb.get("neighbour_name") or host,
                                     "source": f"snmp-{nb['protocol']}",
                                     "extra": scrub_secrets({**nb, "host": host,
                                                             "link_type": "confirmed",
                                                             "credential": cred_summary})})
                except Exception:  # noqa: BLE001 — neighbour parse is best-effort
                    pass
            else:
                # stp / lacp / poe / ospf_bgp / host_resources / wireless:
                # raw walk rows, capped per group so a big table cannot
                # flood the results table.
                for oid, value in group_rows[:200]:
                    rows.append({"kind": group[:20], "value": oid,
                                 "source": "snmp-deep",
                                 "extra": scrub_secrets({"host": host, "value": value,
                                                         "credential": cred_summary})})
                if len(group_rows) > 200:
                    notes.append(f"{host}: {group} walk capped at 200 rows "
                                 f"({len(group_rows)} returned)")
        tables["interfaces"] = interfaces
        tables["routes"] = routes
        tables["vlans"] = vlans
        return rows, findings, notes, tables
    notes.append(f"{host}: deep walk — no credential answered")
    return rows, findings, notes, tables


def run_snmp_run(run_id: str, *, db_factory=None,
                 secrets: dict | None = None) -> dict:
    """Run one SNMP run: onesixtyone sweep first, then a system-OID
    walk with each community that worked. Communities arrive via the
    transient `secrets` task arg (never persisted) or from the
    vault's snmp_v1v2c rows for the target host (1.30.1 D4); the
    run row stores only fingerprints."""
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
        # then the well-known defaults when the run asked for them,
        # then the vault's saved communities for this host (device >
        # group > engine 'snmp' > global — 1.30.1 D4; the legacy
        # settings are the fallback only when the vault holds no
        # snmp_v1v2c row at all).
        communities: list[str] = []
        if secrets and isinstance(secrets.get("communities"), list):
            communities.extend(str(c) for c in secrets["communities"] if str(c).strip())
        if use_defaults:
            communities.extend(DEFAULT_COMMUNITIES)
        if options.get("use_saved_communities"):
            from backend.app.services.credentials import snmp_communities_for_host
            communities.extend(
                snmp_communities_for_host(db, host=run.target, engine="snmp"))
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
        # Step 3 (1.27.0 Deep Discovery, additive only): pysnmp MIB-group
        # walks on each host that answered Steps 1–2. Gated on
        # options deep_walk / mib_groups or v3 credentials in secrets —
        # a legacy run with neither behaves exactly as 1.10.0 did.
        deep_notes: list[str] = []
        want_deep = bool(options.get("deep_walk") or "mib_groups" in options
                         or (secrets and secrets.get("snmp_v3")))
        if want_deep and walked:
            deep_groups = options.get("mib_groups")
            if isinstance(deep_groups, str):  # settings default is a CSV string
                deep_groups = [g.strip() for g in deep_groups.split(",") if g.strip()]
            deep_groups = list(deep_groups or
                               (_snmp_deep.DEFAULT_MIB_GROUPS if _snmp_deep else []))
            v3_creds: list[dict] = []
            if secrets and isinstance(secrets.get("snmp_v3"), list):
                for c in secrets["snmp_v3"]:
                    if isinstance(c, dict) and c.get("username"):
                        v3_creds.append({"version": "v3", **{k: c.get(k) for k in
                                        ("username", "auth_protocol", "auth_password",
                                         "priv_protocol", "priv_password", "security_level")}})
            for host in list(walked):
                check_cancelled(db, run)
                creds_try: list[dict] = list(v3_creds)
                hit = next((h for h in hits if h["host"] == host), None)
                if hit:
                    community = fp_to_community.get(hit["community_fingerprint"])
                    if community:
                        creds_try.append({"version": "v2c", "community": community})
                if not creds_try:
                    continue
                d_rows, d_findings, d_notes, d_tables = _deep_walk_host(
                    host, creds_try, deep_groups, timeout, retries)
                rows.extend(d_rows)
                findings.extend(d_findings)
                deep_notes.extend(d_notes)
                _store_deep_tables(db, host, d_tables["interfaces"],
                                   d_tables["routes"], d_tables["vlans"], deep_notes)
            run.options = {**options,
                           "community_fingerprints": [community_fingerprint(c) for c in communities],
                           "community_count": len(communities),
                           "mib_groups": deep_groups,
                           "deep_notes": deep_notes[:50]}
            db.commit()
        db.commit()
        with open(out_file, "w") as fh:
            for row in rows:
                fh.write(f"{row['kind']}\t{row['value']}\t{row.get('source') or ''}\n")
        stored = store_results(db, run, rows, result_model)
        if findings:
            store_findings_for_engine(db, findings, "snmp", engine_run_id=run.id)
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
