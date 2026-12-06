"""CDP / LLDP neighbours (MosNIC 1.27.0 Deep Discovery, §2.2).

Two collection paths, in priority order:
  1. SNMP MIBs (primary — works today, over L3): CISCO-CDP-MIB
     cdpCacheTable and LLDP-MIB lldpRemTable, walked with pysnmp via
     scanner/snmp_deep.py. Parsing reuses scanner/seed_discovery.py
     (_table_rows grouping + _cdp_address_to_ip) — it is NOT forked.
  2. Raw frame capture (secondary — needs the host capture helper,
     scripts/capture_helper.py): parsed advertisements arrive via the
     capture endpoint and are ingested with ingest_capture_advertisements().
     Raw-capture results carry source capture-cdp / capture-lldp ONLY.
     SNMP data is NEVER relabelled as capture data.

COLUMN-NUMBER NOTE (verified against the published MIBs, flagged
for the coordinator): the seed stage (seed_discovery.py) and brief
§2.2 quote CDP as ".6 device ID, .7 address, .8 device port" and
LLDP as ".5 sysName, .7 sysDesc, .8 port ID, .9 port desc". The
published MIBs say otherwise — CISCO-CDP-MIB: .4 address,
.6 deviceId, .7 devicePort, .8 platform; LLDP-MIB: .5 chassisId,
.7 portId, .8 portDesc, .9 sysName, .10 sysDesc. This runner parses
per the PUBLISHED MIBs. The seed stage's two columns (sysDescr-only
use) are unaffected in practice, but its CDP/LLDP neighbour rows
should be re-verified live against a real switch before trusting
either numbering. Do not "fix" this file to match the seed numbers
without that live check.

Neighbour links are CONFIRMED in topology (§5.2) — a CDP/LLDP
advertisement is a statement by the device itself. Bounds:
neighbours_max_hops (3) + neighbours_max_hosts (256); newly found
neighbour IPs become next-hop seeds.
"""
from __future__ import annotations

import logging
from datetime import datetime

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run, record_engine_version,
    scrub_secrets, start_run, store_results,
)
from scanner.snmp_deep import (
    SnmpAuthError, SnmpError, SnmpTimeout, classify_link,
    collect_secrets_from_creds, describe_auth_data, expand_targets,
    group_walked_rows, redact_secrets, secret_fingerprint, snmp_get,
    snmp_walk, OID_SYSNAME,
)

_ensure_project_root()

logger = logging.getLogger("mosnic.neighbours")

NEIGHBOURS_VERSION = "neighbours 1.27.0 (pysnmp 7.1.21)"

OID_CDP_BASE = "1.3.6.1.4.1.9.9.23.1.2.1.1"
OID_LLDP_BASE = "1.0.8802.1.1.2.1.4.1.1"
OID_LLDP_MAN_ADDR_BASE = "1.0.8802.1.1.2.1.4.2.1"
OID_LLDP_MED_BASE = "1.0.8802.1.1.2.1.5.4795.1.2.1"
OID_IF_TABLE = "1.3.6.1.2.1.2.2"

# CDP capabilities bitfield (CISCO-CDP-MIB cdpCacheCapabilities):
# bit 0 router, 1 transparent bridge, 2 source-route bridge, 3 switch,
# 4 host, 5 IGMP, 6 repeater, 7 voip phone, 8 remotely-managed, 9 cvta.
CDP_CAPABILITIES = ("router", "transparent-bridge", "source-route-bridge",
                    "switch", "host", "igmp", "repeater", "voip-phone",
                    "remotely-managed", "cvta")
# LLDP system capabilities bitfield (LLDP-MIB): bit 0 other, 1 repeater,
# 2 bridge, 3 wlan-access-point, 4 router, 5 telephone, 6 docsis-cable,
# 7 station-only.
LLDP_CAPABILITIES = ("other", "repeater", "bridge", "wlan-access-point",
                     "router", "telephone", "docsis-cable-device", "station-only")


def _decode_capabilities(raw, names: tuple) -> list[str]:
    """Decode an OCTET STRING / bit-string capability value to names.
    pysnmp pretty-prints bit strings as hex; raw bytes arrive as hex too."""
    if raw is None:
        return []
    try:
        if isinstance(raw, str):
            b = bytes.fromhex(raw.replace("0x", "").replace(" ", ""))
        else:
            b = bytes(raw)
    except ValueError:
        return [str(raw)[:100]]
    out: list[str] = []
    for i, name in enumerate(names):
        byte, bit = divmod(i, 8)
        if byte < len(b) and (b[byte] >> (7 - bit)) & 1:
            out.append(name)
    return out


def _clean_hex(raw) -> str | None:
    """Normalise a pysnmp pretty-printed OctetString ('0x01c0a80c01')
    for seed_discovery._cdp_address_to_ip, which expects plain hex.
    The seed decoder does bytes.fromhex() — the '0x' prefix and any
    spaces must be stripped first, or a real CDP address fails to
    parse (found while testing against pysnmp 7.1.21 output)."""
    if raw is None:
        return None
    s = str(raw).strip()
    if s.lower().startswith("0x"):
        s = s[2:]
    return s.replace(" ", "")


def parse_cdp_table(walked: list[tuple[str, str]], base_oid: str = OID_CDP_BASE,
                    if_descr_by_index: dict | None = None) -> list[dict]:
    """Full CISCO-CDP-MIB cdpCacheTable parse (published column numbers).
    Returns one dict per neighbour with every column MosNIC stores."""
    from scanner.seed_discovery import _cdp_address_to_ip
    rows = group_walked_rows(walked, base_oid)
    out: list[dict] = []
    for suffix, cols in rows.items():
        device_id = str(cols.get("6") or "").strip()
        address = _cdp_address_to_ip(_clean_hex(cols.get("4")))
        mgmt = _cdp_address_to_ip(_clean_hex(cols.get("20")))
        # cdpCacheTable index is (ifIndex, deviceIndex): the local
        # ifIndex is the FIRST index component of the row suffix.
        # Column .1 (cdpCacheIfIndex) is never walked — it IS the
        # index — so cols.get("1") is always None; read the suffix,
        # falling back to the column if a walk ever returns it.
        if_index = (suffix.split(".")[0] if suffix else None) or cols.get("1")
        out.append({
            "protocol": "cdp",
            "device_id": device_id or None,
            "neighbour_name": str(cols.get("17") or device_id or "") or None,
            "neighbour_ip": mgmt or address,
            "address": address,
            "management_ip": mgmt,
            "remote_port": str(cols.get("7") or "") or None,
            "local_port": (if_descr_by_index or {}).get(str(if_index)) if if_index else None,
            "local_if_index": if_index,
            "platform": str(cols.get("8") or "") or None,
            "software_version": str(cols.get("5") or "") or None,
            "capabilities": _decode_capabilities(cols.get("9"), CDP_CAPABILITIES),
            "native_vlan": cols.get("11"),
            "vtp_domain": str(cols.get("10") or "") or None,
            "duplex": str(cols.get("12") or "") or None,
            "vlan_id": cols.get("14"),
            "poe_watts": cols.get("15"),
            "mtu": cols.get("16"),
            "sys_object_id": str(cols.get("18") or "") or None,
            "phys_location": str(cols.get("23") or "") or None,
        })
    return out


def parse_lldp_table(walked: list[tuple[str, str]], base_oid: str = OID_LLDP_BASE,
                     man_addr_walked: list[tuple[str, str]] | None = None,
                     med_walked: list[tuple[str, str]] | None = None,
                     if_descr_by_index: dict | None = None) -> list[dict]:
    """Full LLDP-MIB lldpRemTable parse (published column numbers),
    joined with lldpRemManAddrTable (management address) and
    lldpXMedRemTable (LLDP-MED endpoint data) where present."""
    rows = group_walked_rows(walked, base_oid)
    # Management addresses: in lldpRemManAddrTable the address is IN
    # THE INDEX — (timeMark, localPortNum, index, manAddrSubtype,
    # manAddr octets as OID sub-identifiers). Subtype 1 = IPv4.
    mgmt_by_key: dict[str, str] = {}
    for suffix, _cols in group_walked_rows(man_addr_walked or [], OID_LLDP_MAN_ADDR_BASE).items():
        parts = suffix.split(".")
        if len(parts) >= 8 and parts[3] == "1":
            mgmt_by_key[".".join(parts[:3])] = ".".join(parts[4:8])
        elif len(parts) >= 19 and parts[3] == "2":
            try:
                import socket as _socket
                mgmt_by_key[".".join(parts[:3])] = _socket.inet_ntop(
                    _socket.AF_INET6, bytes(int(p) for p in parts[4:20]))
            except (ValueError, OSError):
                pass
    med_by_key: dict[str, dict] = {}
    for suffix, cols in group_walked_rows(med_walked or [], OID_LLDP_MED_BASE).items():
        parts = suffix.split(".")
        if len(parts) >= 3:
            med_by_key[".".join(parts[:3])] = cols
    out: list[dict] = []
    for suffix, cols in rows.items():
        parts = suffix.split(".")
        key = ".".join(parts[:3]) if len(parts) >= 3 else suffix
        local_port_num = parts[1] if len(parts) > 1 else None
        med = med_by_key.get(key, {})
        chassis_id = str(cols.get("5") or "").strip()
        out.append({
            "protocol": "lldp",
            "device_id": chassis_id or None,
            "chassis_id": chassis_id or None,
            "neighbour_name": str(cols.get("9") or chassis_id or "") or None,
            "neighbour_ip": mgmt_by_key.get(key),
            "management_ip": mgmt_by_key.get(key),
            "remote_port": str(cols.get("7") or "") or None,
            "remote_port_desc": str(cols.get("8") or "") or None,
            "local_port": (if_descr_by_index or {}).get(str(local_port_num)) if local_port_num else None,
            "local_port_num": local_port_num,
            "sys_description": str(cols.get("10") or "") or None,
            "capabilities": _decode_capabilities(cols.get("12"), LLDP_CAPABILITIES),
            "capabilities_supported": _decode_capabilities(cols.get("11"), LLDP_CAPABILITIES),
            "med_device_class": str(med.get("3") or "") or None,
            "med_hardware_rev": str(med.get("4") or "") or None,
            "med_firmware_rev": str(med.get("5") or "") or None,
            "med_software_rev": str(med.get("6") or "") or None,
            "med_serial": str(med.get("7") or "") or None,
            "med_manufacturer": str(med.get("8") or "") or None,
            "med_model": str(med.get("9") or "") or None,
            "med_asset_id": str(med.get("10") or "") or None,
        })
    return out


def ingest_capture_advertisements(advertisements: list[dict]) -> list[dict]:
    """Convert parsed raw-capture advertisements (from the host capture
    helper, via POST /api/v1/neighbours/capture) into neighbour result
    rows. Source is capture-cdp / capture-lldp ONLY — this function is
    the only place those sources are produced, and it is never called
    with SNMP data. kind is 'advertisement' so the UI can say where
    each neighbour came from."""
    rows: list[dict] = []
    for adv in advertisements or []:
        protocol = str(adv.get("protocol") or "").lower()
        if protocol not in ("cdp", "lldp"):
            continue
        device_id = str(adv.get("device_id") or adv.get("neighbour_name") or "").strip()
        if not device_id:
            continue
        extra = {k: v for k, v in adv.items()
                 if k not in ("protocol", "device_id") and v is not None}
        extra["link_type"] = "confirmed"  # an advertisement is a statement by the device
        rows.append({"kind": "advertisement", "value": device_id,
                     "source": f"capture-{protocol}",
                     "extra": scrub_secrets(extra)})
    return rows


def _if_descr_map(ip: str, cred: dict, timeout: int) -> dict:
    """ifIndex -> ifDescr for one host (best-effort; empty on failure)."""
    try:
        from scanner.snmp_deep import OID_IF_ENTRY
        walked = snmp_walk(ip, OID_IF_TABLE, cred, timeout=timeout)
        rows = group_walked_rows(walked, OID_IF_ENTRY)
        return {idx: str(cols.get("2") or "") for idx, cols in rows.items() if cols.get("2")}
    except Exception:  # noqa: BLE001 — local-port names are a nicety, not the data
        return {}


def _saved_snmp_communities(db, host: str | None = None) -> list[str]:
    """Communities for one host from the vault (device > group >
    engine 'neighbours' > global), with the legacy settings as
    fallback only when the vault holds no snmp_v1v2c row at all
    (services/credentials.snmp_communities_for_host, 1.30.1 D4).
    The neighbours form has no community field, so without this
    a neighbours run could never use a saved community (1.28.3
    fix). Per-host: a device-scoped community applies to its
    host, a group-scoped one to every host carrying the tag."""
    from backend.app.services.credentials import snmp_communities_for_host
    return snmp_communities_for_host(db, host=host, engine="neighbours")


def _credentials_from_options_and_secrets(options: dict, secrets: dict | None,
                                          saved_communities: list[str] | None = None) -> list[dict]:
    """Try-order credential list: v3 users first (from transient
    secrets), then v2c communities. Each entry is a snmp_deep cred dict.

    Saved communities are appended last — the snmp runner's try-order
    (transient, defaults, saved) — so a neighbours run uses the
    community already saved in Settings even though the neighbours
    form has no community field (1.28.3 fix)."""
    creds: list[dict] = []
    if secrets and isinstance(secrets.get("snmp_v3"), list):
        for c in secrets["snmp_v3"]:
            if isinstance(c, dict) and c.get("username"):
                creds.append({"version": "v3", **{k: c.get(k) for k in
                             ("username", "auth_protocol", "auth_password",
                              "priv_protocol", "priv_password", "security_level")}})
    communities: list[str] = []
    if secrets and isinstance(secrets.get("communities"), list):
        communities.extend(str(c) for c in secrets["communities"] if str(c).strip())
    if options.get("use_default_communities"):
        communities.extend(["public", "private"])
    # 1.30.0 audit G5: saved communities are tried only when the run
    # asked for them — the neighbours form now carries the same
    # use_saved_communities checkbox as SNMP. Default True: the
    # neighbours form has no community field of its own, so saved
    # communities are the only communities a run has by default
    # (1.28.3 fix) — unticking opts out. The SNMP runner defaults
    # False because its form has its own communities field.
    if options.get("use_saved_communities", True) is not False:
        communities.extend(str(c).strip() for c in (saved_communities or []) if str(c).strip())
    for c in dict.fromkeys(communities):
        creds.append({"version": "v2c", "community": c})
    return creds


def _store_device_neighbours(db, run, device_ip: str, neighbours: list[dict],
                             source: str, notes: list[str]) -> None:
    """Upsert device_neighbours rows (link_type confirmed, source snmp).
    The 0038 columns (link_type/source/run_id) are coordinator-owned;
    if they are not in this build yet, the rows are kept in the run
    results only and a note says so — never invented, never faked."""
    try:
        from backend.app.models import Device, DeviceNeighbour
    except ImportError:
        notes.append("device_neighbours model unavailable — neighbour rows "
                     "kept in run results only")
        return
    if not hasattr(DeviceNeighbour, "link_type"):
        notes.append("device_neighbours has no link_type/source columns yet "
                     "(migration 0038 pending) — neighbour rows kept in run "
                     "results only")
        return
    device = db.query(Device).filter(Device.ip == device_ip).first()
    if device is None:
        return
    for nb in neighbours:
        existing = db.query(DeviceNeighbour).filter(
            DeviceNeighbour.device_id == device.id,
            DeviceNeighbour.protocol == nb["protocol"],
            DeviceNeighbour.neighbour_name == nb.get("neighbour_name"),
            DeviceNeighbour.neighbour_port == nb.get("remote_port")).first()
        if existing:
            continue
        db.add(DeviceNeighbour(
            device_id=device.id, scan_id=None, protocol=nb["protocol"],
            neighbour_ip=nb.get("neighbour_ip"),
            neighbour_name=nb.get("neighbour_name"),
            neighbour_port=nb.get("remote_port"),
            local_port=nb.get("local_port"),
            link_type="confirmed", source="snmp", run_id=run.id,
            discovered_at=datetime.utcnow()))
    db.commit()


def run_neighbours_run(run_id: str, *, db_factory=None,
                       secrets: dict | None = None) -> dict:
    """Run one neighbours run: BFS from the seed IPs over CDP/LLDP
    neighbour tables, bounded by neighbours_max_hops / max_hosts.
    A host that does not answer SNMP is a completed 0-result host,
    never an error; a host that answers but exposes no neighbour
    table is noted, never faked."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("neighbours")
    result_model = engine_result_model("neighbours")
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        timeout = int(options.get("timeout_seconds",
                                  engine_setting(db, "neighbours_timeout_seconds", "5") or 5))
        max_hops = int(options.get("max_hops",
                                   engine_setting(db, "neighbours_max_hops", "3") or 3))
        max_hosts = int(options.get("max_hosts",
                                    engine_setting(db, "neighbours_max_hosts", "256") or 256))
        want_cdp = bool(options.get("cdp", engine_setting(db, "neighbours_cdp", "true") != "false"))
        want_lldp = bool(options.get("lldp", engine_setting(db, "neighbours_lldp", "true") != "false"))
        seeds, _dropped, seed_notes = expand_targets(
            [t.strip() for t in str(run.target or "").split(",") if t.strip()]
            + [t for t in (options.get("seeds") or [])], max_hosts=max_hosts)
        creds = _credentials_from_options_and_secrets(
            options, secrets, _saved_snmp_communities(db))
        if not creds:
            raise ValueError("no SNMP credential supplied — enter a community "
                             "string or an SNMPv3 user to read neighbour tables")
        if not seeds:
            raise ValueError("no seed IPs — give one or more seed IPs, ranges or CIDRs")
        notes: list[str] = list(seed_notes)
        rows: list[dict] = []
        visited: set[str] = set()
        frontier: list[tuple[str, int]] = [(s, 0) for s in seeds]
        hosts_probed = 0
        neighbours_found = 0
        while frontier and len(visited) < max_hosts:
            host, hop = frontier.pop(0)
            if host in visited:
                continue
            visited.add(host)
            check_cancelled(db, run)
            hosts_probed += 1
            run.stage = f"probing {host} (hop {hop})"
            run.progress_note = (f"Neighbours: {hosts_probed} host(s) probed, "
                                 f"{neighbours_found} neighbour(s) found.")
            db.commit()
            answered = False
            host_error: str | None = None
            # 1.30.1 D4: credentials resolve per host — a
            # device-scoped community applies to its host, a
            # group-scoped one to every host carrying the tag
            # (engine/global rows are the same for every host).
            creds = _credentials_from_options_and_secrets(
                options, secrets, _saved_snmp_communities(db, host))
            secret_values = collect_secrets_from_creds(creds)
            for cred in creds:
                try:
                    if_descr = _if_descr_map(host, cred, timeout)
                    found: list[dict] = []
                    if want_cdp:
                        walked = snmp_walk(host, OID_CDP_BASE, cred, timeout=timeout)
                        found.extend(parse_cdp_table(walked, OID_CDP_BASE, if_descr))
                    if want_lldp:
                        walked = snmp_walk(host, OID_LLDP_BASE, cred, timeout=timeout)
                        # Management-address + LLDP-MED tables are
                        # optional: an agent without them must not lose
                        # the neighbour rows already fetched.
                        try:
                            man = snmp_walk(host, OID_LLDP_MAN_ADDR_BASE, cred, timeout=timeout)
                        except Exception:  # noqa: BLE001 — optional table
                            man = []
                        try:
                            med = snmp_walk(host, OID_LLDP_MED_BASE, cred, timeout=timeout)
                        except Exception:  # noqa: BLE001 — optional table
                            med = []
                        found.extend(parse_lldp_table(walked, OID_LLDP_BASE, man, med, if_descr))
                    answered = True
                    for nb in found:
                        link_type, _label = classify_link(f"snmp-{nb['protocol']}")
                        extra = dict(nb)
                        extra["link_type"] = link_type
                        extra["source_host"] = host
                        extra["hop"] = hop
                        extra["credential"] = describe_auth_data(cred)
                        rows.append({"kind": "neighbour",
                                     "value": nb.get("device_id") or nb.get("neighbour_name") or host,
                                     "source": f"snmp-{nb['protocol']}",
                                     "extra": scrub_secrets(extra)})
                        neighbours_found += 1
                        if hop < max_hops and nb.get("neighbour_ip"):
                            frontier.append((nb["neighbour_ip"], hop + 1))
                    _store_device_neighbours(db, run, host, found, "snmp", notes)
                    break  # credential worked — do not try the next one
                except SnmpTimeout:
                    host_error = "Timeout: No Response"
                    continue  # try the next credential; all timing out = no answer
                except SnmpAuthError:
                    host_error = "SNMP authentication failed (wrong credential)"
                    continue
                except SnmpError as exc:
                    host_error = redact_secrets(str(exc), secret_values)
                    break
                except Exception as exc:  # noqa: BLE001 — per-host, noted
                    host_error = redact_secrets(str(exc), secret_values)
                    break
            if not answered:
                notes.append(f"{host}: no answer — {host_error or 'no SNMP agent answered'} "
                             "(Timeout: No Response is a completed 0-result host, not an error)")
            if len(visited) >= max_hosts:
                notes.append(f"stopped at the neighbours_max_hosts cap ({max_hosts})")
                break
        stored = store_results(db, run, rows, result_model)
        run.options = {**options, "notes": notes[:50]}
        db.commit()
        record_engine_version(db, "neighbours", NEIGHBOURS_VERSION,
                              f"{hosts_probed} host(s) probed, {neighbours_found} neighbour(s)",
                              status="current")
        return finish_run(db, run, counts={
            "hosts": hosts_probed, "results": stored,
            "ips": neighbours_found})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "neighbours", NEIGHBOURS_VERSION,
                              "neighbours run", status="failed", error=str(e)[:500])
        return fail_run(db, run, redact_secrets(str(e), collect_secrets_from_creds(
            _credentials_from_options_and_secrets({}, secrets))))
    finally:
        db.close()
