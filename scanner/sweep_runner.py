"""LAN sweep — ARP + ICMP + DNS + NetBIOS + DHCP (MosNIC 1.27.0
Deep Discovery, §2.4). The fast census: who is alive, what answers,
what names resolve, which DHCP leases exist.

L2 honesty (§2.0): the scanner container has NO L2 adjacency to the
home LAN, so a direct ARP sweep is NOT available from the container
and this module never pretends otherwise. ARP rows come from:
  * SNMP table polling — ipNetToMediaTable on the router/switches
    (arp_seeds option), labelled arp_source=snmp-table;
  * Nmap host discovery (-sn), labelled arp_source=nmap — only when
    Nmap itself reports a MAC;
  * observed ARP traffic from the host capture helper, labelled
    arp_source=observed — only when the helper actually posted it
    (options observed_arp). Never invented.
Every ARP row carries its arp_source in extra, so an empty ARP sweep
is never misread.

ICMP works over L3 (ping, threaded). DNS forward/reverse reuses the
scan-by-name resolver shape; AXFR is attempted ONLY where the user
supplied a zone + server that authorises it, and a refusal is a
plain note, never an error or a finding. NetBIOS/NBNS is a stdlib
UDP 137 name query. DHCP lease polling reads a lease file the user
supplies or a switch snooping table via SNMP. MosNIC runs NO DHCP
server and no lease is ever modified.
"""
from __future__ import annotations

import logging
import re
import socket
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run, record_engine_version,
    scrub_secrets, start_run, store_results,
)
from scanner.snmp_deep import (
    OID_ARP_ENTRY, collect_secrets_from_creds, expand_targets, group_walked_rows,
    parse_arp_rows, redact_secrets, snmp_walk,
)

_ensure_project_root()

logger = logging.getLogger("mosnic.sweep")

SWEEP_VERSION = "sweep 1.27.0"

OID_ARP_TABLE = "1.3.6.1.2.1.4.22"
# CISCO-DHCP-SNOOPING-MIB cdsBindingTable (best-effort, vendor varies).
OID_DHCP_SNOOPING = "1.3.6.1.4.1.9.9.380.1.4.1"

_PING_RE = re.compile(r"(\d+) received|ttl=(\d+)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# ICMP ping sweep (ping binary, threaded)
# ---------------------------------------------------------------------------

def ping_host(ip: str, timeout: int = 1) -> dict | None:
    """One ICMP echo. Returns {ip, ttl} when alive, None when not.
    Uses the ping binary (raw sockets are available in the scanner
    container, but ping is the dependency-free path)."""
    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", str(int(timeout)), str(ip)],
            capture_output=True, text=True, timeout=int(timeout) + 5)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return None
    out = (proc.stdout or "") + (proc.stderr or "")
    if "1 received" in out or "1 packets received" in out:
        m = re.search(r"ttl=(\d+)", out, re.IGNORECASE)
        return {"ip": ip, "ttl": int(m.group(1)) if m else None}
    return None


def ping_sweep(hosts: list[str], timeout: int = 1, workers: int = 32) -> list[dict]:
    """Threaded ping sweep. Returns the alive hosts only."""
    alive: list[dict] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for res in pool.map(lambda h: ping_host(h, timeout), hosts):
            if res:
                alive.append(res)
    return alive


# ---------------------------------------------------------------------------
# NetBIOS / NBNS (stdlib UDP 137)
# ---------------------------------------------------------------------------

def encode_nbns_name(name: str, suffix: int = 0x00) -> bytes:
    """NetBIOS name encoding (RFC 1002): 15 chars space-padded + a
    suffix byte, each byte split into two 'A'..'P' nibbles."""
    raw = (name.upper()[:15].ljust(15) + chr(suffix)).encode("ascii", "replace")
    out = bytearray(b"\x20")
    for b in raw:
        out.append(ord("A") + (b >> 4))
        out.append(ord("A") + (b & 0x0F))
    out.append(0)
    return bytes(out)


def build_nbns_query(name: str, txid: int = 0x1234) -> bytes:
    """One NBNS name query for the <00> workstation name."""
    header = struct.pack(">HHHHHH", txid, 0x0110, 1, 0, 0, 0)
    return header + encode_nbns_name(name) + struct.pack(">HH", 0x0020, 0x0001)


def parse_nbns_response(data: bytes, txid: int = 0x1234) -> list[dict]:
    """Parse an NBNS response: [{name, ip}]. Returns [] on anything
    malformed (a bad packet is dropped, never a finding)."""
    try:
        if len(data) < 12:
            return []
        r_txid, _flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
        if r_txid != txid or an == 0:
            return []
        pos = 12
        # Skip the question section.
        for _ in range(qd):
            while pos < len(data) and data[pos] != 0:
                pos += 1 + data[pos]
            pos += 1 + 4  # null label + QTYPE/QCLASS
        out: list[dict] = []
        for _ in range(an):
            if pos >= len(data):
                break
            if data[pos] & 0xC0 == 0xC0:  # compressed name pointer
                pos += 2
            else:
                while pos < len(data) and data[pos] != 0:
                    pos += 1 + data[pos]
                pos += 1
            if pos + 10 > len(data):
                break
            rtype, rclass, _ttl, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            rdata = data[pos:pos + rdlen]
            pos += rdlen
            if rtype == 0x0020 and len(rdata) >= 6:
                # NB rdata: flags(2) + address(es, 4 bytes each).
                for i in range(2, len(rdata) - 3, 4):
                    ip = ".".join(str(b) for b in rdata[i:i + 4])
                    out.append({"name": None, "ip": ip})
        return out
    except (struct.error, IndexError):
        return []


def nbns_query(ip: str, name: str = "*", timeout: float = 2.0) -> list[dict]:
    """NBNS name query to one host (UDP 137). Returns [{name, ip}]."""
    txid = 0x1234
    pkt = build_nbns_query(name, txid)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(pkt, (ip, 137))
        data, _addr = sock.recvfrom(4096)
    except OSError:
        return []
    finally:
        sock.close()
    return parse_nbns_response(data, txid)


# ---------------------------------------------------------------------------
# DNS (dnspython, lazy — pinned in scanner/requirements.txt)
# ---------------------------------------------------------------------------

def dns_lookup(name: str, rtype: str = "A", timeout: int = 5) -> list[str]:
    """Forward lookup. Returns [] on NXDOMAIN / timeout / no answer
    (a name that does not resolve is a note, never an error)."""
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        answers = resolver.resolve(name, rtype)
        return [str(r) for r in answers]
    except Exception:  # noqa: BLE001 — DNS misses are normal
        return []


def dns_reverse(ip: str, timeout: int = 5) -> str | None:
    """Reverse lookup. Returns the PTR name or None."""
    try:
        import dns.resolver
        import dns.reversename
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        answers = resolver.resolve(dns.reversename.from_address(ip), "PTR")
        return str(list(answers)[0]).rstrip(".")
    except Exception:  # noqa: BLE001 — no PTR is normal
        return None


def dns_axfr(zone: str, server: str, timeout: int = 10) -> tuple[list[str], str | None]:
    """Authorised zone transfer ONLY (zone + server supplied by the
    user). Returns (names, error). A refusal is a plain note, never
    an error and never a finding."""
    try:
        import dns.query
        import dns.zone
        xfr = dns.query.xfr(server, zone, timeout=timeout)
        z = dns.zone.from_xfr(xfr)
        return [str(n) for n in z.nodes], None
    except Exception as exc:  # noqa: BLE001 — refusal is a note
        return [], f"AXFR refused/failed for {zone} from {server}: {exc}"


# ---------------------------------------------------------------------------
# DHCP lease file (ISC dhcpd.leases format, read-only)
# ---------------------------------------------------------------------------

_LEASE_RE = re.compile(
    r"lease\s+(\d+\.\d+\.\d+\.\d+)\s*\{(.*?)\}", re.DOTALL)
_LEASE_FIELD = re.compile(r"(hardware ethernet|client-hostname|binding state)\s+([^;]+);")


def parse_dhcp_leases(text: str) -> list[dict]:
    """Parse ISC dhcpd.leases text -> [{ip, mac, hostname, state}].
    Read-only parse; no lease is ever modified."""
    out: list[dict] = []
    for m in _LEASE_RE.finditer(text or ""):
        ip, body = m.groups()
        fields = dict((k.strip(), v.strip().strip('"'))
                      for k, v in _LEASE_FIELD.findall(body))
        out.append({"ip": ip,
                    "mac": fields.get("hardware ethernet"),
                    "hostname": fields.get("client-hostname"),
                    "state": fields.get("binding state")})
    return out


# ---------------------------------------------------------------------------
# Nmap host discovery (-sn) — the container's own L3 census
# ---------------------------------------------------------------------------

def nmap_host_discovery(hosts: list[str], timeout: int = 300) -> list[dict]:
    """`nmap -sn` over the targets. Returns [{ip, mac}] for hosts
    Nmap reports up (MAC only when Nmap itself reports one — from
    the container that is normally none, and that is reported, not
    invented)."""
    if not hosts:
        return []
    try:
        proc = subprocess.run(
            ["nmap", "-sn", "-n", "-oG", "-"] + hosts,
            capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return []
    out: list[dict] = []
    for line in (proc.stdout or "").splitlines():
        m = re.match(r"Host:\s+(\S+)\s+\(.*\)\s+Status:\s+Up", line)
        if not m:
            continue
        mac_m = re.search(r"MAC Address:\s+([0-9A-Fa-f:]{17})", line)
        out.append({"ip": m.group(1),
                    "mac": mac_m.group(1).lower() if mac_m else None})
    return out


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def _snmp_creds(options: dict, secrets: dict | None) -> list[dict]:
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
    for c in dict.fromkeys(communities):
        creds.append({"version": "v2c", "community": c})
    return creds


def _arp_table_poll(seed: str, creds: list[dict], timeout: int,
                    notes: list[str]) -> list[dict]:
    """Poll ipNetToMediaTable on one seed. Returns ARP rows labelled
    snmp-table. A seed that does not answer is noted, not fatal."""
    for cred in creds:
        try:
            walked = snmp_walk(seed, OID_ARP_TABLE, cred, timeout=timeout)
            rows = parse_arp_rows(group_walked_rows(walked, OID_ARP_ENTRY))
            return [{"ip": r["ip"], "mac": r["mac"], "arp_source": "snmp-table",
                     "seed": seed} for r in rows]
        except Exception as exc:  # noqa: BLE001 — try next credential
            last = exc
    notes.append(f"ARP seed {seed}: no answer ({last})")
    return []


def run_sweep_run(run_id: str, *, db_factory=None,
                  secrets: dict | None = None) -> dict:
    """Run one LAN sweep. Each sub-method is toggleable; a sub-method
    that cannot see anything says so in the notes. A bare ICMP reply
    is recorded as a sweep result ('alive, unidentified') — it never
    creates a device row."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("sweep")
    result_model = engine_result_model("sweep")
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        max_hosts = int(options.get("max_hosts",
                                    engine_setting(db, "sweep_max_hosts", "1024") or 1024))
        timeout = int(options.get("timeout_seconds", "2"))
        do_arp = options.get("arp", engine_setting(db, "sweep_arp", "true") != "false")
        do_icmp = options.get("icmp", engine_setting(db, "sweep_icmp", "true") != "false")
        do_dns = options.get("dns", engine_setting(db, "sweep_dns", "true") != "false")
        do_nbns = options.get("netbios", engine_setting(db, "sweep_netbios", "true") != "false")
        do_dhcp = options.get("dhcp", engine_setting(db, "sweep_dhcp", "true") != "false")
        hosts, _dropped, expand_notes = expand_targets(
            [t.strip() for t in str(run.target or "").split(",") if t.strip()],
            max_hosts=max_hosts)
        if not hosts:
            raise ValueError("no sweep targets — give IPs, ranges or CIDRs")
        rows: list[dict] = []
        notes: list[str] = list(expand_notes)
        alive_ips: set[str] = set()
        creds = _snmp_creds(options, secrets)
        secret_values = collect_secrets_from_creds(creds)

        # ICMP ping sweep (threaded, in batches so cancel lands).
        if do_icmp:
            run.stage = "icmp ping sweep"
            db.commit()
            batch = 256
            for i in range(0, len(hosts), batch):
                check_cancelled(db, run)
                for res in ping_sweep(hosts[i:i + batch], timeout=timeout):
                    alive_ips.add(res["ip"])
                    rows.append({"kind": "alive", "value": res["ip"], "source": "icmp",
                                 "extra": {"method": "icmp", "ttl": res.get("ttl")}})
            if not alive_ips:
                notes.append("ICMP sweep: no host answered a ping in this range")
        # Nmap host discovery (also the only in-container MAC source).
        if do_icmp or do_arp:
            for entry in nmap_host_discovery(hosts):
                if entry["mac"]:
                    rows.append({"kind": "arp", "value": entry["ip"], "source": "nmap",
                                 "extra": {"arp_source": "nmap", "mac": entry["mac"]}})
                if entry["ip"] not in alive_ips:
                    alive_ips.add(entry["ip"])
                    rows.append({"kind": "alive", "value": entry["ip"], "source": "nmap",
                                 "extra": {"method": "nmap"}})
        # ARP table polling on the configured seeds.
        if do_arp:
            arp_seeds = list(options.get("arp_seeds") or [])
            if not arp_seeds:
                notes.append("ARP: no ARP seed (router/switch) configured — "
                             "ARP rows come from Nmap host discovery only; "
                             "a direct ARP sweep is not available from this container")
            elif not creds:
                notes.append("ARP: ARP seeds configured but no SNMP credential "
                             "supplied — ARP table polling skipped")
            else:
                for seed in arp_seeds:
                    check_cancelled(db, run)
                    for arp in _arp_table_poll(seed, creds, timeout, notes):
                        rows.append({"kind": "arp", "value": arp["ip"], "source": "snmp-table",
                                     "extra": {"arp_source": "snmp-table",
                                               "mac": arp["mac"], "seed": seed}})
            for arp in (options.get("observed_arp") or []):
                if isinstance(arp, dict) and arp.get("ip") and arp.get("mac"):
                    rows.append({"kind": "arp", "value": str(arp["ip"]), "source": "observed",
                                 "extra": {"arp_source": "observed", "mac": str(arp["mac"])}})
        # DNS forward/reverse for the alive hosts.
        if do_dns:
            for ip in sorted(alive_ips):
                check_cancelled(db, run)
                name = dns_reverse(ip)
                if name:
                    rows.append({"kind": "dns", "value": name, "source": "reverse",
                                 "extra": {"ip": ip, "method": "reverse"}})
            for name in (options.get("dns_names") or []):
                check_cancelled(db, run)
                for ip in dns_lookup(str(name)):
                    rows.append({"kind": "dns", "value": str(name), "source": "forward",
                                 "extra": {"ip": ip, "method": "forward"}})
            if options.get("axfr_zone") and options.get("axfr_server"):
                names, err = dns_axfr(str(options["axfr_zone"]), str(options["axfr_server"]))
                if err:
                    notes.append(f"DNS AXFR: {err} (a refusal is a note, never an error)")
                for name in names:
                    rows.append({"kind": "dns", "value": name, "source": "axfr",
                                 "extra": {"zone": str(options["axfr_zone"])}})
        # NetBIOS/NBNS for the alive hosts.
        if do_nbns:
            for ip in sorted(alive_ips):
                check_cancelled(db, run)
                for nb in nbns_query(ip):
                    rows.append({"kind": "netbios", "value": nb["ip"], "source": "nbns",
                                 "extra": {"name": nb.get("name")}})
        # DHCP leases: supplied lease file + snooping tables.
        if do_dhcp:
            lease_file = options.get("dhcp_lease_file")
            if lease_file:
                try:
                    with open(lease_file) as fh:
                        text = fh.read()
                    for lease in parse_dhcp_leases(text):
                        if lease.get("state") == "active":
                            rows.append({"kind": "dhcp", "value": lease["ip"], "source": "lease-file",
                                         "extra": {"mac": lease.get("mac"),
                                                   "hostname": lease.get("hostname")}})
                except OSError as exc:
                    notes.append(f"DHCP lease file {lease_file} unreadable: {exc}")
            snooping_seeds = list(options.get("dhcp_snooping_seeds") or [])
            if snooping_seeds and creds:
                for seed in snooping_seeds:
                    check_cancelled(db, run)
                    for cred in creds:
                        try:
                            walked = snmp_walk(seed, OID_DHCP_SNOOPING, cred, timeout=timeout)
                            # cdsBindingTable entry is ...380.1.4.1.1
                            for _idx, cols in group_walked_rows(
                                    walked, OID_DHCP_SNOOPING + ".1").items():
                                ip = str(cols.get("3") or "")
                                if ip:
                                    rows.append({"kind": "dhcp", "value": ip,
                                                 "source": "snooping",
                                                 "extra": {"mac": str(cols.get("2") or ""),
                                                           "vlan": cols.get("1")}})
                            break
                        except Exception:  # noqa: BLE001 — next credential / seed
                            continue
            if not lease_file and not snooping_seeds:
                notes.append("DHCP: no lease file or snooping seed configured — "
                             "no DHCP leases collected (MosNIC runs no DHCP server)")
        stored = store_results(db, run, scrub_secrets(rows), result_model)
        unidentified = [ip for ip in alive_ips
                        if not any(r["value"] == ip and r["kind"] in ("dns", "arp")
                                   for r in rows)]
        if unidentified:
            notes.append(f"{len(unidentified)} alive host(s) are unidentified "
                         "(bare ICMP reply only — recorded as sweep results, "
                         "not devices; offer Nmap / SNMP / WMI follow-up)")
        run.options = {**options, "notes": notes[:50],
                       "alive": len(alive_ips), "unidentified": len(unidentified)}
        db.commit()
        record_engine_version(db, "sweep", SWEEP_VERSION,
                              f"{len(alive_ips)} host(s) alive of {len(hosts)} swept",
                              status="current")
        return finish_run(db, run, counts={
            "hosts": len(alive_ips), "ips": len(alive_ips), "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "sweep", SWEEP_VERSION, "sweep run",
                              status="failed", error=str(e)[:500])
        return fail_run(db, run, redact_secrets(str(e), []))
    finally:
        db.close()
