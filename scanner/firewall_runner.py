"""Firewall Discovery — multi-vendor (MosNIC 1.31.0; OPNsense
collector from 1.27.0 Deep Discovery, §2.8, Rev. 3).

Fingerprint FIRST — never trust the user's word alone. A device is
an OPNsense firewall only when its sysDescr, API banner or HTTP
title says so; anything else is "unknown firewall" and gets no
rule/NAT/VPN collection. AegisFW and every other vendor are OUT of
v1 (future list, not a setting).

Collection, read-only only — MosNIC NEVER pushes, edits, deletes or
reorders a rule in this release. Methods in order (options
firewall_collection, default "api,snmp,ssh"):
  1. OPNsense REST API (key+secret, read-only role) — GETs plus the
     search endpoints, which OPNsense implements as POST reads
     (searchRule / search_item). No add/set/del/toggle/apply endpoint
     is ever called; see FORBIDDEN_API_COMMANDS (tests assert this).
     CAVEAT, recorded honestly: /api/firewall/filter/searchRule
     returns the AUTOMATION ruleset (Firewall -> Automation), NOT
     the per-interface legacy ruleset. The full live ruleset comes
     from pfctl -sr over SSH (method 3).
  2. SNMP (firewall MIBs + interface/routing/ARP tables) where the
     API is unavailable — interfaces, zones, routes, uptime.
  3. SSH CLI, read-only allow-listed commands only
     (pfctl -sr / -sn / -vvsr, ifconfig, opnsense-version, wg show,
     ipsec status). Every command is logged (command string only —
     never a credential) and audited by the caller.

Analysis flags (each a finding, §7): any-any, WAN management,
shadowed, duplicate, unused (0 hits in 30/90 days), logging off,
NAT with no matching rule, VPN down. Findings use sources
firewall-rules / firewall-nat / firewall-vpn.
"""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run, record_engine_version,
    scrub_secrets, start_run, store_findings_for_engine, store_results,
)
from scanner.snmp_deep import (
    OID_SYSNAME, collect_secrets_from_creds, redact_secrets,
    secret_fingerprint, snmp_get, snmp_walk,
)

_ensure_project_root()

logger = logging.getLogger("mosnic.firewall")

FIREWALL_VERSION = "firewall 1.31.0 (12 vendors, read-only)"
VENDOR = "opnsense"

# Write endpoints that must NEVER be called by this module. The test
# suite greps this file for them; a future edit that adds one fails.
FORBIDDEN_API_COMMANDS = ("addRule", "setRule", "delRule", "toggleRule",
                          "apply", "add_item", "del_item", "set_item",
                          "toggle_item", "reconfigure")

# SSH commands MosNIC may run on a firewall. Anything else is refused
# before it runs. All read-only.
SSH_ALLOW_LIST = ("pfctl -sr", "pfctl -sn", "pfctl -si", "pfctl -vvsr",
                  "ifconfig", "opnsense-version", "wg show",
                  "ipsec status", "cat /conf/config.xml")

# Read-only OPNsense API endpoints (GET unless noted POST-read).
# searchRule/search_item are POST reads in the OPNsense API — they
# return rows, they change nothing.
API_ENDPOINTS = {
    "system_status": ("GET", "/api/core/system/status"),
    "interfaces": ("GET", "/api/interfaces/overview/interfacesInfo"),
    "filter_search": ("POST", "/api/firewall/filter/searchRule"),
    "dnat_search": ("GET", "/api/firewall/d_nat/search_rule"),
    "snat_search": ("GET", "/api/firewall/source_nat/search_item"),
    "alias_search": ("POST", "/api/firewall/alias/search_item"),
    "routes": ("GET", "/api/routes/gateway/search_item"),
    # Full config.xml download (raw XML, NOT JSON — fetch via
    # call_text(), never call()). Phase-2 resolution of the
    # config-drift gap (collectors.py): the brief's §3.2
    # GET /api/core/config/get could not be confirmed to return the
    # whole config, while the NAPALM OPNsense driver and the opn_api
    # client both use this backup/download endpoint for get_config
    # (it returns /conf/config.xml byte-for-byte — exactly what the
    # drift normaliser/scorer were written against).
    "config": ("GET", "/api/core/backup/download/this"),
}
# Best-effort VPN endpoints (404 = not available via API; SSH covers it).
API_VPN_ENDPOINTS = {
    "wireguard": ("GET", "/api/wireguard/server/search"),
    "openvpn": ("GET", "/api/openvpn/server/search"),
    "ipsec": ("GET", "/api/ipsec/overview/search"),
}

MANAGEMENT_PORTS = {22, 443, 8443, 80}
MGMT_PORT_NAMES = {22: "SSH (22)", 443: "HTTPS admin (443)",
                   8443: "HTTPS admin (8443)", 80: "HTTP admin (80)"}


# ---------------------------------------------------------------------------
# Fingerprinting (never trust the user's word alone)
# ---------------------------------------------------------------------------

def fetch_http_title(base_url: str, timeout: int = 5, _transport=None) -> str | None:
    """Best-effort <title> fetch from the firewall's web UI (no auth,
    self-signed certs accepted). Returns the title text or None on any
    failure. Used only as a fingerprint signal. _transport is a test
    seam (httpx.MockTransport) — production passes nothing."""
    import httpx
    url = base_url.rstrip("/") + "/"
    try:
        client_kwargs: dict = {"timeout": timeout, "verify": False}
        if _transport is not None:
            client_kwargs["transport"] = _transport
        with httpx.Client(**client_kwargs) as client:
            resp = client.get(url)
        if resp.status_code != 200:
            return None
        match = re.search(r"<title[^>]*>(.*?)</title>", resp.text,
                          re.IGNORECASE | re.DOTALL)
        if not match:
            return None
        title = re.sub(r"\s+", " ", match.group(1)).strip()
        return title or None
    except Exception:  # noqa: BLE001 — any fetch failure is "no signal"
        return None


def looks_like_opnsense(sysdescr: str | None = None,
                        http_title: str | None = None,
                        api_product: str | None = None,
                        api_authenticated: bool = False) -> tuple[bool, str]:
    """(is_opnsense, evidence). Any one positive signal fingerprints
    the device; no signal -> unknown firewall, never a guess."""
    evidence = []
    if sysdescr and "opnsense" in sysdescr.lower():
        evidence.append(f"SNMP sysDescr says OPNsense ({sysdescr[:120]})")
    if http_title and "opnsense" in http_title.lower():
        evidence.append("HTTP title says OPNsense")
    if api_product and "opnsense" in api_product.lower():
        evidence.append(f"API product is {api_product}")
    if api_authenticated:
        # 1.28.3: only OPNsense answers GET /api/core/system/status
        # with a 200 JSON body under key:secret auth, so a successful
        # authenticated call is itself evidence — the product field
        # the old code waited for is not in that response.
        evidence.append("Authenticated OPNsense API call succeeded (system_status 200)")
    return bool(evidence), "; ".join(evidence)


# ---------------------------------------------------------------------------
# OPNsense API client (read-only)
# ---------------------------------------------------------------------------

class OpnsenseApi:
    """Minimal read-only OPNsense API client. Auth is HTTP Basic with
    key:secret (OPNsense's API auth). The secret is held only in this
    object and never logged; __repr__ shows only the host."""

    def __init__(self, base_url: str, api_key: str, api_secret: str,
                 timeout: int = 10, verify_tls: bool = False):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.api_secret = api_secret
        self.timeout = timeout
        self.verify_tls = verify_tls

    def __repr__(self):  # noqa: D105 — never leak the secret
        return f"OpnsenseApi({self.base_url})"

    def _client(self):
        import httpx
        # trust_env=False: the firewall lives on the private LAN —
        # a host proxy env var must never route its traffic through
        # an egress proxy (and this VM's no_proxy, with bracketed
        # IPv6 literals, makes httpx 0.28.1 raise InvalidURL while
        # parsing the env). Same convention as upgrader_client.py.
        return httpx.Client(base_url=self.base_url,
                            auth=(self.api_key, self.api_secret),
                            timeout=self.timeout, verify=self.verify_tls,
                            trust_env=False)

    def call(self, name: str) -> tuple[object | None, str | None]:
        """Call one read endpoint. Returns (data, error). A 404 means
        'not available via API' (the endpoint differs by version) —
        never an error, never a finding; the next method is tried."""
        method, path = API_ENDPOINTS.get(name) or API_VPN_ENDPOINTS.get(name) or (None, None)
        if method is None:
            return None, f"unknown API endpoint: {name}"
        try:
            with self._client() as client:
                if method == "GET":
                    resp = client.get(path)
                else:
                    resp = client.post(path, json={})
        except Exception as exc:  # noqa: BLE001 — per-endpoint, noted
            return None, f"API {name} unreachable: {exc}"
        if resp.status_code == 404:
            return None, f"API {name} not available on this OPNsense version (404)"
        if resp.status_code == 401:
            return None, "API authentication failed (wrong key/secret or no API role)"
        if resp.status_code != 200:
            return None, f"API {name} returned HTTP {resp.status_code}"
        try:
            return resp.json(), None
        except ValueError:
            return None, f"API {name} returned non-JSON data"

    def call_text(self, name: str) -> tuple[str | None, str | None]:
        """Call one read endpoint that returns TEXT, not JSON — the
        config.xml download ("config"). Returns (text, error).
        Same auth/timeout/404/401 handling as call(); a non-200 is
        an error, never an empty config. The caller (config drift)
        stores the text exactly as received."""
        method, path = API_ENDPOINTS.get(name) or API_VPN_ENDPOINTS.get(name) or (None, None)
        if method is None:
            return None, f"unknown API endpoint: {name}"
        try:
            with self._client() as client:
                if method == "GET":
                    resp = client.get(path)
                else:
                    resp = client.post(path, json={})
        except Exception as exc:  # noqa: BLE001 — per-endpoint, noted
            return None, f"API {name} unreachable: {exc}"
        if resp.status_code == 404:
            return None, f"API {name} not available on this OPNsense version (404)"
        if resp.status_code == 401:
            return None, "API authentication failed (wrong key/secret or no API role)"
        if resp.status_code != 200:
            return None, f"API {name} returned HTTP {resp.status_code}"
        return resp.text, None


def parse_api_rules(payload: object) -> list[dict]:
    """Normalise /api/firewall/filter/searchRule rows (automation
    ruleset) to the firewall_rules shape. Booleans arrive as strings
    in some versions — normalised here, never trusted raw."""
    rows = []
    if isinstance(payload, dict):
        items = payload.get("rows") or []
    elif isinstance(payload, list):
        items = payload
    else:
        items = []
    for i, r in enumerate(items):
        if not isinstance(r, dict):
            continue
        rows.append({
            "rule_uuid": str(r.get("uuid") or r.get("id") or f"api-{i}"),
            "order_index": _to_int(r.get("sequence"), i),
            "source": str(r.get("source_net") or r.get("source") or "any"),
            "destination": str(r.get("destination_net") or r.get("destination") or "any"),
            "service": str(r.get("destination_port") or r.get("service") or ""),
            "port": str(r.get("destination_port") or ""),
            "protocol": str(r.get("protocol") or "any").lower(),
            "action": {"pass": "allow", "block": "deny"}.get(
                str(r.get("action") or "").lower(), str(r.get("action") or "")),
            "enabled": not _truthy(r.get("disabled"), default=False),
            "log": _truthy(r.get("log")),
            "hit_count": None,  # the API carries no hit counts; pfctl -vvsr does
            "last_hit_at": None,
            "description": str(r.get("description") or ""),
            "vendor": VENDOR,
            "interface": str(r.get("interface") or ""),
            "source_port": str(r.get("source_port") or ""),
            "is_automatic": bool(r.get("is_automatic")),
        })
    return rows


def _truthy(value, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on", "enabled")


def _to_int(value, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# pfctl parsing (SSH path — the authoritative live ruleset)
# ---------------------------------------------------------------------------

_PFCTL_RULE_RE = re.compile(
    r"^(pass|block|match)\s+(in|out)?\s*(?:quick\s+)?"
    r"(?:on\s+(\S+))?\s*(?:inet6?|inet)?\s*"
    r"(?:proto\s+(\S+))?\s*"
    r"from\s+(\S+(?:\s+port\s+\S+)?)\s+to\s+(\S+(?:\s+port\s+\S+)?)",
    re.IGNORECASE)
_PFCTL_EVAL_RE = re.compile(r"\[ Evaluations:\s*(\d+).*?Packets:\s*(\d+)", re.DOTALL)
_PFCTL_LABEL_RE = re.compile(r'label\s+"([^"]+)"')


def parse_pfctl_rules(text: str) -> list[dict]:
    """Parse `pfctl -sr` output -> firewall_rules shapes. Lines that
    do not match are kept as raw text in the description (never
    silently dropped from the count)."""
    rules: list[dict] = []
    for i, line in enumerate((text or "").splitlines()):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _PFCTL_RULE_RE.match(line)
        label = _PFCTL_LABEL_RE.search(line)
        if not m:
            rules.append({"rule_uuid": f"pfctl-{i}", "order_index": i,
                          "source": "any", "destination": "any", "service": "",
                          "port": "", "protocol": "any", "action": "allow",
                          "enabled": True, "log": "log" in line.lower(),
                          "hit_count": None, "last_hit_at": None,
                          "description": line[:500], "vendor": VENDOR,
                          "interface": "", "raw": line[:500]})
            continue
        action_word, _direction, iface, proto, src, dst = m.groups()
        src_port = _port_of(src)
        dst_port = _port_of(dst)
        rules.append({
            "rule_uuid": f"pfctl-{i}", "order_index": i,
            "source": _addr_of(src), "destination": _addr_of(dst),
            "service": dst_port, "port": dst_port,
            "protocol": (proto or "any").lower(),
            "action": {"pass": "allow", "block": "deny", "match": "allow"}.get(
                action_word.lower(), "allow"),
            "enabled": True, "log": "log" in line.lower(),
            "hit_count": None, "last_hit_at": None,
            "description": label.group(1) if label else "",
            "vendor": VENDOR, "interface": iface or "",
            "source_port": src_port, "raw": line[:500]})
    return rules


def parse_pfctl_rule_counts(text: str) -> dict[int, int]:
    """Parse `pfctl -vvsr` evaluations per rule index -> {index: hits}.
    -vvsr prints one rule per block: the rule line, then an indented
    '[ Evaluations: N Packets: ... ]' line. Counts are cumulative
    since the ruleset was loaded (not a 30-day window — see
    analyse_rules)."""
    counts: dict[int, int] = {}
    idx = -1
    for line in (text or "").splitlines():
        if re.match(r"^(pass|block|match)\s", line):
            idx += 1
        m = _PFCTL_EVAL_RE.search(line)
        if m and idx >= 0:
            counts[idx] = int(m.group(1))
    return counts


def _addr_of(token: str) -> str:
    return re.sub(r"\s+port\s+\S+", "", token or "").strip() or "any"


def _port_of(token: str) -> str:
    m = re.search(r"port\s+(\S+)", token or "")
    return m.group(1) if m else ""


def parse_pfctl_nat(text: str) -> list[dict]:
    """Parse `pfctl -sn` output -> firewall_nat shapes."""
    out: list[dict] = []
    for i, line in enumerate((text or "").splitlines()):
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^(nat|rdr|binat)\s+on\s+(\S+).*?from\s+(\S+)\s+to\s+(\S+)\s*->\s*(\S+)", line, re.IGNORECASE)
        if not m:
            continue
        kind_word, iface, src, dst, translated = m.groups()
        kind = {"nat": "snat", "rdr": "port-forward", "binat": "1:1"}.get(kind_word.lower(), "snat")
        port_m = re.search(r"port\s+(\S+)", line)
        out.append({"nat_id": f"pfctl-nat-{i}", "kind": kind,
                    "source": src, "destination": dst,
                    "translated": translated, "port": port_m.group(1) if port_m else "",
                    "enabled": True, "interface": iface})
    return out


# ---------------------------------------------------------------------------
# Analysis (§2.8) — flags, not just a dump
# ---------------------------------------------------------------------------

def _is_any(value: str) -> bool:
    return str(value or "").strip().lower() in ("any", "0.0.0.0/0", "any/any", "")


def _ports_of(rule: dict) -> set[int] | None:
    """Port set for a rule, or None for 'any port'."""
    raw = str(rule.get("port") or rule.get("service") or "").strip()
    if not raw or raw.lower() == "any":
        return None
    ports: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if "-" in part:
            try:
                a, b = part.split("-", 1)
                ports.update(range(int(a), int(b) + 1))
            except ValueError:
                continue
        elif part.isdigit():
            ports.add(int(part))
    return ports or None


def _net_covers(outer: str, inner: str) -> bool:
    """True when `outer` (any/CIDR/IP) covers `inner`."""
    import ipaddress
    if _is_any(outer):
        return True
    if _is_any(inner):
        return False
    try:
        o = ipaddress.ip_network(outer if "/" in outer else f"{outer}/32", strict=False)
        i = ipaddress.ip_network(inner if "/" in inner else f"{inner}/32", strict=False)
        return i.subnet_of(o)
    except ValueError:
        return outer.lower() == inner.lower()


def _rule_covers(earlier: dict, later: dict) -> bool:
    """True when `earlier` matches a superset of `later`'s traffic
    (same protocol, covering src/dst, covering ports)."""
    if str(earlier.get("protocol") or "any").lower() not in ("any", str(later.get("protocol") or "any").lower()):
        return False
    if not _net_covers(str(earlier.get("source") or "any"), str(later.get("source") or "any")):
        return False
    if not _net_covers(str(earlier.get("destination") or "any"), str(later.get("destination") or "any")):
        return False
    ep, lp = _ports_of(earlier), _ports_of(later)
    if ep is None:
        return True
    if lp is None:
        return False
    return lp <= ep


def analyse_rules(rules: list[dict], unused_days: int = 30,
                  wan_interfaces: tuple[str, ...] = ("wan",)) -> list[dict]:
    """Flag permissive / shadowed / duplicate / unused / logging-off
    rules. Returns finding dicts (template_id, severity, host filled
    in by the caller)."""
    findings: list[dict] = []
    ordered = sorted(rules, key=lambda r: r.get("order_index", 0))
    for i, rule in enumerate(ordered):
        if rule.get("is_automatic"):
            continue  # OPNsense's own anti-lockout / default-deny rules
        host_note = f"rule {rule.get('rule_uuid')} ({rule.get('description') or 'no description'})"
        if (rule.get("action") == "allow" and _is_any(str(rule.get("source")))
                and _is_any(str(rule.get("destination")))):
            findings.append(_finding("firewall-any-any-rule", "high",
                                     "Firewall rule allows any source to any destination",
                                     f"{host_note} allows any source to any destination — "
                                     "any host that can reach the firewall can reach anything behind it."))
        ports = _ports_of(rule)
        mgmt = sorted((ports or set()) & MANAGEMENT_PORTS)
        iface = str(rule.get("interface") or "").lower()
        if (rule.get("action") == "allow" and mgmt
                and (_is_any(str(rule.get("source"))) or iface in wan_interfaces)):
            findings.append(_finding("firewall-wan-management", "high",
                                     "Management port reachable from WAN",
                                     f"{host_note} allows {', '.join(MGMT_PORT_NAMES[p] for p in mgmt)} "
                                     "from WAN/any — the firewall admin interface is exposed to the internet."))
        if rule.get("enabled") is False:
            continue  # disabled rules cannot shadow, but are still listed
        for earlier in ordered[:i]:
            if earlier.get("enabled") is False or earlier.get("is_automatic"):
                continue
            if (earlier.get("source") == rule.get("source")
                    and earlier.get("destination") == rule.get("destination")
                    and _ports_of(earlier) == _ports_of(rule)
                    and str(earlier.get("protocol") or "").lower() == str(rule.get("protocol") or "").lower()
                    and earlier.get("action") == rule.get("action")):
                findings.append(_finding("firewall-shadowed-rule", "medium",
                                         "Firewall rule is a duplicate of an earlier rule",
                                         f"{host_note} is identical to an earlier rule and can never match."))
                break
            if _rule_covers(earlier, rule):
                findings.append(_finding("firewall-shadowed-rule", "medium",
                                         "Firewall rule is shadowed by an earlier rule",
                                         f"{host_note} is shadowed by an earlier, broader rule "
                                         "and can never match traffic."))
                break
        if rule.get("hit_count") == 0:
            findings.append(_finding("firewall-unused-rule", "low",
                                     "Firewall rule has had 0 hits",
                                     f"{host_note} has had 0 evaluations since the "
                                     "ruleset was loaded — it may be dead config. "
                                     "(pfctl counters are cumulative since load, "
                                     "not a 30-day window.)"))
        if rule.get("log") is False:
            findings.append(_finding("firewall-logging-off", "low",
                                     "Firewall rule has logging off",
                                     f"{host_note} has logging off — traffic it allows "
                                     "leaves no audit trail."))
    return findings


def _finding(template_id: str, severity: str, name: str, description: str) -> dict:
    return {"template_id": template_id, "severity": severity, "name": name,
            "description": description, "module": "firewall"}


def analyse_nat(nats: list[dict], rules: list[dict]) -> list[dict]:
    """NAT with no matching firewall rule -> firewall-nat-no-rule."""
    findings: list[dict] = []
    for nat in nats:
        port = str(nat.get("port") or "")
        dest = str(nat.get("translated") or nat.get("destination") or "")
        matched = False
        for rule in rules:
            if rule.get("action") != "allow":
                continue
            rule_ports = _ports_of(rule)
            if port and rule_ports is not None and port.isdigit() and int(port) not in rule_ports:
                continue
            if _net_covers(str(rule.get("destination") or "any"), dest):
                matched = True
                break
        if not matched:
            findings.append(_finding(
                "firewall-nat-no-rule", "medium",
                "NAT rule has no matching firewall rule",
                f"NAT {nat.get('nat_id')} ({nat.get('kind')}) forwards to {dest}"
                + (f" port {port}" if port else "")
                + " but no firewall rule allows that traffic — the forward is dead."))
    return findings


def analyse_vpn(tunnels: list[dict]) -> list[dict]:
    """VPN tunnel down -> firewall-vpn-down (high)."""
    findings: list[dict] = []
    for tun in tunnels:
        if str(tun.get("status") or "").lower() == "down":
            findings.append(_finding(
                "firewall-vpn-down", "high", "VPN tunnel is down",
                f"VPN tunnel {tun.get('tunnel_id') or tun.get('peer')} "
                f"({tun.get('kind')}) is down."))
    return findings


# ---------------------------------------------------------------------------
# SSH collection (allow-listed read-only commands, every command logged)
# ---------------------------------------------------------------------------

def ssh_run_commands(host: str, username: str, password: str | None,
                     key_path: str | None, commands: list[str],
                     timeout: int = 15) -> dict[str, str]:
    """Run allow-listed read-only commands over SSH. Returns
    {command: stdout}. A command not on the allow-list raises
    ValueError BEFORE anything is sent. Every command is logged
    (command string only — never a credential)."""
    for cmd in commands:
        if cmd not in SSH_ALLOW_LIST:
            raise ValueError(f"SSH command not on the read-only allow-list: {cmd!r}")
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs: dict = {"hostname": host, "username": username, "timeout": timeout,
                    "allow_agent": False, "look_for_keys": False}
    if key_path:
        kwargs["key_filename"] = key_path
    elif password:
        kwargs["password"] = password
    else:
        raise ValueError("no SSH password or key supplied for the firewall")
    outputs: dict[str, str] = {}
    try:
        client.connect(**kwargs)
        for cmd in commands:
            logger.info("firewall SSH %s: running read-only command %r", host, cmd)
            _stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
            out = stdout.read().decode("utf-8", "replace")
            err = stderr.read().decode("utf-8", "replace")
            if stdout.channel.recv_exit_status() != 0 and not out:
                outputs[cmd] = ""
                logger.warning("firewall SSH %s: %r failed: %s", host, cmd, err[:200])
            else:
                outputs[cmd] = out
    finally:
        client.close()
    return outputs


def _store_firewall_tables(db, device_ip: str, rules: list[dict],
                           nats: list[dict], objects: list[dict],
                           vpns: list[dict], notes: list[str],
                           vendor: str = VENDOR) -> None:
    """Upsert firewall_rules / firewall_nat / firewall_objects /
    firewall_vpn (migration 0038, coordinator). Missing models ->
    note + run results only, never invented."""
    try:
        from backend.app.models import (Device, FirewallNat, FirewallObject,
                                        FirewallRule, FirewallVpn)
    except (ImportError, AttributeError):
        notes.append("firewall_rules / firewall_nat / firewall_vpn models "
                     "not present yet (migration 0038 pending) — firewall "
                     "rows kept in run results only")
        return
    device = db.query(Device).filter(Device.ip == device_ip).first()
    if device is None:
        return
    now = datetime.utcnow()
    for rule in rules:
        existing = db.query(FirewallRule).filter(
            FirewallRule.device_id == device.id,
            FirewallRule.rule_uuid == str(rule.get("rule_uuid"))).first()
        values = {"order_index": rule.get("order_index", 0),
                  "source": str(rule.get("source") or ""),
                  "destination": str(rule.get("destination") or ""),
                  "service": str(rule.get("service") or ""),
                  "port": str(rule.get("port") or ""),
                  "protocol": str(rule.get("protocol") or ""),
                  "action": str(rule.get("action") or "allow"),
                  "enabled": bool(rule.get("enabled", True)),
                  "log": bool(rule.get("log", False)),
                  "hit_count": rule.get("hit_count"),
                  "description": str(rule.get("description") or ""),
                  "vendor": vendor, "last_seen_at": now}
        if existing:
            for k, v in values.items():
                setattr(existing, k, v)
        else:
            db.add(FirewallRule(device_id=device.id,
                                rule_uuid=str(rule.get("rule_uuid")), **values))
    for nat in nats:
        existing = db.query(FirewallNat).filter(
            FirewallNat.device_id == device.id,
            FirewallNat.nat_id == str(nat.get("nat_id"))).first()
        values = {"kind": str(nat.get("kind") or "snat"),
                  "source": str(nat.get("source") or ""),
                  "destination": str(nat.get("destination") or ""),
                  "translated": str(nat.get("translated") or ""),
                  "port": str(nat.get("port") or ""),
                  "enabled": bool(nat.get("enabled", True)), "last_seen_at": now}
        if existing:
            for k, v in values.items():
                setattr(existing, k, v)
        else:
            db.add(FirewallNat(device_id=device.id,
                               nat_id=str(nat.get("nat_id")), **values))
    for obj in objects:
        existing = db.query(FirewallObject).filter(
            FirewallObject.device_id == device.id,
            FirewallObject.name == str(obj.get("name"))).first()
        if existing:
            existing.members = obj.get("members") or []
            existing.last_seen_at = now
        else:
            db.add(FirewallObject(device_id=device.id,
                                  kind=str(obj.get("kind") or "alias"),
                                  name=str(obj.get("name")),
                                  members=obj.get("members") or [],
                                  last_seen_at=now))
    for tun in vpns:
        existing = db.query(FirewallVpn).filter(
            FirewallVpn.device_id == device.id,
            FirewallVpn.tunnel_id == str(tun.get("tunnel_id"))).first()
        values = {"kind": str(tun.get("kind") or "ipsec"),
                  "peer": str(tun.get("peer") or ""),
                  "status": str(tun.get("status") or "down"),
                  "uptime_seconds": tun.get("uptime_seconds"),
                  "bytes_in": tun.get("bytes_in"), "bytes_out": tun.get("bytes_out"),
                  "last_seen_at": now}
        if existing:
            for k, v in values.items():
                setattr(existing, k, v)
        else:
            db.add(FirewallVpn(device_id=device.id,
                               tunnel_id=str(tun.get("tunnel_id")), **values))
    db.commit()



# ---------------------------------------------------------------------------
# Multi-vendor dispatch (1.31.0)
# ---------------------------------------------------------------------------

def _vendor_ssh_runner(allow_list):
    """paramiko runner restricted to a vendor's read-only allow-list.
    Signature matches the vendor modules' ssh_runner seam."""
    def _run(host, username, password, commands, timeout=15):
        for cmd in commands:
            if cmd not in allow_list:
                raise ValueError(
                    f"SSH command not on the read-only allow-list: {cmd!r}")
        if not username or not password:
            raise ValueError("no SSH username/password supplied for the firewall")
        import paramiko
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        outputs: dict[str, str] = {}
        try:
            client.connect(hostname=host, username=username,
                           password=password, timeout=timeout,
                           allow_agent=False, look_for_keys=False)
            for cmd in commands:
                logger.info("firewall SSH %s: running read-only command %r",
                            host, cmd)
                _stdin, stdout, _stderr = client.exec_command(
                    cmd, timeout=timeout)
                outputs[cmd] = stdout.read().decode("utf-8", "replace")
        finally:
            client.close()
        return outputs
    return _run


def _run_vendor_run(db, run, result_model, options, host, secrets,
                    timeout, unused_days, methods, vendor_pick):
    """Collect one non-OPNsense vendor. Fingerprint-first: a signal
    naming a different vendor refuses collection; with no pre-signal
    the vendor's authenticated API/SSH evidence is the fingerprint,
    and rows are discarded if that evidence never arrives."""
    from scanner.firewall_vendors import VENDORS, fingerprint_vendor, load_vendor_module
    label = VENDORS[vendor_pick]["label"]
    notes: list[str] = []
    cred_name = str(options.get("credential_name") or "")
    fw = (secrets or {}).get("firewall") if isinstance(
        (secrets or {}).get("firewall"), dict) else {}
    secret_values = [str(fw.get("secret") or ""),
                     str((secrets or {}).get("ssh_password") or "")]
    communities = [str(c) for c in ((secrets or {}).get("communities") or [])
                   if str(c).strip()]
    secret_values.extend(communities)

    # Pre-signals: SNMP sysDescr + HTTP title (cloud/manager vendors
    # fingerprint by authenticated API instead — see below).
    sysdescr = None
    for community in communities:
        try:
            vals = snmp_get(host, [OID_SYSNAME, "1.3.6.1.2.1.1.1.0"],
                            {"version": "v2c", "community": community},
                            timeout=timeout)
            sysdescr = vals.get("1.3.6.1.2.1.1.1.0")
            break
        except Exception:  # noqa: BLE001 — next method
            continue
    ids = dict(fw.get("identifiers") or {})
    base_url = str(fw.get("base_url") or ids.get("base_url") or "")
    http_title = fetch_http_title(base_url, timeout=timeout) if base_url else None
    signalled = fingerprint_vendor(sysdescr=sysdescr, http_title=http_title)
    if signalled and signalled != vendor_pick:
        notes.append(
            f"Fingerprint says {VENDORS[signalled]['label']}, pick was "
            f"{label} — check the vendor pick. No rules/NAT/VPN were "
            "collected under a disputed fingerprint.")
        run.options = {**options, "notes": notes[:50], "vendor": "unknown",
                       "vendor_pick": vendor_pick}
        db.commit()
        record_engine_version(db, "firewall", FIREWALL_VERSION,
                              f"fingerprint mismatch for {vendor_pick}",
                              status="current")
        return finish_run(db, run, counts={"hosts": 0, "results": 0})

    module = load_vendor_module(vendor_pick)
    cred = {"username": str(fw.get("username") or ids.get("username") or ""),
            "secret": str(fw.get("secret") or ""),
            "identifiers": ids, "base_url": base_url}
    ssh_user = str((secrets or {}).get("ssh_username") or cred["username"])
    ssh_pass = str((secrets or {}).get("ssh_password") or cred["secret"])
    # Vendor modules that collect over SSH use cred username/secret
    # through the seam; pass the SSH login explicitly when distinct.
    if ssh_user and ssh_pass and (ssh_user != cred["username"]
                                  or ssh_pass != cred["secret"]):
        # A-modules read identifiers ssh_username/ssh_password for
        # their SSH fallback; SSH-primary modules (srx/pfsense) use
        # cred username/secret, so override those directly.
        cred = {**cred, "ssh_username": ssh_user, "ssh_password": ssh_pass,
                "identifiers": {**ids, "ssh_username": ssh_user,
                                "ssh_password": ssh_pass}}
        if vendor_pick in ("srx", "pfsense"):
            cred = {**cred, "username": ssh_user, "secret": ssh_pass}
    collected = module.collect(
        cred, host, timeout=timeout,
        ssh_runner=_vendor_ssh_runner(tuple(getattr(module, "SSH_ALLOW_LIST", ()))))
    notes.extend(str(n) for n in (collected.get("notes") or []))
    evidence = str(collected.get("evidence") or "")
    authenticated = bool(collected.get("authenticated"))
    if signalled == vendor_pick:
        notes.append(f"Fingerprinted as {label}: "
                     f"{'SNMP sysDescr' if sysdescr else 'HTTP title'}")
    elif evidence or authenticated:
        notes.append(f"Fingerprinted as {label}: "
                     f"{evidence or 'authenticated vendor API call succeeded'}")
    else:
        notes.append(
            f"Not fingerprinted as {label} (no SNMP sysDescr, HTTP "
            "title or authenticated vendor API/SSH evidence said so) "
            "— no rules/NAT/VPN were collected. Check the vendor "
            "pick and the read-only credential"
            + (f" '{cred_name}'" if cred_name else "") + ".")
        run.options = {**options, "notes": notes[:50], "vendor": "unknown",
                       "vendor_pick": vendor_pick}
        db.commit()
        record_engine_version(db, "firewall", FIREWALL_VERSION,
                              f"not fingerprinted as {vendor_pick}",
                              status="current")
        return finish_run(db, run, counts={"hosts": 0, "results": 0})

    rules = list(collected.get("rules") or [])
    nats = list(collected.get("nats") or [])
    objects = list(collected.get("objects") or [])
    vpns = list(collected.get("vpns") or [])
    for rule in rules:
        rule["vendor"] = vendor_pick
    if rules and all(r.get("hit_count") is None for r in rules):
        notes.append("Unused-rule check not collected — this vendor "
                     "collection reported no rule hit counts.")
    rows: list[dict] = []
    for kind, items, key in (("rule", rules, "rule_uuid"),
                             ("nat", nats, "nat_id"),
                             ("object", objects, "name"),
                             ("vpn", vpns, "tunnel_id"),
                             ("zone", list(collected.get("zones") or []), "name"),
                             ("interface", list(collected.get("interfaces") or []), "name"),
                             ("ha", list(collected.get("ha") or []), "name")):
        for item in items:
            extra = scrub_secrets({**dict(item), "vendor": vendor_pick})
            rows.append({"kind": kind,
                         "value": str(item.get(key) or item.get("name") or kind),
                         "source": "firewall", "extra": extra})
    findings: list[dict] = []
    findings.extend(analyse_rules(rules, unused_days=unused_days))
    findings.extend(analyse_nat(nats, rules))
    findings.extend(analyse_vpn(vpns))
    for f in findings:
        f["host"] = host
        f["source"] = ("firewall-nat" if "nat" in f["template_id"]
                       else "firewall-vpn" if "vpn" in f["template_id"]
                       else "firewall-rules")
        f["matched_at"] = host
        f["plain_summary"] = f["description"]
        f["remediation"] = (f"Review this in the {label} UI — MosNIC "
                            "never changes firewall rules.")
    _store_firewall_tables(db, host, rules, nats, objects, vpns, notes,
                           vendor=vendor_pick)
    stored = store_results(db, run, rows, result_model)
    for f in findings:
        store_findings_for_engine(db, [f], f.pop("source"),
                                  engine_run_id=run.id)
    run.options = {**options, "notes": [redact_secrets(n, secret_values)
                                        for n in notes[:50]],
                   "vendor": vendor_pick, "vendor_pick": vendor_pick}
    db.commit()
    record_engine_version(db, "firewall", FIREWALL_VERSION,
                          f"{vendor_pick}: {len(rules)} rule(s), "
                          f"{len(nats)} NAT, {len(vpns)} VPN",
                          status="current")
    return finish_run(db, run, counts={"hosts": 1, "results": stored})


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run_firewall_run(run_id: str, *, db_factory=None,
                     secrets: dict | None = None) -> dict:
    """Run one firewall discovery against a host. Fingerprint first;
    a device that is not OPNsense completes with 0 results and a
    plain note (never a guess, never faked).
    Read-only throughout: no rule is pushed, edited, deleted or
    reordered by any code path here."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("firewall")
    result_model = engine_result_model("firewall")
    api_secret = ""
    ssh_password = ""
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        timeout = int(options.get("timeout_seconds", "10"))
        unused_days = int(options.get("unused_days",
                                      engine_setting(db, "firewall_unused_days", "30") or 30))
        methods = [m.strip().lower() for m in str(options.get(
            "collection", engine_setting(db, "firewall_collection", "api,snmp,ssh")
            or "api,snmp,ssh")).split(",") if m.strip()]
        host = str(run.target or "").strip()
        if not host:
            raise ValueError("no firewall host — give the firewall IP/hostname")
        # 1.31.0: vendor pick (run form / per-device / global —
        # resolved by the factory into options.vendor).
        vendor_pick = str(options.get("vendor")
                          or engine_setting(db, "firewall_vendor", "opnsense")
                          or "opnsense").strip().lower()
        if vendor_pick != "opnsense":
            return _run_vendor_run(db, run, result_model, options, host,
                                   secrets, timeout, unused_days, methods,
                                   vendor_pick)
        notes: list[str] = []
        rows: list[dict] = []
        findings: list[dict] = []
        rules: list[dict] = []
        nats: list[dict] = []
        objects: list[dict] = []
        vpns: list[dict] = []
        vendor = "unknown"
        secret_values: list[str] = []
        # 1.28.1: the vault row NAME the factory stashed on the run
        # options (never the value) — a login failure names the row
        # so the user knows which credential to fix.
        cred_name = str(options.get("credential_name") or "")

        def _record_api_login_failure() -> None:
            """One plain note when any API call failed on auth: the
            credential row name, never the value. Called before the
            notes are stored, on both the early return and the
            normal completion."""
            if cred_name and any("authentication failed" in n for n in notes):
                notes.append(
                    f"OPNsense API login failed with credential "
                    f"'{cred_name}' — the key id or secret is wrong, "
                    f"or the key has no API role.")
        fw = (secrets or {}).get("firewall_api") if isinstance((secrets or {}).get("firewall_api"), dict) else (secrets or {})
        api_key = str(fw.get("api_key") or "")
        api_secret = str(fw.get("api_secret") or "")
        base_url = str(fw.get("base_url") or options.get("base_url")
                       or f"https://{host}")
        ssh_user = str((secrets or {}).get("ssh_username") or options.get("ssh_username") or "")
        ssh_password = str((secrets or {}).get("ssh_password") or "")
        ssh_key = str((secrets or {}).get("ssh_key_path") or options.get("ssh_key_path") or "")
        secret_values.extend([api_secret, ssh_password])
        snmp_creds: list[dict] = []
        if isinstance((secrets or {}).get("snmp_v3"), list):
            for c in (secrets or {})["snmp_v3"]:
                if isinstance(c, dict) and c.get("username"):
                    snmp_creds.append({"version": "v3", **{k: c.get(k) for k in
                                      ("username", "auth_protocol", "auth_password",
                                       "priv_protocol", "priv_password", "security_level")}})
        if isinstance((secrets or {}).get("communities"), list):
            for c in (secrets or {})["communities"]:
                if str(c).strip():
                    snmp_creds.append({"version": "v2c", "community": str(c)})
        secret_values.extend(collect_secrets_from_creds(snmp_creds))

        # --- Fingerprint first (SNMP sysDescr, then API, then HTTP) ---
        sysdescr = None
        for cred in snmp_creds:
            try:
                vals = snmp_get(host, [OID_SYSNAME, "1.3.6.1.2.1.1.1.0"], cred, timeout=timeout)
                sysdescr = vals.get("1.3.6.1.2.1.1.1.0")
                break
            except Exception:  # noqa: BLE001 — next credential / method
                continue
        api = OpnsenseApi(base_url, api_key, api_secret, timeout=timeout) if api_key else None
        api_product = None
        api_authenticated = False
        if api is not None:
            status_data, status_err = api.call("system_status")
            if isinstance(status_data, dict):
                api_product = str(status_data.get("product_name") or status_data.get("product") or "")
                api_authenticated = True
            elif status_err:
                notes.append(f"OPNsense API: {status_err}")
        # 1.28.3: the HTTP title was never fetched here even though the
        # bail-out note claimed it was checked — fetch it from the
        # credential's base_url (the UI title is "Login | OPNsense").
        http_title = fetch_http_title(base_url, timeout=timeout) if base_url else None
        is_fw, evidence = looks_like_opnsense(
            sysdescr=sysdescr, http_title=http_title,
            api_product=api_product, api_authenticated=api_authenticated)
        if not is_fw:
            from scanner.firewall_vendors import VENDORS as _VENDORS
            from scanner.firewall_vendors import fingerprint_vendor as _fp
            _signalled = _fp(sysdescr=sysdescr, http_title=http_title)
            if _signalled and _signalled != "opnsense":
                notes.append(
                    f"Fingerprint says {_VENDORS[_signalled]['label']}, pick "
                    "was OPNsense — check the vendor pick. No rules/NAT/VPN "
                    "were collected under a disputed fingerprint.")
            else:
                notes.append("Not fingerprinted as OPNsense (no SNMP sysDescr, API "
                             "product, authenticated API call or HTTP title said "
                             "OPNsense) — no rules/NAT/VPN were collected. Check "
                             "the vendor pick and the read-only credential.")
            _record_api_login_failure()
            run.options = {**options, "notes": notes[:50], "vendor": "unknown"}
            db.commit()
            record_engine_version(db, "firewall", FIREWALL_VERSION,
                                  "not fingerprinted as OPNsense", status="current")
            return finish_run(db, run, counts={"hosts": 0, "results": 0})
        vendor = VENDOR
        notes.append(f"Fingerprinted as OPNsense: {evidence}")

        # --- 1. API (read-only) ---
        if "api" in methods and api is not None:
            rules_data, err = api.call("filter_search")
            if err:
                notes.append(f"API filter rules: {err}")
            else:
                rules = parse_api_rules(rules_data)
                notes.append("API filter rules are the AUTOMATION ruleset "
                             "(Firewall -> Automation), not the per-interface "
                             "legacy ruleset — pfctl -sr (SSH) is the full live ruleset.")
            dnat_data, err = api.call("dnat_search")
            if err:
                notes.append(f"API DNAT: {err}")
            elif isinstance(dnat_data, dict):
                for i, r in enumerate(dnat_data.get("rows") or []):
                    if isinstance(r, dict):
                        nats.append({"nat_id": str(r.get("uuid") or f"dnat-{i}"),
                                     "kind": "port-forward",
                                     "source": str(r.get("source") or "any"),
                                     "destination": str(r.get("destination") or ""),
                                     "translated": str(r.get("target") or ""),
                                     "port": str(r.get("local-port") or r.get("local_port") or ""),
                                     "enabled": not _truthy(r.get("disabled"), default=False)})
            alias_data, err = api.call("alias_search")
            if err:
                notes.append(f"API aliases: {err}")
            elif isinstance(alias_data, dict):
                for r in alias_data.get("rows") or []:
                    if isinstance(r, dict):
                        objects.append({"kind": "alias", "name": str(r.get("name") or ""),
                                        "members": r.get("content") or []})
            for vpn_name in ("wireguard", "openvpn", "ipsec"):
                vpn_data, err = api.call(vpn_name)
                if isinstance(vpn_data, dict):
                    for i, r in enumerate(vpn_data.get("rows") or []):
                        if isinstance(r, dict):
                            vpns.append({"tunnel_id": str(r.get("uuid") or f"{vpn_name}-{i}"),
                                         "kind": vpn_name if vpn_name != "ipsec" else "ipsec",
                                         "peer": str(r.get("peer") or r.get("name") or ""),
                                         "status": "up" if _truthy(r.get("enabled")) else "down"})
        elif "api" in methods:
            notes.append("API: no firewall API credential supplied — API collection skipped")

        # --- 2. SNMP (interfaces/routes/ARP — the fallback picture) ---
        if "snmp" in methods and snmp_creds:
            for cred in snmp_creds:
                try:
                    walked = snmp_walk(host, "1.3.6.1.2.1.2.2", cred, timeout=timeout)
                    if walked:
                        from scanner.snmp_deep import OID_IF_ENTRY, group_walked_rows
                        if_count = len(group_walked_rows(walked, OID_IF_ENTRY))
                        rows.append({"kind": "interface", "value": host, "source": "snmp",
                                     "extra": {"vendor": VENDOR, "collection_method": "snmp",
                                               "interfaces_seen": if_count}})
                        break
                except Exception:  # noqa: BLE001 — next credential
                    continue

        # --- 3. SSH (read-only; the authoritative live ruleset) ---
        if "ssh" in methods and (ssh_user and (ssh_password or ssh_key)):
            try:
                outputs = ssh_run_commands(
                    host, ssh_user, ssh_password or None, ssh_key or None,
                    ["pfctl -sr", "pfctl -sn", "pfctl -vvsr", "opnsense-version"],
                    timeout=timeout)
                ssh_rules = parse_pfctl_rules(outputs.get("pfctl -sr", ""))
                counts = parse_pfctl_rule_counts(outputs.get("pfctl -vvsr", ""))
                for rule in ssh_rules:
                    idx = rule.get("order_index", 0)
                    if idx in counts:
                        rule["hit_count"] = counts[idx]
                if ssh_rules:
                    rules = ssh_rules  # live ruleset wins over the automation API rows
                ssh_nats = parse_pfctl_nat(outputs.get("pfctl -sn", ""))
                if ssh_nats:
                    nats = ssh_nats
                version = (outputs.get("opnsense-version", "") or "").strip().splitlines()
                if version:
                    notes.append(f"OPNsense version (SSH): {version[0][:200]}")
            except Exception as exc:  # noqa: BLE001 — SSH fallback failure is a note
                notes.append(f"SSH collection failed: {redact_secrets(str(exc), secret_values)}")
        elif "ssh" in methods:
            notes.append("SSH: no SSH credential supplied — SSH collection skipped")

        for rule in rules:
            extra = dict(rule)
            extra["vendor"] = VENDOR
            extra["collection_method"] = "api" if "api" in methods and api is not None else "ssh"
            rows.append({"kind": "rule", "value": str(rule.get("rule_uuid")),
                         "source": "firewall", "extra": scrub_secrets(extra)})
        for nat in nats:
            extra = dict(nat)
            extra["vendor"] = VENDOR
            rows.append({"kind": "nat", "value": str(nat.get("nat_id")),
                         "source": "firewall", "extra": scrub_secrets(extra)})
        for obj in objects:
            rows.append({"kind": "object", "value": str(obj.get("name")),
                         "source": "firewall",
                         "extra": scrub_secrets({**obj, "vendor": VENDOR})})
        for tun in vpns:
            rows.append({"kind": "vpn", "value": str(tun.get("tunnel_id")),
                         "source": "firewall",
                         "extra": scrub_secrets({**tun, "vendor": VENDOR})})
        findings.extend(analyse_rules(rules, unused_days=unused_days))
        findings.extend(analyse_nat(nats, rules))
        findings.extend(analyse_vpn(vpns))
        for f in findings:
            f["host"] = host
            f["source"] = ("firewall-rules" if f["template_id"].startswith("firewall-")
                           and "nat" not in f["template_id"] and "vpn" not in f["template_id"]
                           else "firewall-nat" if "nat" in f["template_id"]
                           else "firewall-vpn")
            f["matched_at"] = host
            f["plain_summary"] = f["description"]
            f["remediation"] = ("Review this rule in the firewall UI — MosNIC "
                                "never changes firewall rules.")
        _store_firewall_tables(db, host, rules, nats, objects, vpns, notes)
        stored = store_results(db, run, rows, result_model)
        if findings:
            for f in findings:
                store_findings_for_engine(db, [f], f.pop("source"), engine_run_id=run.id)
        _record_api_login_failure()
        run.options = {**options, "notes": notes[:50], "vendor": vendor,
                       "api_fingerprint": secret_fingerprint(api_key) if api_key else None}
        db.commit()
        record_engine_version(db, "firewall", FIREWALL_VERSION,
                              f"{len(rules)} rule(s), {len(nats)} NAT, {len(vpns)} VPN",
                              status="current")
        return finish_run(db, run, counts={"hosts": 1, "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "firewall", FIREWALL_VERSION, "firewall run",
                              status="failed", error=str(e)[:500])
        return fail_run(db, run, redact_secrets(str(e), [api_secret, ssh_password]))
    finally:
        db.close()
