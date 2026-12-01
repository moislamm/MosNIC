"""WHOIS IP + DNS info (MosNIC 1.17.9, whois-dns-info-brief.md).

One service module behind GET /api/v1/intel/whois and /intel/dns.

* WHOIS is RDAP (RFC 9082/9083) — HTTPS + JSON, keyless, no sign-up.
  Discovery uses the IANA bootstrap registries (RFC 7484/9224):
  data.iana.org/rdap/{dns,ipv4,ipv6}.json. The client picks the longest
  matching prefix / TLD entry and queries that server, following
  redirects (max 5). No aggregator intermediary (no rdap.org), no new
  dependency (httpx 0.28.1 is already installed), no `whois` binary.
* Fallback, domains only: classic WHOIS over TCP/43, used only when
  RDAP fails for a domain whose registry has no RDAP server (some
  ccTLDs). Raw socket, 5 s timeout, small regex set. Labelled in the
  response so the panel can say so. IPs never fall back (all five RIRs
  serve RDAP) — an IP whose RDAP fails returns `unavailable`.
* ASN comes from Team Cymru DNS TXT (no key): <reversed>.origin.asn.
  cymru.com (IPv4) / origin6 (IPv6). Best-effort — on failure the asn
  field is null and the panel shows "ASN unavailable".
* DNS extends scope.py's UDP client (lookup_dns_records): one query
  per type, 2 s each, in parallel (max 4 workers). Server is the
  configured dns_server setting, else the system nameservers — never a
  hard-coded public resolver. AXFR is never attempted.
* Cache: a plain JSON file in REPORTS_DIR (intel_cache.json), next to
  cvss_cache.json — atomic writes, no migration. WHOIS 7 days, DNS
  1 hour, bootstrap 24 hours, failures 1 hour.
* Privacy: a looked-up target is NEVER written to a log line or an
  audit description (the exposure.py rule). Cache keys are file
  contents, not logs. Private / CGNAT / blocked IPs are refused with
  HTTP 400 and are never sent to any external service.
* Upstream failure is never a 500: the envelope returns status
  "unavailable" with the exact §3.5 wording and the panel shows it.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import httpx

from ..config import get_settings
from . import scope as scope_mod
from .scope import DNSConfig, _HOSTNAME_RE, classify_ip, lookup_dns_records

settings = get_settings()

RDAP_TIMEOUT_SECONDS = 5.0
WHOIS43_TIMEOUT_SECONDS = 5.0
TOTAL_BUDGET_SECONDS = 15.0
MAX_REDIRECTS = 5
MAX_COVERING_NETWORKS = 4
MAX_WORKERS = 4

WHOIS_TTL_SECONDS = 7 * 24 * 3600
DNS_TTL_SECONDS = 3600
BOOTSTRAP_TTL_SECONDS = 24 * 3600
FAILURE_TTL_SECONDS = 3600

IANA_BOOTSTRAP_BASE = "https://data.iana.org/rdap"
USER_AGENT = "MosNIC/1.0 (whois-lookup)"

# Exact user-visible wording (brief §3.5, en-GB, plain language).
MSG_PRIVATE = ("{ip} is a {label} address — WHOIS only covers public "
               "addresses, and no registration data exists for private "
               "ranges.")
MSG_UNAVAILABLE = ("Registration data is unavailable right now (the "
                   "registry did not answer). Try again later — nothing "
                   "was recorded.")
MSG_DNS_UNAVAILABLE = ("DNS records are unavailable right now (the DNS "
                       "server did not answer). Try again later — nothing "
                       "was recorded.")
MSG_NXDOMAIN = "{name} does not resolve (NXDOMAIN)."
MSG_LAN_NAME = "Not a public domain — no registration data exists for local names."
MSG_NO_ABUSE = "No abuse contact published."
MSG_REDACTED = "Not disclosed (redacted)."
MSG_RANGE_TOO_WIDE = ("That range spans more than 4 registration blocks — "
                      "narrow it to a CIDR and look each block up separately.")
MSG_ONE_PARAM = "Give exactly one of ip, domain or range."
MSG_FALLBACK_SOURCE = ("WHOIS (port 43) — RDAP is not available for this "
                       "registry.")


# ---------------------------------------------------------------------------
# Cache (JSON in the reports dir — the cvss.py precedent)
# ---------------------------------------------------------------------------

def cache_path() -> str:
    """Cache file location. INTEL_CACHE_PATH overrides it (used by the
    tests so concurrent suite runs do not share one cache file)."""
    override = os.environ.get("INTEL_CACHE_PATH")
    if override:
        return override
    return os.path.join(settings.REPORTS_DIR, "intel_cache.json")


def load_cache() -> dict:
    try:
        with open(cache_path()) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_cache(cache: dict) -> None:
    try:
        os.makedirs(settings.REPORTS_DIR, exist_ok=True)
        tmp = cache_path() + f".tmp-{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(cache, f)
        os.replace(tmp, cache_path())
    except Exception:
        pass  # cache write failure must never fail a lookup


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z")


def _cache_get(cache: dict, key: str, ttl: float, now: float):
    """Fresh cached entry's data, or None. A cached failure is only
    honoured inside FAILURE_TTL_SECONDS."""
    entry = cache.get(key)
    if not isinstance(entry, dict) or not entry.get("fetched_at"):
        return None
    if now - float(entry["fetched_at"]) >= ttl:
        return None
    if entry.get("failed"):
        if now - float(entry["fetched_at"]) < FAILURE_TTL_SECONDS:
            return {"failed": True, "reason": entry.get("reason")}
        return None
    return entry.get("data")


def _cache_put(cache: dict, key: str, data, now: float) -> None:
    cache[key] = {"fetched_at": now, "data": data}
    save_cache(cache)


def _cache_put_failure(cache: dict, key: str, reason: str, now: float) -> None:
    cache[key] = {"fetched_at": now, "failed": True, "reason": reason}
    save_cache(cache)


# ---------------------------------------------------------------------------
# Classification wording (brief §2.4 — the refusal names the class)
# ---------------------------------------------------------------------------

def _blocked_label(ip) -> str:
    """loopback | link-local | multicast | reserved for a blocked IP."""
    try:
        addr = ip if not isinstance(ip, str) else ipaddress.ip_address(ip)
    except ValueError:
        return "reserved"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr.is_multicast:
        return "multicast"
    return "reserved"


def private_refusal(ip: str) -> str:
    """The exact 400 wording for a non-public IP."""
    cls = classify_ip(ip)
    label = {"private": "private", "cgnat": "CGNAT"}.get(cls)
    if label is None:
        label = _blocked_label(ip)
    return MSG_PRIVATE.format(ip=ip, label=label)


# ---------------------------------------------------------------------------
# HTTP (httpx) — one seam so tests can fake every upstream call
# ---------------------------------------------------------------------------

def _http_get_json(url: str, timeout: float = RDAP_TIMEOUT_SECONDS) -> tuple[dict, str]:
    """GET one JSON document. Returns (parsed JSON, final URL after
    redirects). Raises on any failure (caller turns it into
    'unavailable'). Separated out so tests can monkeypatch it."""
    resp = httpx.get(url, timeout=timeout, follow_redirects=True,
                     headers={"User-Agent": USER_AGENT,
                              "Accept": "application/rdap+json, application/json"})
    resp.raise_for_status()
    return resp.json(), str(resp.url)


# ---------------------------------------------------------------------------
# IANA bootstrap (RFC 7484/9224)
# ---------------------------------------------------------------------------

def _bootstrap_kind_for_ip(ip: str) -> str:
    return "ipv6" if ipaddress.ip_address(ip).version == 6 else "ipv4"


def _fetch_bootstrap(kind: str, *, cache: dict, now: float,
                     http_get=None) -> dict | None:
    """The parsed bootstrap file for `kind` (ipv4 / ipv6 / dns):
    fresh cache first, live fetch second, stale cache as a last resort
    when data.iana.org is unreachable. Returns None only when there
    is no copy at all."""
    key = f"rdap_bootstrap:{kind}"
    entry = cache.get(key)
    if (isinstance(entry, dict) and entry.get("fetched_at")
            and entry.get("data")
            and now - float(entry["fetched_at"]) < BOOTSTRAP_TTL_SECONDS):
        return entry["data"]
    get = http_get or _http_get_json
    try:
        data, _url = get(f"{IANA_BOOTSTRAP_BASE}/{kind}.json",
                         timeout=RDAP_TIMEOUT_SECONDS)
        if isinstance(data, dict) and data.get("services"):
            cache[key] = {"fetched_at": now, "data": data}
            save_cache(cache)
            return data
    except Exception:
        pass
    if isinstance(entry, dict) and entry.get("data"):
        return entry["data"]  # stale copy beats no copy
    return None


def _select_rdap_server(bootstrap: dict | None, *, ip: str | None = None,
                        domain: str | None = None) -> str | None:
    """The RDAP base URL for one IP (longest matching prefix) or one
    domain (TLD match, longest label-suffix first). None when the
    bootstrap has no entry — the caller then reports unavailable."""
    if not bootstrap:
        return None
    services = bootstrap.get("services") or []
    if ip is not None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        best: tuple[int, str | None] = (-1, None)
        for entry in services:
            if not isinstance(entry, list) or len(entry) < 2:
                continue
            for cidr in entry[0] or []:
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    continue
                if addr.version == net.version and addr in net:
                    if net.prefixlen > best[0]:
                        urls = entry[1] or []
                        best = (net.prefixlen, urls[0] if urls else None)
        return best[1]
    if domain is not None:
        labels = domain.lower().rstrip(".").split(".")
        best: tuple[int, str | None] = (-1, None)
        for entry in services:
            if not isinstance(entry, list) or len(entry) < 2:
                continue
            for tld in entry[0] or []:
                tld_labels = str(tld).lower().strip(".").split(".")
                n = len(tld_labels)
                if labels[-n:] == tld_labels and n > best[0]:
                    urls = entry[1] or []
                    best = (n, urls[0] if urls else None)
        return best[1]
    return None


# ---------------------------------------------------------------------------
# RDAP response parsing (RFC 9083)
# ---------------------------------------------------------------------------

def _vcard_fields(entity: dict) -> tuple[str | None, str | None]:
    """(fn, email) from an RDAP entity's vCardArray. Returns
    (None, None) when there is no vCard."""
    try:
        vcard = entity.get("vcardArray") or []
        rows = vcard[1] if len(vcard) > 1 else []
        fn = email = None
        for row in rows:
            if not isinstance(row, list) or len(row) < 4:
                continue
            if row[0] == "fn" and fn is None:
                fn = str(row[3])
            elif row[0] == "email" and email is None:
                email = str(row[3])
        return fn, email
    except Exception:
        return None, None


def _entity_is_redacted(entity: dict) -> bool:
    if entity.get("redacted"):
        return True
    fn, _email = _vcard_fields(entity)
    return bool(fn and "redacted" in fn.lower())


def _entities_of(payload: dict, role: str) -> list[dict]:
    """Entities with `role`, each as {"name", "email", "redacted"}."""
    out: list[dict] = []
    for entity in payload.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        if role not in (entity.get("roles") or []):
            continue
        fn, email = _vcard_fields(entity)
        redacted = _entity_is_redacted(entity)
        out.append({"name": None if redacted else fn,
                    "email": None if redacted else email,
                    "redacted": redacted})
    return out


def _events_of(payload: dict) -> list[dict]:
    out: list[dict] = []
    for ev in payload.get("events") or []:
        if not isinstance(ev, dict):
            continue
        action = ev.get("eventAction")
        date = ev.get("eventDate")
        if action and date:
            out.append({"action": str(action), "date": str(date)})
    return out


def _remarks_of(payload: dict) -> list[str]:
    out: list[str] = []
    for remark in payload.get("remarks") or []:
        if not isinstance(remark, dict):
            continue
        for line in remark.get("description") or []:
            if line and str(line) not in out:
                out.append(str(line))
    return out


def _parse_rdap_ip(payload: dict, source_url: str) -> dict:
    """The §2.1 IP fields from an RDAP ip-network object."""
    network = {
        "handle": payload.get("handle"),
        "start_address": payload.get("startAddress"),
        "end_address": payload.get("endAddress"),
        "name": payload.get("name"),
        "type": payload.get("type"),
        "country": payload.get("country"),
    }
    cidrs = payload.get("cidr0_cidrs") or []
    if cidrs:
        first = cidrs[0] if isinstance(cidrs[0], dict) else {}
        prefix = first.get("v4prefix") or first.get("v6prefix")
        if prefix and first.get("length") is not None:
            network["cidr"] = f"{prefix}/{first['length']}"
    registrant = _entities_of(payload, "registrant")
    abuse = _entities_of(payload, "abuse")
    return {
        "network": network,
        "org": registrant[0]["name"] if registrant else None,
        "abuse": ({"name": abuse[0]["name"], "email": abuse[0]["email"]}
                  if abuse else None),
        "entities": ([{"role": "registrant", "name": e["name"],
                       "email": e["email"], "redacted": e["redacted"]}
                      for e in registrant]),
        "events": _events_of(payload),
        "remarks": _remarks_of(payload),
        "source_url": source_url,
    }


def _parse_rdap_domain(payload: dict, source_url: str) -> dict:
    """The §2.1 domain fields from an RDAP domain object."""
    registrar = _entities_of(payload, "registrar")
    reg = registrar[0] if registrar else {"name": None, "email": None,
                                           "redacted": False}
    iana_id = None
    for entity in payload.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        if "registrar" not in (entity.get("roles") or []):
            continue
        for pid in entity.get("publicIds") or []:
            if isinstance(pid, dict) and "iana" in str(pid.get("type", "")).lower():
                iana_id = pid.get("identifier")
    nameservers = []
    for ns in payload.get("nameservers") or []:
        if isinstance(ns, dict) and ns.get("ldhName"):
            nameservers.append(str(ns["ldhName"]))
    dnssec = None
    secure = payload.get("secureDNS") or {}
    if isinstance(secure, dict) and "delegationSigned" in secure:
        dnssec = "Signed" if secure["delegationSigned"] else "Unsigned"
    registrant = _entities_of(payload, "registrant")
    admin = _entities_of(payload, "administrative")
    tech = _entities_of(payload, "technical")
    abuse = _entities_of(payload, "abuse")
    return {
        "domain": payload.get("ldhName"),
        "registrar": {"name": reg["name"], "iana_id": iana_id,
                      "redacted": bool(reg["redacted"])},
        "status": [str(s) for s in (payload.get("status") or [])],
        "nameservers": nameservers,
        "dnssec": dnssec,
        "registrant": registrant[0] if registrant else None,
        "admin": admin[0] if admin else None,
        "tech": tech[0] if tech else None,
        "abuse": ({"name": abuse[0]["name"], "email": abuse[0]["email"]}
                  if abuse else None),
        "events": _events_of(payload),
        "remarks": _remarks_of(payload),
        "source_url": source_url,
    }


# ---------------------------------------------------------------------------
# Team Cymru ASN + reverse DNS (best-effort; never fail the lookup)
# ---------------------------------------------------------------------------

def _cymru_name(ip: str) -> str | None:
    """The Team Cymru TXT name for one IP, or None when unparsable."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version == 4:
        octets = str(addr).split(".")[::-1]
        return ".".join(octets) + ".origin.asn.cymru.com"
    nibbles = addr.exploded.replace(":", "")[::-1]
    return ".".join(nibbles) + ".origin6.asn.cymru.com"


def _dns_query_via_servers(cfg: DNSConfig):
    """A (name, qtype) -> (records, rcode) callable that asks the
    configured dns_server, else the system nameservers in order (first
    server that answers wins). The shape the ASN/PTR helpers take so
    tests can stub DNS with one function."""
    from .scope import effective_nameservers
    servers = effective_nameservers(cfg)

    def query(name: str, qtype: int, timeout: float = 2.0):
        last_error: Exception | None = None
        for server in servers:
            try:
                return scope_mod._dns_query_records(
                    server, name, qtype, timeout=timeout)
            except Exception as e:  # noqa: BLE001 - try the next server
                last_error = e
        raise last_error or socket.gaierror("No DNS server configured")

    return query


def team_cymru_asn(ip: str, *, dns_query=None,
                   cfg: DNSConfig | None = None) -> dict | None:
    """{"number", "org", "country", "prefix", "allocated", "source"} for
    one IP from Team Cymru DNS TXT, or None on any failure. The TXT
    answer is "ASN | BGP prefix | country | registry | allocated".
    `dns_query` is a (name, qtype) -> (records, rcode) callable (the
    test hook); without one the configured/system DNS servers are
    used. The org name is not in the TXT answer — the panel shows the
    RDAP org next to the ASN, so org stays None here."""
    name = _cymru_name(ip)
    if name is None:
        return None
    ask = dns_query or _dns_query_via_servers(cfg or DNSConfig())
    try:
        records, _rcode = ask(name, 16, timeout=2.0)
    except Exception:
        return None
    if not records:
        return None
    try:
        fields = [f.strip() for f in str(records[0]["value"]).split("|")]
        number = int(fields[0])
        return {"number": number,
                "org": None,
                "country": fields[2] if len(fields) > 2 else None,
                "prefix": fields[1] if len(fields) > 1 else None,
                "allocated": fields[4] if len(fields) > 4 else None,
                "source": "Team Cymru"}
    except Exception:
        return None


def _ptr_name(ip: str) -> str | None:
    """The in-addr.arpa / ip6.arpa name for one IP."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version == 4:
        return ".".join(str(addr).split(".")[::-1]) + ".in-addr.arpa"
    nibbles = addr.exploded.replace(":", "")[::-1]
    return ".".join(nibbles) + ".ip6.arpa"


def ptr_for_ip(ip: str, *, dns_query=None,
               cfg: DNSConfig | None = None) -> list[str]:
    """Reverse-DNS names for one IP (PTR), or [] on any failure."""
    name = _ptr_name(ip)
    if name is None:
        return []
    ask = dns_query or _dns_query_via_servers(cfg or DNSConfig())
    try:
        records, _rcode = ask(name, 12, timeout=2.0)
    except Exception:
        return []
    return [str(r["value"]).rstrip(".") for r in records if r.get("value")]


# ---------------------------------------------------------------------------
# Classic WHOIS over TCP/43 (domains only — the RDAP fallback)
# ---------------------------------------------------------------------------

def _whois_tcp43_query(server: str, query: str,
                       timeout: float = WHOIS43_TIMEOUT_SECONDS) -> str:
    """One WHOIS query over TCP/43. Separated out so tests can stub it."""
    sock = socket.create_connection((server, 43), timeout=timeout)
    try:
        sock.sendall((query + "\r\n").encode("ascii"))
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        sock.close()
    return b"".join(chunks).decode("utf-8", "replace")


_WHOIS43_FIELDS = (
    (r"^Registrar:\s*(.+)$", "registrar"),
    (r"^Creation Date:\s*(.+)$", "created"),
    (r"^Created On:\s*(.+)$", "created"),
    (r"^Registered on:\s*(.+)$", "created"),
    (r"^Registry Expiry Date:\s*(.+)$", "expires"),
    (r"^Expiry Date:\s*(.+)$", "expires"),
    (r"^Registrar Registration Expiration Date:\s*(.+)$", "expires"),
    (r"^Name Server:\s*(.+)$", "nameserver"),
)


def whois43_domain(domain: str, *, tcp43=None) -> dict | None:
    """Domain registration data via classic WHOIS TCP/43: ask
    whois.iana.org for the TLD's whois server, then ask that server.
    Returns the domain fields (fallback=True) or None on any failure."""
    query = tcp43 or _whois_tcp43_query
    tld = domain.lower().rstrip(".").split(".")[-1]
    try:
        referral = query("whois.iana.org", tld)
    except Exception:
        return None
    server = None
    for line in referral.splitlines():
        m = re.match(r"^whois:\s*(\S+)$", line.strip(), re.IGNORECASE)
        if m:
            server = m.group(1).strip()
            break
    if not server:
        return None
    try:
        text = query(server, domain)
    except Exception:
        return None
    fields: dict[str, str | list[str]] = {"nameserver": []}
    for line in text.splitlines():
        for pattern, key in _WHOIS43_FIELDS:
            m = re.match(pattern, line.strip(), re.IGNORECASE)
            if m:
                value = m.group(1).strip()
                if key == "nameserver":
                    fields["nameserver"].append(value.lower())
                elif key not in fields:
                    fields[key] = value
                break
    if not fields.get("registrar") and not fields.get("created") \
            and not fields["nameserver"]:
        return None  # the server answered but said nothing usable
    events: list[dict] = []
    if fields.get("created"):
        events.append({"action": "registration", "date": str(fields["created"])})
    if fields.get("expires"):
        events.append({"action": "expiration", "date": str(fields["expires"])})
    return {
        "domain": domain,
        "registrar": {"name": fields.get("registrar"),
                      "iana_id": None, "redacted": False},
        "status": [],
        "nameservers": list(dict.fromkeys(fields["nameserver"])),
        "dnssec": None,
        "registrant": None,
        "admin": None,
        "tech": None,
        "abuse": None,
        "events": events,
        "remarks": [],
        "source_url": f"whois://{server}/{domain}",
        "source_note": MSG_FALLBACK_SOURCE,
        "fallback": True,
    }


# ---------------------------------------------------------------------------
# Lookups (the two endpoint back-ends)
# ---------------------------------------------------------------------------

def _lookup_whois_ip(ip: str, *, cache: dict, now: float, deadline: float,
                     cfg: DNSConfig, http_get=None, dns_query=None) -> dict:
    """One public IP: RDAP (bootstrap → authoritative) + Team Cymru
    ASN + PTR in parallel. Returns the §4.5 ip envelope. Raises
    ValueError with the exact §3.5 private wording for a non-public
    IP (never attempted), and RuntimeError when the registry does not
    answer (the caller turns it into status "unavailable")."""
    if classify_ip(ip) != "public":
        raise ValueError(private_refusal(ip))
    key = f"whois:ip:{ip}"
    hit = _cache_get(cache, key, WHOIS_TTL_SECONDS, now)
    if isinstance(hit, dict) and hit.get("failed"):
        raise RuntimeError(hit.get("reason") or MSG_UNAVAILABLE)
    if isinstance(hit, dict):
        return dict(hit, cached=True)
    if time.monotonic() > deadline:
        raise RuntimeError(MSG_UNAVAILABLE)
    get = http_get or _http_get_json
    ask = dns_query or _dns_query_via_servers(cfg)
    with ThreadPoolExecutor(max_workers=2) as pool:
        asn_fut = pool.submit(team_cymru_asn, ip, dns_query=ask, cfg=cfg)
        ptr_fut = pool.submit(ptr_for_ip, ip, dns_query=ask, cfg=cfg)
        try:
            bootstrap = _fetch_bootstrap(_bootstrap_kind_for_ip(ip),
                                         cache=cache, now=now, http_get=get)
            server = _select_rdap_server(bootstrap, ip=ip)
            if not server:
                raise RuntimeError(MSG_UNAVAILABLE)
            payload, final_url = get(
                f"{server.rstrip('/')}/ip/{ip}",
                timeout=RDAP_TIMEOUT_SECONDS)
            if not isinstance(payload, dict):
                raise RuntimeError(MSG_UNAVAILABLE)
            parsed = _parse_rdap_ip(payload, final_url)
        except RuntimeError:
            raise
        except Exception:
            raise RuntimeError(MSG_UNAVAILABLE)
        asn = asn_fut.result() if time.monotonic() <= deadline else None
        ptr = ptr_fut.result() if time.monotonic() <= deadline else []
    envelope = {
        "target": ip, "kind": "ip", "status": "ok", "cached": False,
        "fetched_at": _iso_now(), "rir": _rir_from_url(parsed["source_url"]),
        "network": parsed["network"], "org": parsed["org"],
        "asn": asn, "abuse": parsed["abuse"],
        "entities": parsed["entities"], "events": parsed["events"],
        "ptr": ptr, "remarks": parsed["remarks"],
        "source_url": parsed["source_url"], "fallback": False,
    }
    _cache_put(cache, key, dict(envelope), now)
    return envelope


def _rir_from_url(url: str) -> str | None:
    """ARIN / RIPE / APNIC / LACNIC / AFRINIC from an RDAP URL, or
    None when the host does not name one."""
    host = (url or "").lower()
    for rir in ("arin", "ripe", "apnic", "lacnic", "afrinic"):
        if rir in host:
            return rir.upper()
    return None


def _lookup_whois_domain(domain: str, *, cache: dict, now: float,
                         deadline: float, http_get=None,
                         tcp43=None) -> dict:
    """One domain: RDAP (bootstrap → authoritative), falling back to
    classic WHOIS TCP/43 when the registry has no RDAP server or RDAP
    fails. Returns the §4.5 domain envelope. Raises RuntimeError when
    neither answers (the caller turns it into "unavailable")."""
    key = f"whois:domain:{domain.lower()}"
    hit = _cache_get(cache, key, WHOIS_TTL_SECONDS, now)
    if isinstance(hit, dict) and hit.get("failed"):
        raise RuntimeError(hit.get("reason") or MSG_UNAVAILABLE)
    if isinstance(hit, dict):
        return dict(hit, cached=True)
    if time.monotonic() > deadline:
        raise RuntimeError(MSG_UNAVAILABLE)
    get = http_get or _http_get_json
    parsed = None
    try:
        bootstrap = _fetch_bootstrap("dns", cache=cache, now=now,
                                     http_get=get)
        server = _select_rdap_server(bootstrap, domain=domain)
        if server:
            payload, final_url = get(
                f"{server.rstrip('/')}/domain/{domain}",
                timeout=RDAP_TIMEOUT_SECONDS)
            if isinstance(payload, dict):
                parsed = _parse_rdap_domain(payload, final_url)
                parsed["fallback"] = False
    except Exception:
        parsed = None
    if parsed is None:
        fallback = whois43_domain(domain, tcp43=tcp43)
        if fallback is None:
            raise RuntimeError(MSG_UNAVAILABLE)
        parsed = fallback
    envelope = {
        "target": domain, "kind": "domain", "status": "ok",
        "cached": False, "fetched_at": _iso_now(),
        "domain": parsed["domain"], "registrar": parsed["registrar"],
        "domain_status": parsed["status"],
        "nameservers": parsed["nameservers"],
        "dnssec": parsed["dnssec"], "registrant": parsed["registrant"],
        "admin": parsed["admin"], "tech": parsed["tech"],
        "abuse": parsed["abuse"], "events": parsed["events"],
        "remarks": parsed["remarks"],
        "source_url": parsed["source_url"],
        "source_note": parsed.get("source_note"),
        "fallback": bool(parsed.get("fallback")),
    }
    _cache_put(cache, key, dict(envelope), now)
    return envelope


def _covering_networks(range_text: str) -> list:
    """The covering networks for a CIDR or start–end range. Raises
    ValueError for anything that is not a valid range. The width cap
    (max 4 covering networks) is enforced by lookup_whois, not here,
    so the exact §3.5 wording survives (this helper rewrites other
    ValueErrors). Note a wide CIDR is a single covering network —
    8.8.0.0/16 is one network, not too wide; a ragged start–end
    range is what fans out (8.8.8.1–8.8.11.254 is 18 networks)."""
    raw = (range_text or "").strip()
    try:
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
            return [net]
        if "-" in raw:
            parts = raw.split("-")
            if len(parts) != 2:
                raise ValueError(f"Invalid range: {raw!r}")
            start = ipaddress.ip_address(parts[0].strip())
            end = ipaddress.ip_address(parts[1].strip())
            if start.version != end.version or int(start) > int(end):
                raise ValueError(f"Invalid range: {raw!r}")
            return list(ipaddress.summarize_address_range(start, end))
    except ValueError as e:
        if "Invalid range" in str(e):
            raise
        raise ValueError(f"Invalid range: {raw!r}")
    raise ValueError(f"Invalid range: {raw!r}")


def lookup_whois(ip: str | None = None, domain: str | None = None,
                 range_: str | None = None, *, cfg: DNSConfig | None = None,
                 http_get=None, dns_query=None, tcp43=None) -> dict:
    """WHOIS for one IP, one domain, or one range (exactly one — the
    router enforces that before calling). Returns the §4.5 envelope:
    status "ok" with the fields, or status "unavailable" with `reason`
    (never a 500 for an upstream failure). Raises ValueError with the
    exact §3.5 wording for a private IP or an over-wide range — a
    refusal, not an unavailable. `http_get` / `dns_query` / `tcp43`
    are the test hooks (no real network in tests)."""
    now = time.time()
    deadline = time.monotonic() + TOTAL_BUDGET_SECONDS
    cfg = cfg or DNSConfig()
    cache = load_cache()
    if ip is not None:
        try:
            return _lookup_whois_ip(ip.strip(), cache=cache, now=now,
                                    deadline=deadline, cfg=cfg,
                                    http_get=http_get, dns_query=dns_query)
        except ValueError:
            raise
        except RuntimeError as e:
            reason = str(e) or MSG_UNAVAILABLE
            _cache_put_failure(cache, f"whois:ip:{ip.strip()}", reason, now)
            return {"target": ip.strip(), "kind": "ip",
                    "status": "unavailable", "cached": False,
                    "fetched_at": _iso_now(), "reason": reason,
                    "network": None, "org": None, "asn": None,
                    "abuse": None, "entities": [], "events": [],
                    "ptr": [], "remarks": [], "source_url": None,
                    "fallback": False}
    if domain is not None:
        name = domain.strip().rstrip(".")
        if not _HOSTNAME_RE.match(name):
            raise ValueError(f"Invalid hostname: {domain!r}")
        try:
            return _lookup_whois_domain(name, cache=cache, now=now,
                                        deadline=deadline, http_get=http_get,
                                        tcp43=tcp43)
        except RuntimeError as e:
            reason = str(e) or MSG_UNAVAILABLE
            _cache_put_failure(cache, f"whois:domain:{name.lower()}", reason,
                               now)
            return {"target": name, "kind": "domain",
                    "status": "unavailable", "cached": False,
                    "fetched_at": _iso_now(), "reason": reason,
                    "registrar": None, "domain_status": [],
                    "nameservers": [],
                    "dnssec": None, "registrant": None, "admin": None,
                    "tech": None, "abuse": None, "events": [],
                    "remarks": [], "source_url": None, "fallback": False}
    # Range: summarise to covering networks (cap 4), one IP lookup
    # each — each network's data is cached under its own whois:ip key
    # too, so a later single-IP lookup hits the cache.
    raw = (range_ or "").strip()
    networks = _covering_networks(raw)
    if len(networks) > MAX_COVERING_NETWORKS:
        raise ValueError(MSG_RANGE_TOO_WIDE)
    key = f"whois:range:{raw}"
    hit = _cache_get(cache, key, WHOIS_TTL_SECONDS, now)
    if isinstance(hit, dict):
        if hit.get("failed"):
            reason = hit.get("reason") or MSG_UNAVAILABLE
            return {"target": raw, "kind": "range",
                    "status": "unavailable", "cached": False,
                    "fetched_at": _iso_now(), "reason": reason,
                    "networks": []}
        return dict(hit, cached=True)
    blocks: list[dict] = []
    for net in networks:
        try:
            blocks.append(_lookup_whois_ip(
                str(net.network_address), cache=cache, now=now,
                deadline=deadline, cfg=cfg, http_get=http_get,
                dns_query=dns_query))
        except ValueError:
            # A covering network that is not public (e.g. a range
            # straddling a private block) is skipped, not fatal —
            # the panel states the coverage plainly.
            continue
        except RuntimeError:
            continue
    if not blocks:
        reason = MSG_UNAVAILABLE
        _cache_put_failure(cache, key, reason, now)
        return {"target": raw, "kind": "range", "status": "unavailable",
                "cached": False, "fetched_at": _iso_now(),
                "reason": reason, "networks": []}
    envelope = {"target": raw, "kind": "range", "status": "ok",
                "cached": False, "fetched_at": _iso_now(),
                "networks": blocks}
    _cache_put(cache, key, dict(envelope), now)
    return envelope


def lookup_dns(name: str, *, cfg: DNSConfig | None = None,
               dns_records=None) -> dict:
    """DNS records for one name (the §4.5 dns envelope). `dns_records`
    is the test hook: (name, cfg) -> lookup_dns_records's dict.
    Raises ValueError for an invalid hostname. A name that does not
    resolve returns status "ok" with nxdomain True (NXDOMAIN is an
    answer, not an error). No DNS server answering at all returns
    status "unavailable" with the exact §3.5 wording."""
    target = (name or "").strip().rstrip(".")
    if not _HOSTNAME_RE.match(target):
        raise ValueError(f"Invalid hostname: {name!r}")
    now = time.time()
    cfg = cfg or DNSConfig()
    cache = load_cache()
    key = f"dns:{target.lower()}"
    hit = _cache_get(cache, key, DNS_TTL_SECONDS, now)
    if isinstance(hit, dict) and hit.get("failed"):
        reason = hit.get("reason") or MSG_DNS_UNAVAILABLE
        return {"target": target, "status": "unavailable",
                "cached": False, "fetched_at": _iso_now(),
                "reason": reason, "dns_server": None, "nxdomain": False,
                "records": {t: None for t in scope_mod.DNS_RECORD_TYPES},
                "unavailable_types": list(scope_mod.DNS_RECORD_TYPES),
                "resolved_ips": []}
    if isinstance(hit, dict):
        return dict(hit, cached=True)
    fetch = dns_records or lookup_dns_records
    try:
        result = fetch(target, cfg)
    except Exception:
        reason = MSG_DNS_UNAVAILABLE
        _cache_put_failure(cache, key, reason, now)
        return {"target": target, "status": "unavailable",
                "cached": False, "fetched_at": _iso_now(),
                "reason": reason, "dns_server": None, "nxdomain": False,
                "records": {t: None for t in scope_mod.DNS_RECORD_TYPES},
                "unavailable_types": list(scope_mod.DNS_RECORD_TYPES),
                "resolved_ips": []}
    records = result["records"]
    resolved = [r["value"] for r in (records.get("A") or [])
                if r.get("value")]
    resolved += [r["value"] for r in (records.get("AAAA") or [])
                 if r.get("value")]
    envelope = {"target": target, "status": "ok", "cached": False,
                "fetched_at": _iso_now(),
                "dns_server": result.get("dns_server"),
                "nxdomain": bool(result.get("nxdomain")),
                "records": records,
                "unavailable_types": list(result.get("unavailable_types") or []),
                "resolved_ips": list(dict.fromkeys(resolved))}
    _cache_put(cache, key, dict(envelope), now)
    return envelope
