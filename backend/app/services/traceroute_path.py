"""Visual traceroute geo-map path/filter logic.

Pure helpers shared by the traceroute runs list (factory) and the
path endpoint: hop classification (plotted vs honestly not plotted),
validated filter parsing and hop/run matching. No DB access here —
callers enforce owner scope and bound the candidate set.
"""
from __future__ import annotations

import ipaddress

PROTOCOLS = {"icmp", "udp", "tcp", "http", "https", "dns"}
STATUSES = {"pending", "running", "completed", "failed", "cancelled"}
HOP_SCOPES = {"silent", "private", "cgnat", "public", "no-geo",
              "country-only", "destination"}

# Query params this module understands (runs list + path endpoint).
FILTER_PARAMS = (
    "destination", "ip", "subnet", "protocol", "status", "reached",
    "asn", "isp", "country", "city", "keyword", "search",
    "min_loss", "max_loss", "min_latency", "max_latency",
    "hop_scope", "destination_only",
)


def _text(value, label, max_len=200):
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if len(text) > max_len:
        raise ValueError(f"{label} filter is too long (max {max_len} characters)")
    return text


def _number(value, label, lo, hi):
    if value is None or str(value).strip() == "":
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{label} filter must be a number")
    if num < lo or num > hi:
        raise ValueError(f"{label} filter must be between {lo:g} and {hi:g}")
    return num


def _bool(value, label):
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip().lower()
    if text in ("true", "1", "yes"):
        return True
    if text in ("false", "0", "no"):
        return False
    raise ValueError(f"{label} filter must be true or false")


def parse_filters(raw: dict) -> dict:
    """Validate raw query params; ValueError with plain language."""
    raw = raw or {}
    out = {}
    out["destination"] = _text(raw.get("destination"), "destination")
    out["isp"] = _text(raw.get("isp"), "ISP / network organisation")
    out["country"] = _text(raw.get("country"), "country", 80)
    out["city"] = _text(raw.get("city"), "city", 80)
    out["keyword"] = _text(raw.get("keyword") or raw.get("search"),
                           "keyword")
    for key in ("ip", "subnet"):
        value = _text(raw.get(key), key, 64)
        if value:
            try:
                net = ipaddress.ip_network(value, strict=False)
            except ValueError:
                raise ValueError(
                    f"{key} filter must be an IP address or subnet "
                    f"like 203.0.113.0/24")
            out[key] = net
        else:
            out[key] = None
    protocol = _text(raw.get("protocol"), "protocol", 16)
    if protocol:
        protocol = protocol.lower()
        if protocol not in PROTOCOLS:
            raise ValueError(
                "protocol filter must be one of: "
                + ", ".join(sorted(PROTOCOLS)))
    out["protocol"] = protocol
    status = _text(raw.get("status"), "status", 16)
    if status:
        status = status.lower()
        if status not in STATUSES:
            raise ValueError(
                "status filter must be one of: " + ", ".join(sorted(STATUSES)))
    out["status"] = status
    out["reached"] = _bool(raw.get("reached"), "reached")
    out["destination_only"] = _bool(raw.get("destination_only"),
                                    "destination_only") or False
    asn = _text(raw.get("asn"), "ASN", 16)
    if asn:
        digits = asn[2:] if asn.lower().startswith("as") else asn
        if not digits.isdigit() or not (0 < int(digits) <= 4294967295):
            raise ValueError("asn filter must be an AS number like 64500 or AS64500")
        asn = str(int(digits))
    out["asn"] = asn
    out["min_loss"] = _number(raw.get("min_loss"), "minimum loss", 0, 100)
    out["max_loss"] = _number(raw.get("max_loss"), "maximum loss", 0, 100)
    out["min_latency"] = _number(raw.get("min_latency"),
                                 "minimum latency", 0, 600000)
    out["max_latency"] = _number(raw.get("max_latency"),
                                 "maximum latency", 0, 600000)
    for lo, hi, label in (("min_loss", "max_loss", "loss"),
                          ("min_latency", "max_latency", "latency")):
        if out[lo] is not None and out[hi] is not None and out[lo] > out[hi]:
            raise ValueError(f"minimum {label} cannot exceed maximum {label}")
    scope = _text(raw.get("hop_scope"), "hop type", 16)
    if scope:
        scope = scope.lower()
        if scope not in HOP_SCOPES:
            raise ValueError(
                "hop_scope filter must be one of: "
                + ", ".join(sorted(HOP_SCOPES)))
    out["hop_scope"] = scope
    return out


def has_hop_criteria(f: dict) -> bool:
    return any(f.get(k) is not None and f.get(k) is not False
               for k in ("ip", "subnet", "asn", "isp", "country", "city",
                          "min_loss", "max_loss", "min_latency",
                          "max_latency", "hop_scope", "destination_only"))


def classify_hop(extra: dict) -> dict:
    """Plotted or not, and why — never invent a position."""
    extra = extra or {}
    ip = extra.get("responder_ip")
    scope = str(extra.get("scope") or "").lower()
    lat, lng = extra.get("latitude"), extra.get("longitude")
    has_coords = (isinstance(lat, (int, float))
                  and isinstance(lng, (int, float))
                  and -90 <= lat <= 90 and -180 <= lng <= 180)
    placement = str(extra.get("geo_placement")
                    or extra.get("placement") or "").lower() or None
    if not ip or scope == "silent":
        return {"plotted": False, "placement": "not_applicable",
                "reason": "silent — no reply, so no location is known"}
    if scope == "cgnat":
        return {"plotted": False, "placement": "not_applicable",
                "reason": "CGNAT / provider-local — not plotted"}
    if scope in ("private", "blocked") or extra.get("is_private"):
        return {"plotted": False, "placement": "not_applicable",
                "reason": "private/local address — not plotted"}
    if not has_coords:
        return {"plotted": False, "placement": "unknown",
                "reason": "public hop with no geo location in DB-IP Lite"}
    if placement not in ("city", "country"):
        # Older rows predate geo_placement: a city name implies the
        # city record supplied the coords, otherwise country-level.
        placement = "city" if extra.get("city") else "country"
    return {"plotted": True, "placement": placement,
            "reason": ("approximate city location" if placement == "city"
                       else "country-level only — placed at the country centre")}


def _ip_in(ip_text, net) -> bool:
    if not ip_text or net is None:
        return False
    try:
        ip = ipaddress.ip_address(str(ip_text).strip())
    except ValueError:
        return False
    return ip.version == net.version and ip in net


def _contains(haystack, needle) -> bool:
    return bool(haystack) and needle.lower() in str(haystack).lower()


def hop_matches(extra: dict, f: dict) -> bool:
    extra = extra or {}
    ip = extra.get("responder_ip")
    if f.get("destination_only") and not extra.get("is_destination"):
        return False
    for key in ("ip", "subnet"):
        if f.get(key) is not None and not _ip_in(ip, f[key]):
            return False
    if f.get("asn"):
        asn = str(extra.get("asn") or "").lstrip("ASas")
        if asn != f["asn"]:
            return False
    if f.get("isp") and not _contains(
            extra.get("asn_org") or extra.get("org"), f["isp"]):
        return False
    if f.get("country") and not (
            _contains(extra.get("country_code"), f["country"])
            or _contains(extra.get("country_name") or extra.get("country"),
                         f["country"])):
        return False
    if f.get("city") and not _contains(extra.get("city"), f["city"]):
        return False
    loss = extra.get("loss_pct")
    if f.get("min_loss") is not None and not (
            isinstance(loss, (int, float)) and loss >= f["min_loss"]):
        return False
    if f.get("max_loss") is not None and not (
            isinstance(loss, (int, float)) and loss <= f["max_loss"]):
        return False
    avg = extra.get("avg_ms")
    if f.get("min_latency") is not None and not (
            isinstance(avg, (int, float)) and avg >= f["min_latency"]):
        return False
    if f.get("max_latency") is not None and not (
            isinstance(avg, (int, float)) and avg <= f["max_latency"]):
        return False
    scope_filter = f.get("hop_scope")
    if scope_filter:
        cls = classify_hop(extra)
        scope = str(extra.get("scope") or "").lower()
        if scope_filter == "silent":
            ok = not ip or scope == "silent"
        elif scope_filter == "private":
            ok = scope == "private" or bool(extra.get("is_private"))
        elif scope_filter == "cgnat":
            ok = scope == "cgnat"
        elif scope_filter == "public":
            ok = bool(ip) and scope == "public"
        elif scope_filter == "no-geo":
            ok = bool(ip) and scope == "public" and not cls["plotted"]
        elif scope_filter == "country-only":
            ok = cls["plotted"] and cls["placement"] == "country"
        elif scope_filter == "destination":
            ok = bool(extra.get("is_destination"))
        else:
            ok = False
        if not ok:
            return False
    if f.get("keyword"):
        haystack = " ".join(str(extra.get(k) or "") for k in (
            "responder_ip", "responder_name", "asn", "asn_org",
            "country_code", "country_name", "city", "scope"))
        if not _contains(haystack, f["keyword"]):
            return False
    return True


def run_matches(run, hops: list, f: dict) -> bool:
    """run: ORM row (target/status/options); hops: list of extra dicts."""
    options = dict(getattr(run, "options", None) or {})
    summary = options.get("summary") or {}
    if f.get("status") and str(getattr(run, "status", "")) != f["status"]:
        return False
    if f.get("protocol") and str(
            options.get("probe_type") or "").lower() != f["protocol"]:
        return False
    if f.get("reached") is not None:
        reached = summary.get("reached")
        if reached is None:
            reached = any(h.get("is_destination") for h in hops)
        if bool(reached) != f["reached"]:
            return False
    if f.get("destination"):
        haystack = " ".join(str(v or "") for v in (
            getattr(run, "target", ""), options.get("destination_input"),
            options.get("destination_ip")))
        if not _contains(haystack, f["destination"]):
            return False
    if f.get("keyword"):
        haystack = " ".join(str(v or "") for v in (
            getattr(run, "target", ""), options.get("destination_input"),
            options.get("destination_ip"), options.get("probe_type"),
            getattr(run, "status", "")))
        if not _contains(haystack, f["keyword"]) and not any(
                hop_matches(h, {"keyword": f["keyword"]}) for h in hops):
            return False
    # Destination IP/subnet may match the destination itself even if
    # no hop row carries it (not reached).
    ip_criteria = [f[k] for k in ("ip", "subnet") if f.get(k) is not None]
    hop_f = dict(f)
    if ip_criteria and any(_ip_in(options.get("destination_ip"), net)
                           for net in ip_criteria):
        hop_f["ip"] = hop_f["subnet"] = None
    if has_hop_criteria(hop_f):
        return any(hop_matches(h, hop_f) for h in hops)
    return True
