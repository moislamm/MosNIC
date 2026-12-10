"""BloodHound CE policy (MosNIC 1.33.0, bloodhound-brief.md §3).

Stdlib-only, shared by the API factory (422 on violation) and the
runner (defence in depth at execution time). The user picks a domain
and plain-language questions; MosNIC chooses the collection method
server-side. There is no write path in this policy at all: no AD
write, no write Cypher, no Azure/Entra collection, no collector flag
passthrough, no credential dumping.

Scopes (fixed server-side mapping, brief §2.4):
  dc_only  -> DCOnly   (LDAP from the DC only; the default)
  standard -> Default  (DC + session/local-group collection)
  deep     -> All      (everything bloodhound-ce-python collects;
                        needs confirmation naming the exact domain)

Questions Q1-Q12 (brief §2.5.1): each has a minimum scope and a
sensitivity flag. Sensitive questions need the
bloodhound.query.sensitive key (enforced in the factory, which owns
RBAC); this module enforces scope/question compatibility and every
forbidden shape.
"""
from __future__ import annotations

import ipaddress
import re

BLOODHOUND_SCOPES = ("dc_only", "standard", "deep")
SCOPE_METHODS = {"dc_only": "DCOnly", "standard": "Default", "deep": "All"}
_SCOPE_RANK = {scope: i for i, scope in enumerate(BLOODHOUND_SCOPES)}

# Q1-Q12 catalogue: plain question, minimum scope, sensitivity.
# Sensitivity: True = shows an attack path / dangerous rights (needs
# bloodhound.query.sensitive); False = lists facts.
QUESTIONS: dict[str, dict] = {
    "Q1": {"question": "Who can become Domain Admin, and how?",
           "min_scope": "standard", "sensitive": True},
    "Q2": {"question": "Who can admin this computer?",
           "min_scope": "standard", "sensitive": True},
    "Q3": {"question": "Who can get to this server?",
           "min_scope": "standard", "sensitive": True},
    "Q4": {"question": "Find accounts that can be Kerberoasted",
           "min_scope": "dc_only", "sensitive": True},
    "Q5": {"question": "Find accounts that can be AS-REP roasted",
           "min_scope": "dc_only", "sensitive": True},
    "Q6": {"question": "Find stale or disabled accounts that still have rights",
           "min_scope": "dc_only", "sensitive": False},
    "Q7": {"question": "Find users with old or never-expiring passwords",
           "min_scope": "dc_only", "sensitive": False},
    "Q8": {"question": "Find groups with dangerous rights on the domain",
           "min_scope": "dc_only", "sensitive": True},
    "Q9": {"question": "Find computers with unconstrained delegation",
           "min_scope": "dc_only", "sensitive": True},
    "Q10": {"question": "Find sessions that expose a privileged account",
            "min_scope": "standard", "sensitive": True},
    "Q11": {"question": "Find certificate templates an attacker could abuse",
            "min_scope": "deep", "sensitive": True},
    "Q12": {"question": "What changed since the last collect?",
            "min_scope": "dc_only", "sensitive": False},
}
QUESTION_IDS = tuple(QUESTIONS)
# Asked when the caller picks none: the facts questions a dc_only
# collect can always answer.
DEFAULT_QUESTIONS = ("Q6", "Q7", "Q12")

_DOMAIN_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
DOMAIN_RE = re.compile(rf"^{_DOMAIN_LABEL}(?:\.{_DOMAIN_LABEL})*$")
_GUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

# Option keys that must never reach the collector: raw methods/flags,
# raw queries, Azure, credential material. A run naming one is a 422
# naming the item, never silently ignored.
FORBIDDEN_OPTION_KEYS = frozenset({
    "method", "methods", "collection_method", "collectionmethod",
    "collection_methods", "cypher", "query", "queries", "raw_query",
    "flags", "extra_flags", "extra_args", "args", "argv", "command",
    "shell", "azure", "azurehound", "tenant", "tenant_id", "entra",
    "sharphound", "hash", "hashes", "ntlm_hash", "aes_key", "aeskey",
    "kerberos_ticket", "ccache", "ticket", "dump", "dcsync_dump",
})
_SECRET_KEYS = frozenset({
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "credential", "credentials",
})
# String values that name a forbidden capability wherever they hide.
_FORBIDDEN_VALUE_RE = re.compile(
    r"(?i)(azurehound|\bazure\b|\bentra\b|sharphound\.exe|"
    r"--hashes|--aeskey|--kerberos\b|-no-pass|"
    r"\bcreate\s*\(|\bmerge\s*\(|\bdelete\s+\w|\bset\s+\w+\s*=|"
    r"\bremove\s+\w|\bdetach\s+delete\b)")
_WRITE_CYPHER_RE = re.compile(
    r"(?i)\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|CALL)\b")


def validate_domain_name(domain) -> str:
    """Canonical AD domain name, or ValueError naming the problem.
    An Azure/Entra tenant GUID is refused by name (brief §3.3/§12:
    Azure is not in this version)."""
    name = str(domain or "").strip().rstrip(".")
    if not name:
        raise ValueError("a domain is required — add the domain first, "
                         "then collect it")
    if _GUID_RE.match(name):
        raise ValueError(
            f"{name!r} looks like an Azure/Entra tenant ID — Azure is "
            "not in this version; BloodHound here collects an Active "
            "Directory domain from your own LAN only")
    if len(name) > 253 or not DOMAIN_RE.match(name):
        raise ValueError(
            f"not a valid domain name: {name!r} (letters, digits, "
            "hyphens and dots only, e.g. lab.local)")
    return name.lower()


# Own-LAN allowlist (brief §0.3): private addresses only, whatever
# the general scan scope says. Loopback, link-local, multicast,
# reserved and public addresses are refused — a domain credential
# must never be sent outside the LAN.
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "100.64.0.0/10", "fd00::/8"))


def ip_is_private(value) -> bool:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    return any(ip in net for net in _PRIVATE_NETS if ip.version == net.version)


def validate_dc_private(dc, resolver=None) -> str:
    """Raise ValueError unless the DC is / resolves to private LAN
    addresses only. Returns the first resolved private IP (or the IP
    literal itself). An unresolvable hostname is refused — MosNIC
    never guesses where a domain credential might be sent."""
    host = str(dc or "").strip()
    if not host:
        raise ValueError("a domain controller is required — add the "
                         "DC hostname or IP for this domain first")
    if _GUID_RE.match(host):
        raise ValueError(
            f"{host!r} looks like an Azure/Entra tenant ID — Azure is "
            "not in this version")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip_is_private(ip):
            raise ValueError(
                f"BloodHound only collects your own domain on your "
                f"LAN — DC {host!r} is not a private address")
        return str(ip)
    if not DOMAIN_RE.match(host.rstrip(".")):
        raise ValueError(f"not a valid DC hostname: {host!r}")
    import socket
    try:
        if resolver is not None:
            addrs = list(resolver(host))
        else:
            addrs = [info[4][0] for info in socket.getaddrinfo(host, None)]
    except Exception:
        addrs = []
    if not addrs:
        raise ValueError(
            f"BloodHound only collects your own domain on your LAN — "
            f"DC {host!r} does not resolve to a private address")
    for addr in addrs:
        if not ip_is_private(addr):
            raise ValueError(
                f"BloodHound only collects your own domain on your "
                f"LAN — DC {host!r} resolves to {addr}, which is not "
                "a private address")
    return str(addrs[0])


def validate_readonly_cypher(query: str) -> str:
    """Analysis queries are read-only by construction (brief §2.3):
    a query naming a write verb is refused at the policy layer."""
    text = str(query or "").strip()
    if not text:
        raise ValueError("empty query")
    m = _WRITE_CYPHER_RE.search(text)
    if m:
        raise ValueError(
            f"write Cypher is forbidden in BloodHound analysis "
            f"({m.group(1).upper()} …) — MosNIC only reads the graph")
    return text


def _scan_forbidden(value, path: str = "options") -> None:
    if isinstance(value, dict):
        for key, val in value.items():
            lowered = str(key).strip().lower()
            if lowered in FORBIDDEN_OPTION_KEYS:
                raise ValueError(
                    f"{path}.{key} is forbidden — BloodHound scope and "
                    "questions are picked in plain language; collection "
                    "methods, flags, raw queries and Azure collection "
                    "cannot be supplied")
            _scan_forbidden(val, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for i, val in enumerate(value):
            _scan_forbidden(val, f"{path}[{i}]")
    elif isinstance(value, str):
        # Identifiers (a username / computer / domain that happens to
        # contain a word like "azure") are names, not capabilities.
        if path.rsplit(".", 1)[-1] in ("username", "computer",
                                       "target_computer", "domain",
                                       "bloodhound_confirm_domain",
                                       "confirm_domain", "credential_name"):
            return
        if _FORBIDDEN_VALUE_RE.search(value):
            raise ValueError(
                f"{path} names a forbidden BloodHound capability "
                f"({value[:80]!r}) — no Azure collection, no write "
                "query, no credential material, ever")


def _clean_int(value, field: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{field} must be an integer")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{field} must be an integer")
    if number < 0:
        raise ValueError(f"{field} must be 0 or more")
    return number


def _as_bool(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    return bool(value)


def normalise_questions(raw) -> list[str]:
    if raw is None or raw == "":
        return list(DEFAULT_QUESTIONS)
    if isinstance(raw, str):
        raw = [p for p in re.split(r"[\s,;]+", raw) if p]
    questions: list[str] = []
    for item in raw or []:
        qid = str(item).strip().upper()
        if not qid:
            continue
        if qid not in QUESTIONS:
            raise ValueError(
                f"unknown BloodHound question {item!r} — pick from "
                f"{', '.join(QUESTION_IDS)}")
        if qid not in questions:
            questions.append(qid)
    return questions or list(DEFAULT_QUESTIONS)


def validate_bloodhound_request(options: dict, domain=None) -> dict:
    """Validate + normalise one BloodHound run request.

    Returns the normalised options dict (secrets stripped — a
    password never survives into stored options). Raises ValueError
    naming the forbidden/invalid item. `domain` is the run target;
    the deep confirmation must name it exactly.
    """
    options = dict(options or {})
    _scan_forbidden(options)

    scope = str(options.get("scope") or "dc_only").strip().lower()
    if scope not in BLOODHOUND_SCOPES:
        raise ValueError(
            f"bloodhound scope must be one of "
            f"{', '.join(BLOODHOUND_SCOPES)} (got {scope!r})")

    questions = normalise_questions(
        options.get("questions", options.get("question")))
    for qid in questions:
        needed = QUESTIONS[qid]["min_scope"]
        if _SCOPE_RANK[scope] < _SCOPE_RANK[needed]:
            raise ValueError(
                f"{qid} ({QUESTIONS[qid]['question']}) needs a "
                f"{needed} collect — run one first (this run is "
                f"{scope})")

    confirmed = _as_bool(options.get(
        "bloodhound_confirmed", options.get("confirmed", False)))
    confirm_domain = str(
        options.get("bloodhound_confirm_domain")
        or options.get("confirm_domain") or "").strip()
    if scope == "deep":
        if not confirmed:
            raise ValueError(
                "a deep BloodHound collect requires confirmation "
                "(bloodhound_confirmed=true) — it contacts every "
                "computer in the domain and will appear in the "
                "domain's logs")
        expected = str(domain or "").strip()
        if not confirm_domain:
            raise ValueError(
                "a deep BloodHound collect requires "
                "bloodhound_confirm_domain naming the domain exactly")
        if expected and confirm_domain.lower().rstrip(".") != expected.lower().rstrip("."):
            raise ValueError(
                f"bloodhound_confirm_domain {confirm_domain!r} does "
                f"not name the run's domain {expected!r} exactly")

    computer = str(options.get("computer")
                   or options.get("target_computer") or "").strip()
    if computer and not DOMAIN_RE.match(computer.rstrip(".")):
        raise ValueError(f"not a valid computer name: {computer!r}")

    normalised = {
        "scope": scope,
        "collection_method": SCOPE_METHODS[scope],
        "questions": questions,
        "bloodhound_confirmed": confirmed,
        "bloodhound_confirm_domain": confirm_domain,
        "timeout_seconds": _clean_int(
            options.get("timeout_seconds", 0) or 0, "timeout_seconds"),
        "collect_throttle_ms": _clean_int(
            options.get("collect_throttle_ms",
                        options.get("throttle_ms", 0)) or 0,
            "collect_throttle_ms"),
    }
    if computer:
        normalised["computer"] = computer
    cred_id = str(options.get("credential_set_id")
                  or options.get("credential_id") or "").strip()
    if cred_id:
        normalised["credential_set_id"] = cred_id
    username = str(options.get("username") or "").strip()
    if username:
        normalised["username"] = username
    return normalised


def sensitive_questions(questions) -> list[str]:
    return [q for q in (questions or [])
            if QUESTIONS.get(str(q).upper(), {}).get("sensitive")]
