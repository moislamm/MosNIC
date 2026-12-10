"""NetExec tier policy + preset catalogue — the server-side
enforcement point the NetExec API and runner MUST call before
running anything (MosNIC 1.32.0, netexec-brief §2.5/§3).

Stdlib only, no backend/scanner imports (the metasploit_policy.py
shape), so the API schemas and scanner/netexec_runner.py share the
same rules without import cycles.

THREE TIERS (server-side, not UI labels):
- 'check' — read-only, no supplied login: fingerprint (P1), guest /
  blank share listing (P2), guest / blank login test (P4 — the login
  IS the test), signing / SMBv1 / spooler check (P8). Default.
- 'prove' — check + ONE supplied credential set tested/enumerated
  with (P3/P5/P7/P9/P10). Requires confirmation naming a target.
- 'full' — prove + the weak-password spray (P6) with lockout
  limits. Requires confirmation naming a target. Full is "more
  logins", never "more damage": everything in FORBIDDEN_FLAGS /
  FORBIDDEN_MODULES is refused in EVERY tier, including Advanced.

The preset catalogue is the allowlist: the API accepts preset ids
only; protocol/module/flags are chosen here + in the runner, never
by the user. A module not in ALLOWED_MODULES cannot be used by any
preset or Advanced edit (brief §3.4, last bullet).

Probe deviations from the brief, verified against NetExec 1.5.1
(see the design notes/netexec-13200/probe-notes.md):
- SMB '--groups' and '--smb-sessions' are [REMOVED] no-ops in 1.5.1
  and there is no SMB '--sessions' flag, so P3 runs
  '--users --local-groups' and P7 runs '--loggedon-users' only.
- The 'ldap-checker' module is a [REMOVED] no-op in 1.5.1 (LDAP
  signing/channel-binding now print in the host banner), and
  'pre2k' obtains Kerberos TGTs for pre-created computer accounts
  (credential material — forbidden by §3.4's dumping rule), so P9
  runs '--users --groups -M maq' only. Both names stay in
  FORBIDDEN_MODULES so Advanced cannot resurrect them.
- MSSQL has no '--windows-auth' flag in 1.5.1; P10 uses '-d
  <domain>' / '--local-auth' like the other protocols.

SECRETS: validate_netexec_request() normalises options but never
stores them. 'spray_passwords' in the returned dict is TRANSIENT —
the backend must never persist it on the run row (brief §7); it
travels as a Celery task arg to the runner only.
"""
from __future__ import annotations

import ipaddress
import re

NETEXEC_MODES = ("check", "prove", "full")
TIER_RANK = {"check": 0, "prove": 1, "full": 2}

# v1 protocols (brief §2.4). wmi/ftp/nfs/vnc are out of v1 and are
# refused as unknown here, never passed to the binary.
PROTOCOLS = ("smb", "winrm", "ldap", "rdp", "mssql", "ssh")

# The ONLY modules any preset may run (probed in 1.5.1, read-only
# checks). Everything else is refused, named or not.
ALLOWED_MODULES = ("spooler", "smbghost", "maq")

# Preset catalogue (brief §2.5.1). 'name' is the plain-language card
# title, 'risk' the card's risk label. needs_credential means the
# preset needs the one supplied credential set (username in options
# at creation, password transient at run time). P6 needs a user list
# + spray passwords instead of a single username, so it is False
# here and gated separately in validate_netexec_request().
PRESETS: dict[str, dict] = {
    "P1": {"name": "Quick Windows health check", "tier": "check",
           "protocols": ["smb"], "needs_credential": False,
           "risk": "Safe — reads only",
           "description": "Checks whether the computer answers Windows file sharing, and records its system, domain, signing and SMBv1 state."},
    "P2": {"name": "Find shares anyone can read", "tier": "check",
           "protocols": ["smb"], "needs_credential": False,
           "risk": "Safe — reads only",
           "description": "Lists shared folders that can be read with no login, or as guest."},
    "P3": {"name": "List users and admins", "tier": "prove",
           "protocols": ["smb"], "needs_credential": True,
           "risk": "Tries a login",
           "description": "Uses your login to list the computer's users and local groups, including who is a local admin."},
    "P4": {"name": "Check if guest / blank password works", "tier": "check",
           "protocols": ["smb"], "needs_credential": False,
           "risk": "Safe — reads only, but a positive is Critical",
           "description": "Tries logging in with no password and as guest. If either works, anyone on the network can log in."},
    "P5": {"name": "Test these logins I supplied", "tier": "prove",
           "protocols": ["smb", "winrm", "rdp", "mssql", "ssh"],
           "needs_credential": True,
           "risk": "Tries a login",
           "description": "Tests the login you supplied against each service the computer offers, and whether it is an admin."},
    "P6": {"name": "Check for weak / common passwords", "tier": "full",
           "protocols": ["smb", "winrm", "rdp", "ssh"],
           "needs_credential": False,
           "risk": "Can lock accounts — Full only, confirmation required",
           "description": "Tries common passwords against the accounts you list, with limits so accounts are not locked out."},
    "P7": {"name": "Check who can log on where", "tier": "prove",
           "protocols": ["smb"], "needs_credential": True,
           "risk": "Tries a login",
           "description": "Uses your login to list who is logged on to the computer."},
    "P8": {"name": "Check SMB signing, SMBv1 and the print spooler",
           "tier": "check", "protocols": ["smb"],
           "needs_credential": False, "risk": "Safe — reads only",
           "description": "Checks whether SMB signing is off, SMBv1 is still on, or the print spooler service is enabled."},
    "P9": {"name": "Check the domain for common mistakes", "tier": "prove",
           "protocols": ["ldap"], "needs_credential": True,
           "risk": "Tries a login",
           "description": "Uses your login to list domain users and groups and check domain settings such as the machine-account quota."},
    "P10": {"name": "Check SQL Server logins", "tier": "prove",
            "protocols": ["mssql"], "needs_credential": True,
            "risk": "Tries a login",
            "description": "Tests whether the login you supplied works on SQL Server, and whether it is a sysadmin."},
}

PRESET_TIER = {pid: spec["tier"] for pid, spec in PRESETS.items()}

# Default spray lockout limits (brief §3.5). Defaults, not caps —
# the user may raise them in Advanced, with the warning shown.
DEFAULT_GFAIL_LIMIT = 3
DEFAULT_UFAIL_LIMIT = 3
DEFAULT_FAIL_LIMIT = 10

# FORBIDDEN in every tier, including Full and Advanced (brief §3.4).
# Credential dumping, remote execution, coercion, relay, hash login,
# writing to the target, and the other credential-material paths
# 1.5.1 exposes. The runner never builds an argv containing any of
# these; tests assert that for every preset.
FORBIDDEN_FLAGS = (
    # Credential dumping, in any form.
    "--sam", "--lsa", "--ntds", "--kerberos-keys", "--dpapi",
    "--sccm", "--history", "--pvk", "--list-snapshots",
    "--asreproast", "--kerberoasting", "--kerberoast",
    "--kerberoast-account", "--no-preauth-targets",
    "--gmsa", "--gmsa-convert-id", "--gmsa-decrypt-lsa", "--laps",
    # Remote execution / lateral movement, in any form.
    "-x", "-X", "--exec-method", "--taskkill", "--tasklist",
    "--wmi-query", "--query", "-q",
    # Relay tooling.
    "--gen-relay-list",
    # Hash / key / certificate login (out of v1).
    "-H", "--hash", "--aeskey", "--pfx-cert", "--pfx-base64",
    "--pfx-pass", "--pem-cert", "--pem-key", "--key-file",
    "-k", "--kerberos", "--use-kcache", "--kdchost",
    # Writing to (or reading files off) the target.
    "--put-file", "--get-file", "--mkfile", "--append-host",
    "--generate-hosts-file", "--generate-krb5-file",
    "--generate-tgt", "--generate-st", "--delegate",
    "--delegate-spn", "--users-export", "--spider",
    "--spider-folder", "--dir", "--screenshot", "--nla-screenshot",
    # BloodHound collection (out of v1), obfuscation, sudo probing.
    "--bloodhound", "--collection", "--obfs", "--amsi-bypass",
    "--force-ps32", "--clear-obfscripts", "--sudo-check",
    "--sudo-check-method", "--rid-brute",
)

# Module names refused by name (brief §3.4 + the 1.5.1 module list).
# Any module outside ALLOWED_MODULES is refused anyway; this tuple
# exists so the refusal names the dangerous ones plainly and tests
# can assert none of them ever reaches an argv.
FORBIDDEN_MODULES = (
    # Credential dumping / retrieval.
    "lsassy", "nanodump", "backup_operator", "gpp_password",
    "gpp_autologin", "sccm", "sccm-recon6", "dpapi_hash",
    "eventlog_creds", "firefox", "handlekatz", "procdump",
    "ntdsutil", "ntds-dump-raw", "masky", "mobaxterm", "mremoteng",
    "msol", "notepad", "notepad++", "powershell_history", "putty",
    "rdcman", "reg-winlogon", "security-questions", "snipped",
    "teams_localdb", "veeam", "vnc", "wam", "wdigest", "wifi",
    "winscp", "aws-credentials", "iis", "keepass_discover",
    "keepass_trigger", "laps", "get-userpassword",
    "get-unixuserpassword", "get-desc-users", "get-info-users",
    "user-desc", "pre2k", "timeroast", "hash_spider",
    # Remote execution / lateral movement / account creation.
    "drop-sc", "drop-library-ms", "runasppl", "add-computer",
    "change-password", "empire_exec", "met_inject", "schtask_as",
    "impersonate", "exec_on_link", "link_enable_cmdshell",
    "link_xpcmd", "enable_cmdshell", "mssql_priv", "raisechild",
    "remote-uac", "web_delivery", "scuffy", "slinky", "shadowrdp",
    # Coercion attacks.
    "coerce_plus", "petitpotam", "printerbug", "dfscoerce",
    "shadowcoerce", "efsr_spray", "spooler-trigger",
    "spooler_trigger", "mssql_coerce", "webdav",
    # Removed/no-op in 1.5.1 — refused so Advanced cannot resurrect
    # a dead check and report it as done.
    "ldap-checker",
    # Spidering shares (reads file contents — not a preset).
    "spider_plus",
)

_FORBIDDEN_FLAG_SET = frozenset(f.lower() for f in FORBIDDEN_FLAGS)
_FORBIDDEN_MODULE_SET = frozenset(
    m.lower().replace("-", "_") for m in FORBIDDEN_MODULES)
_ALLOWED_MODULE_SET = frozenset(ALLOWED_MODULES)

_JITTER_RE = re.compile(r"^(\d+)(?:-(\d+))?$")


def _is_forbidden_flag_token(token: str) -> str | None:
    """Return the forbidden flag a token carries, else None. Catches
    '--sam', '--sam=secdump', '-xwhoami' and '-H<hash>' shapes."""
    t = token.strip().lower()
    if t in _FORBIDDEN_FLAG_SET:
        return t
    if "=" in t and t.split("=", 1)[0] in _FORBIDDEN_FLAG_SET:
        return t.split("=", 1)[0]
    for short in ("-x", "-X", "-H", "-k", "-q"):
        if t.startswith(short.lower()) and len(t) > 2 and not t.startswith("--"):
            # '-x'/'-X' are case-sensitive in nxc; compare raw token.
            if token.strip().startswith(short):
                return short
    return None


def _scan_forbidden(value, path: str = "options") -> None:
    """Refuse any forbidden flag/module anywhere in options/advanced
    (keys and string values, recursively). Plain message naming the
    item — the API turns this into a 422."""
    if isinstance(value, dict):
        for key, val in value.items():
            _scan_forbidden(str(key), path)
            _scan_forbidden(val, path)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_forbidden(item, path)
    elif isinstance(value, str):
        token = value.strip()
        flag = _is_forbidden_flag_token(token)
        if flag:
            raise ValueError(
                f"NetExec flag {flag!r} is forbidden in every tier — "
                "MosNIC tests logins and reads only; it never dumps "
                "credentials, runs code, coerces or relays")
        # A value like 'lsassy' or '-M lsassy' naming a module.
        for word in re.split(r"[\s,;]+", token):
            if word.lower().replace("-", "_") in _FORBIDDEN_MODULE_SET:
                raise ValueError(
                    f"NetExec module {word!r} is forbidden in every "
                    "tier — MosNIC tests logins and reads only; it "
                    "never dumps credentials, runs code, coerces or "
                    "relays")


def _check_module_names(names) -> list[str]:
    """Validate explicitly named modules against the allowlist."""
    out = []
    for name in names or []:
        module = str(name).strip()
        if not module:
            continue
        if module.lower().replace("-", "_") in _FORBIDDEN_MODULE_SET:
            raise ValueError(
                f"NetExec module {module!r} is forbidden in every tier")
        if module not in _ALLOWED_MODULE_SET:
            raise ValueError(
                f"unknown NetExec module {module!r} — only "
                f"{', '.join(ALLOWED_MODULES)} may run, as part of a "
                "preset")
        out.append(module)
    return out


def confirm_target_matches(confirm_target: str | None,
                           targets: list[str]) -> bool:
    """True when the confirmation names one of the run's targets:
    exact string match, or an IP contained in a target CIDR (the
    metasploit_policy shape)."""
    if not confirm_target or not targets:
        return False
    ct = confirm_target.strip()
    if ct in [str(t).strip() for t in targets]:
        return True
    try:
        addr = ipaddress.ip_address(ct)
    except ValueError:
        return False
    for t in targets:
        try:
            if addr in ipaddress.ip_network(str(t).strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def _clean_str_list(value, field: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{field} must be a list")
    out: list[str] = []
    for item in value:
        text = str(item).strip()
        if text and text not in out:
            out.append(text)
    return out


def _clean_int(value, field: str, *, minimum: int) -> int:
    if isinstance(value, bool) or value is None:
        raise ValueError(f"{field} must be a whole number")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{field} must be a whole number") from None
    if number < minimum:
        raise ValueError(f"{field} must be at least {minimum}")
    return number


def validate_netexec_request(options: dict,
                             targets: list[str]) -> dict:
    """Validate + normalise a NetExec run request (API + runner
    share this). Raises ValueError with a plain message on any
    violation; returns the normalised options dict.

    Options shape: {presets, tier, confirmed, confirm_target,
    username?, domain?, local_auth, user_list, spray_passwords
    (transient — never persisted), threads?, timeout_seconds?,
    gfail_limit, ufail_limit, fail_limit, jitter?,
    continue_on_success, advanced?}. Advanced may carry threads /
    timeout_seconds / spray limits / jitter / continue_on_success
    overrides; it never changes which preset runs and never unlocks
    a tier.
    """
    if not isinstance(options, dict):
        raise ValueError("NetExec options must be an object")
    targets = [str(t).strip() for t in (targets or []) if str(t).strip()]
    if not targets:
        raise ValueError("pick at least one computer to test")

    # Forbidden flags/modules anywhere, before anything else — a
    # request naming one is refused however it is dressed up.
    _scan_forbidden(options)

    advanced = options.get("advanced") or {}
    if not isinstance(advanced, dict):
        raise ValueError("advanced options must be an object")

    def pick(field, default=None):
        if field in options and options[field] is not None:
            return options[field]
        if field in advanced and advanced[field] is not None:
            return advanced[field]
        return default

    # Presets.
    presets = _clean_str_list(options.get("presets"), "presets")
    presets = [p.upper() for p in presets]
    if not presets:
        raise ValueError("pick at least one check to run")
    for preset in presets:
        if preset not in PRESETS:
            raise ValueError(
                f"unknown NetExec preset {preset!r} — pick from "
                f"{', '.join(PRESETS)}")

    # Explicitly named protocols/modules (Advanced preview shape):
    # unknown ones are refused, never passed through.
    for field in ("protocol", "protocols"):
        named = _clean_str_list(pick(field), field)
        for protocol in named:
            if protocol.lower() not in PROTOCOLS:
                raise ValueError(
                    f"unknown NetExec protocol {protocol!r} — v1 "
                    f"covers {', '.join(PROTOCOLS)}")
    for field in ("module", "modules"):
        _check_module_names(_clean_str_list(pick(field), field))

    # Tier + preset-tier gate.
    tier = str(pick("tier", "check") or "check").strip().lower()
    if tier not in NETEXEC_MODES:
        raise ValueError(
            f"NetExec tier must be one of {', '.join(NETEXEC_MODES)}")
    for preset in presets:
        preset_tier = PRESET_TIER[preset]
        if TIER_RANK[preset_tier] > TIER_RANK[tier]:
            raise ValueError(
                f"preset {preset} ({PRESETS[preset]['name']}) needs "
                f"the {preset_tier} tier — this run is {tier}")

    # Confirmation gate (prove/full).
    confirmed = bool(pick("confirmed", False))
    confirm_target = pick("confirm_target")
    confirm_target = str(confirm_target).strip() if confirm_target else None
    if tier in ("prove", "full"):
        if not confirmed:
            raise ValueError(
                f"the {tier} tier tries logins on the computers you "
                "picked — confirm that is what you want first")
        if not confirm_target:
            raise ValueError(
                f"the {tier} tier needs you to type one of the "
                "target computers to confirm")
        if not confirm_target_matches(confirm_target, targets):
            raise ValueError(
                f"confirmation {confirm_target!r} does not name one "
                f"of the targets {targets!r} — type the exact "
                "computer you confirmed")

    # Credential shape.
    username = pick("username")
    username = str(username).strip() if username else None
    domain = pick("domain")
    domain = str(domain).strip() if domain else None
    local_auth = bool(pick("local_auth", False))
    if local_auth and domain:
        raise ValueError(
            "pick either a domain account or a local account, not both")
    if any(PRESETS[p]["needs_credential"] for p in presets) and not username:
        raise ValueError(
            "these checks need a login — add a username (the "
            "password is supplied separately and never stored)")

    # Spray shape (P6): Full only (tier gate above), user list +
    # spray passwords required. spray_passwords is transient.
    user_list = _clean_str_list(pick("user_list"), "user_list")
    spray_passwords = pick("spray_passwords") or []
    if isinstance(spray_passwords, str):
        spray_passwords = [spray_passwords]
    if not isinstance(spray_passwords, (list, tuple)):
        raise ValueError("spray_passwords must be a list")
    spray_passwords = [str(p) for p in spray_passwords if str(p) != ""]
    if "P6" in presets:
        if tier != "full":
            raise ValueError(
                "checking for weak passwords needs the full tier")
        if not user_list:
            raise ValueError(
                "checking for weak passwords needs a list of "
                "accounts to test")
        if not spray_passwords:
            raise ValueError(
                "checking for weak passwords needs at least one "
                "password to try")

    # Numeric parameters (defaults are the §3.5 lockout limits).
    threads = pick("threads")
    threads = _clean_int(threads, "threads", minimum=1) \
        if threads is not None else None
    timeout = pick("timeout_seconds")
    timeout = _clean_int(timeout, "timeout_seconds", minimum=0) \
        if timeout is not None else None
    gfail = _clean_int(pick("gfail_limit", DEFAULT_GFAIL_LIMIT),
                       "gfail_limit", minimum=1)
    ufail = _clean_int(pick("ufail_limit", DEFAULT_UFAIL_LIMIT),
                       "ufail_limit", minimum=1)
    fail = _clean_int(pick("fail_limit", DEFAULT_FAIL_LIMIT),
                      "fail_limit", minimum=1)
    jitter = pick("jitter")
    if jitter is not None:
        jitter = str(jitter).strip()
        match = _JITTER_RE.match(jitter)
        if not match or (match.group(2)
                         and int(match.group(2)) <= int(match.group(1))):
            raise ValueError(
                "jitter must be a delay in seconds, like '5' or '5-10'")

    return {
        "presets": presets,
        "tier": tier,
        "confirmed": confirmed,
        "confirm_target": confirm_target,
        "username": username,
        "domain": domain,
        "local_auth": local_auth,
        "user_list": user_list,
        # TRANSIENT ONLY — never persist on the run row (brief §7).
        "spray_passwords": spray_passwords,
        "threads": threads,
        "timeout_seconds": timeout,
        "gfail_limit": gfail,
        "ufail_limit": ufail,
        "fail_limit": fail,
        "jitter": jitter,
        "continue_on_success": bool(pick("continue_on_success", False)),
        "advanced": dict(advanced),
    }


# Own-LAN allowlist (brief §0.3/§3.3): NetExec only ever targets
# private address space — RFC1918 plus CGNAT (tailnet) — regardless
# of the general scan scope settings. Loopback, link-local,
# multicast, reserved and public addresses are refused.
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "100.64.0.0/10", "fd00::/8"))


def _ip_is_private(ip) -> bool:
    return any(ip in net for net in _PRIVATE_NETS)


def validate_netexec_targets(targets, resolver=None) -> None:
    """Raise ValueError unless every target is private-LAN only.

    IP literals and CIDRs are checked directly; hostnames are
    resolved (injectable resolver for tests) and every resolved
    address must be private. An unresolvable hostname is refused —
    NetExec never guesses where a credential might be sent.
    """
    import socket
    for raw in targets or []:
        target = str(raw).strip()
        if not target:
            continue
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            net = None
        if net is not None and ("/" in target or
                                _is_ip_literal(target)):
            if not any(net.subnet_of(p) for p in _PRIVATE_NETS
                       if net.version == p.version):
                raise ValueError(
                    f"NetExec only runs against your own LAN — "
                    f"{target!r} is not a private address")
            continue
        host = target.split(":")[0]
        try:
            if resolver is not None:
                addrs = resolver(host)
            else:
                addrs = [info[4][0] for info in
                         socket.getaddrinfo(host, None)]
        except Exception:
            addrs = []
        if not addrs:
            raise ValueError(
                f"NetExec only runs against your own LAN — "
                f"{target!r} does not resolve to a private address")
        for addr in addrs:
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError:
                raise ValueError(
                    f"NetExec only runs against your own LAN — "
                    f"{target!r} resolves outside it")
            if not _ip_is_private(ip):
                raise ValueError(
                    f"NetExec only runs against your own LAN — "
                    f"{target!r} resolves to {addr}, which is not "
                    f"a private address")


def _is_ip_literal(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False
