"""NetExec 1.5.1 runner (MosNIC 1.32.0, netexec-brief §2/§3).

Install: pinned git tag v1.5.1 (commit c7dc286) in a python3.11
venv at /opt/netexec in the scanner image, dependencies constrained
to the tag's poetry.lock (unconstrained installs drift and break:
dploot 4.x removed dploot.lib.smb, which kills the SMB protocol at
import — probed 2026-12-07, see probe-notes.md). Binary symlinked
to /usr/local/bin/nxc; NETEXEC_PATH overrides.

Safety shape (brief §3, non-negotiable):
- Presets only. build_argv() maps a preset id to a fixed argv; the
  user never supplies a flag, module or protocol string that reaches
  the binary. scanner/netexec_policy.py is re-validated per preset
  phase at execution time, and scope is re-validated BEFORE any argv
  carrying a password is built.
- Credentials arrive as a transient dict (never persisted by the
  backend), are passed as argv list elements only (never shell),
  and are scrubbed from every stored byte: nxc echoes
  'DOMAIN\\user:password' on success AND failure lines, so captured
  output is redacted with the exact secret values before parsing
  rows are stored or the raw log is written.
- Per-run NXC_PATH temp dir (nxc's own credential/host database
  lives there), deleted in finally — MosNIC's results table is the
  only durable store (brief §2.1/§7).
- Fail loud: binary missing, every target unreachable, or no
  parseable output at all FAILS the run with the reason named.
  Login failures are results, not failures (brief §2.6). NetExec's
  exit code is not trusted on its own ('--version' even exits 1);
  runs are judged by parsed output.
- A username/password that names an existing file on the scanner
  is refused: nxc treats -u/-p values that are files as credential
  files, which must never happen with a typed-in credential.

Output shapes parsed here were verified against the 1.5.1 source
and binary probe (probe-notes.md): prefix columns
'PROTO host port hostname', then [*] banner / [+] success /
[-] failure / highlight table rows. ANSI colour codes are stripped
before parsing (nxc colours signing/SMBv1/Pwn3d markers).
"""
from __future__ import annotations

import os
import re
import shutil
import tempfile
import threading
from pathlib import Path

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, _env, cancel_run,
    check_cancelled, engine_setting, fail_run, finish_run, load_run,
    record_engine_version, run_process, scrub_secrets, start_run,
    store_findings_for_engine, store_results,
)
from scanner.netexec_policy import (
    FORBIDDEN_FLAGS, FORBIDDEN_MODULES, PRESETS,
    validate_netexec_request,
    validate_netexec_targets,
)

_ensure_project_root()

NETEXEC_VERSION = "1.5.1"

# Serialises NetExec runs within one worker process: NXC_PATH is
# passed via the process environment (engine_common.run_process has
# no env parameter), so two concurrent runs must not share it.
_RUN_LOCK = threading.Lock()

PROTOCOL_PORTS = {"smb": 445, "winrm": 5985, "ldap": 389,
                  "rdp": 3389, "mssql": 1433, "ssh": 22}

# Finding templates (brief §2.7). No CVE, no CVSS — ever.
# template_id -> (severity, name, plain_summary, remediation)
FINDING_TEMPLATES = {
    "netexec-guest-access": (
        "critical", "Guest login works with no password",
        "Anyone on the network can log in as guest — no password needed.",
        "Disable the guest account and guest share access."),
    "netexec-blank-password": (
        "critical", "An account accepts a blank password",
        "An account on this computer accepts a blank password.",
        "Set a password on the account; disable it if it is unused."),
    "netexec-share-readable": (
        "high", "A shared folder can be read",
        "A shared folder on this computer can be read by this login.",
        "Restrict the share to the users who need it."),
    "netexec-share-writable": (
        "high", "A shared folder can be written to",
        "A shared folder on this computer can be written to by this login.",
        "Remove write access; check what was placed there."),
    "netexec-weak-password": (
        "critical", "A weak password was guessed",
        "A password on this account is on the common-password list — it was guessed.",
        "Change the password to a long, unique one, and check the account is not locked."),
    "netexec-admin-access": (
        "high", "This login is an administrator here",
        "This login is an administrator on this computer.",
        "Check whether that account should be an admin here; remove it if not."),
    "netexec-smb-signing-off": (
        "high", "SMB signing is off",
        "SMB signing is off — logins on this computer can be relayed to it.",
        "Turn SMB signing on (required, not just enabled)."),
    "netexec-smbv1-enabled": (
        "high", "SMBv1 is still on",
        "SMBv1 is still on — old, unpatched and wormable.",
        "Turn SMBv1 off."),
    "netexec-spooler-enabled": (
        "medium", "The print spooler is on",
        "The print spooler is on — this computer can be tricked into giving up logins.",
        "Turn the spooler off if nothing prints from this computer."),
    "netexec-rdp-nla-off": (
        "high", "Remote Desktop has no Network Level Authentication",
        "Remote Desktop lets logins in without Network Level Authentication.",
        "Turn NLA on for RDP."),
    "netexec-mssql-sa-login": (
        "high", "The SQL Server 'sa' login works",
        "The 'sa' SQL Server login works with this password.",
        "Disable 'sa' or give it a long, unique password."),
    "netexec-ldap-misconfig": (
        "medium", "A domain setting is wrong",
        "A domain setting is wrong (for example, anyone can join computers to the domain).",
        "Fix the named setting — the finding names which one."),
}


def netexec_bin() -> str:
    return _env("NETEXEC_PATH", "nxc")


def preset_phases(preset: str) -> list[str | None]:
    """Invocation variants a preset needs, in order. P2/P4 try the
    null login then guest; P9 needs two invocations because nxc
    runs modules INSTEAD OF command arguments when -M is present
    (connection.proto_flow), so '--users --groups' and '-M maq'
    cannot share one argv."""
    if preset in ("P2", "P4"):
        return ["null", "guest"]
    if preset == "P9":
        return ["enumerate", "maq"]
    return [None]


def _check_credential_value(value: str, field: str) -> str:
    value = str(value)
    if value.startswith("-") and value != "":
        raise ValueError(
            f"{field} starting with '-' cannot be passed to NetExec "
            "safely — choose a different value")
    if value and os.path.isfile(value):
        raise ValueError(
            f"{field} names a file on the scanner — NetExec would "
            "read it as a credential file, so this is refused")
    return value


def build_argv(preset: str, protocol: str, target: str,
               options: dict, credential: dict | None,
               variant: str | None = None) -> list[str]:
    """Pure preset -> argv mapping. Never contains a forbidden flag
    or module (asserted in tests for every preset/protocol/variant).

    options is the normalised dict from validate_netexec_request();
    credential is the transient {username, password, domain,
    local_auth} dict or None. For P6 the spray user list/passwords
    come from options (transient, never persisted)."""
    options = options or {}
    if preset not in PRESETS:
        raise ValueError(f"unknown NetExec preset {preset!r}")
    spec = PRESETS[preset]
    if protocol not in spec["protocols"]:
        raise ValueError(
            f"preset {preset} does not run over {protocol!r} "
            f"(it uses {', '.join(spec['protocols'])})")
    if variant is None:
        variant = preset_phases(preset)[0]
    if variant not in preset_phases(preset):
        raise ValueError(f"unknown variant {variant!r} for preset {preset}")

    argv = [netexec_bin(), protocol, str(target), "--no-progress"]
    if options.get("threads"):
        argv += ["-t", str(int(options["threads"]))]
    if options.get("timeout_seconds"):
        argv += ["--timeout", str(int(options["timeout_seconds"]))]
    if options.get("jitter"):
        argv += ["--jitter", str(options["jitter"])]

    def add_credential() -> None:
        if not credential or not credential.get("username"):
            raise ValueError(
                f"preset {preset} needs a login — no credential was "
                "supplied for this run")
        username = _check_credential_value(credential["username"],
                                           "username")
        password = _check_credential_value(
            credential.get("password") or "", "password")
        argv.extend(["-u", username, "-p", password])
        # Domain/local-auth: ssh has neither flag in 1.5.1.
        if protocol != "ssh":
            if credential.get("local_auth") or options.get("local_auth"):
                argv.append("--local-auth")
            elif credential.get("domain") or options.get("domain"):
                argv.extend(["-d", str(credential.get("domain")
                                       or options["domain"])])

    if preset == "P1":
        pass  # fingerprint only; banner does null/guest checks itself
    elif preset == "P2":
        user = "" if variant == "null" else "guest"
        argv += ["-u", user, "-p", "", "--shares"]
    elif preset == "P3":
        add_credential()
        # '--groups' is a [REMOVED] no-op on SMB in 1.5.1 (moved to
        # LDAP); local groups are the SMB-side enumeration.
        argv += ["--users", "--local-groups"]
    elif preset == "P4":
        user = "" if variant == "null" else "guest"
        argv += ["-u", user, "-p", ""]
    elif preset == "P5":
        add_credential()
        if protocol == "smb":
            argv.append("--shares")
    elif preset == "P6":
        users = [_check_credential_value(u, "username")
                 for u in (options.get("user_list") or [])]
        passwords = [_check_credential_value(p, "password")
                     for p in (options.get("spray_passwords") or [])]
        if not users or not passwords:
            raise ValueError(
                "preset P6 needs a user list and spray passwords")
        argv += ["-u", *users, "-p", *passwords]
        if protocol != "ssh":
            if options.get("local_auth"):
                argv.append("--local-auth")
            elif options.get("domain"):
                argv += ["-d", str(options["domain"])]
        argv += ["--gfail-limit", str(int(options.get("gfail_limit", 3))),
                 "--ufail-limit", str(int(options.get("ufail_limit", 3))),
                 "--fail-limit", str(int(options.get("fail_limit", 10)))]
        if options.get("continue_on_success"):
            argv.append("--continue-on-success")
    elif preset == "P7":
        add_credential()
        # No '--sessions' flag exists on SMB in 1.5.1 and
        # '--smb-sessions' is [REMOVED]; logged-on users is the
        # session evidence that remains.
        argv.append("--loggedon-users")
    elif preset == "P8":
        argv += ["-M", "spooler", "-M", "smbghost"]
    elif preset == "P9":
        add_credential()
        if variant == "maq":
            argv += ["-M", "maq"]
        else:
            argv += ["--users", "--groups"]
    elif preset == "P10":
        add_credential()  # no '--windows-auth' in 1.5.1; -d/--local-auth

    # Defence in depth: the mapping above is fixed, but refuse to
    # hand back an argv carrying anything forbidden, whatever a
    # future edit does to it. Credential VALUES are skipped by
    # position only where they follow -u/-p (a password that happens
    # to read '--sam' is already refused by _check_credential_value).
    for token in argv:
        if token in FORBIDDEN_FLAGS or token in FORBIDDEN_MODULES:
            raise ValueError(
                f"refusing to build a NetExec command containing "
                f"forbidden item {token!r}")
    return argv


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
# Prefix columns: 'SMB  192.168.1.10  445  HOSTNAME  <msg>' — module
# lines use the module name (upper-case) in the first column.
_LINE_RE = re.compile(
    r"^(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(.*)$")
_BANNER_RE = re.compile(
    r"^\[\*\]\s+(.*?)\s*\(name:([^)]*)\)\s*\(domain:([^)]*)\)\s*(.*)$")
_LOGIN_OK_RE = re.compile(r"^\[\+\]\s+(\S*?)\\([^:\s]+)(?::(.*))?$")
_LOGIN_FAIL_RE = re.compile(
    r"^\[-\]\s+(\S*?)\\([^:\s]+)(?::(\S+))?\s+(STATUS_\S+|.*)$")
_SHARE_HEADER = "Enumerated shares"
_USER_TABLE_HEADER = "-Username-"
_GROUP_TABLE_HEADER = "-Group-"
_LOCAL_GROUP_RE = re.compile(r"^(\d+)\s+-\s+(.+)$")
_LOGGEDON_RE = re.compile(r"^(\S+)\\(\S+)\s+logon_server:\s*(\S*)")
_MAQ_RE = re.compile(r"MachineAccountQuota:\s*(\d+)")
_UNREACHABLE_MARKERS = (
    "connection refused", "timed out", "timeout", "no route",
    "network is unreachable", "connection reset", "broken pipe",
    "failed to connect", "error resolving", "name or service not known",
    "connection to", "rpc_s_access_denied",
)


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text or "")


def _bool_marker(text: str, name: str) -> bool | None:
    match = re.search(rf"\({re.escape(name)}:(True|False)\)", text)
    return None if not match else match.group(1) == "True"


def parse_netexec_output(text: str, protocol: str) -> list[dict]:
    """Parse nxc stdout into result rows {kind, value, source,
    extra} with kinds host/share/user/group/session/login/finding
    (brief §2.6). Pure and unit-testable; the caller scrubs secrets
    from the text BEFORE calling this, and login rows never carry
    the password nxc echoes after 'user:'.

    'finding' rows here are parser-level facts (extra.template_id);
    the runner turns them into vulnerability findings via
    findings_from_rows(). Host rows carry signing/smbv1/nla facts
    the runner also maps to findings."""
    rows: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str, extra: dict) -> None:
        value = str(value).strip()
        if not value:
            return
        key = (kind, value)
        if key in seen:
            # Merge facts into the first row (e.g. admin learned
            # after the host row was emitted).
            for row in rows:
                if (row["kind"], row["value"]) == key:
                    for k, v in extra.items():
                        if v not in (None, "", False) or k not in row["extra"]:
                            row["extra"][k] = v
                    break
            return
        seen.add(key)
        rows.append({"kind": kind, "value": value, "source": "netexec",
                     "extra": scrub_secrets(dict(extra))})

    section = None  # shares | users | groups | local_groups | loggedon
    for raw in _strip_ansi(text).splitlines():
        line = raw.rstrip()
        match = _LINE_RE.match(line.strip())
        if not match:
            continue
        _proto_col, host, _port, _hostname, msg = match.groups()
        msg = msg.strip()
        if not msg:
            continue

        banner = _BANNER_RE.match(msg)
        if banner:
            section = None
            os_name, name, domain, rest = banner.groups()
            extra = {"protocol": protocol, "os": os_name.strip(),
                     "hostname": name, "domain": domain,
                     "signing": _bool_marker(rest, "signing"),
                     "smbv1": _bool_marker(rest, "SMBv1"),
                     "null_session": _bool_marker(rest, "Null Auth"),
                     "guest_session": _bool_marker(rest, "Guest Auth"),
                     "admin": False}
            nla = re.search(r"\(nla:(True|False)\)", rest)
            if nla:
                extra["nla"] = nla.group(1) == "True"
            ldap_signing = re.search(r"\(signing:(Enforced|None)\)", rest)
            if ldap_signing:
                extra["signing"] = ldap_signing.group(1) == "Enforced"
            add("host", host, extra)
            continue
        if msg.startswith("[*]") and protocol == "ssh":
            section = None
            add("host", host, {"protocol": protocol,
                               "os": msg[3:].strip(), "admin": False})
            continue

        if msg.startswith("[+]"):
            section = None
            body = msg[3:].strip()
            login = _LOGIN_OK_RE.match(msg)
            ssh_login = re.match(r"^\[\+\]\s+([^:\\s]+):", msg) \
                if protocol == "ssh" else None
            if ssh_login:
                user = ssh_login.group(1)
                admin = "(Pwn3d!)" in body
                add("login", f"{host} {user} {protocol}",
                    {"protocol": protocol, "host": host,
                     "username": user, "domain": "",
                     "success": True, "admin": admin, "guest": False})
                continue
            if body.startswith("\\:") or body.startswith("\\ "):
                # Null-session login: '[+] \: (Guest)' shape.
                add("login", f"{host} \\ {protocol}",
                    {"protocol": protocol, "host": host,
                     "username": "", "domain": "",
                     "success": True, "admin": "(Pwn3d!)" in body,
                     "guest": "(Guest)" in body})
                continue
            if login and "\\" in body:
                domain, user, _secret = login.groups()
                admin = "(Pwn3d!)" in body
                guest = "(Guest)" in body
                add("login", f"{host} {domain}\\{user} {protocol}",
                    {"protocol": protocol, "host": host,
                     "username": user, "domain": domain,
                     "success": True, "admin": admin, "guest": guest})
                if admin:
                    add("host", host, {"protocol": protocol,
                                       "admin": True})
                continue
            if "Enumerated local groups" in body:
                section = "local_groups"
                continue
            if "Pre-created computer account" in body:
                continue  # pre2k is forbidden; never a result we keep
            continue

        if msg.startswith("[-]"):
            section = None
            ssh_fail = re.match(r"^\[-\]\s+([^:\\s]+):", msg) \
                if protocol == "ssh" else None
            if ssh_fail:
                user = ssh_fail.group(1)
                add("login", f"{host} {user} {protocol}",
                    {"protocol": protocol, "host": host,
                     "username": user, "domain": "",
                     "success": False, "admin": False, "guest": False})
                continue
            login = _LOGIN_FAIL_RE.match(msg)
            if login and "\\" in msg:
                domain, user, _secret, _err = login.groups()
                # '[REMOVED] ...' and module failures are not logins.
                if user and not msg.startswith("[-] ["):
                    add("login", f"{host} {domain}\\{user} {protocol}",
                        {"protocol": protocol, "host": host,
                         "username": user, "domain": domain,
                         "success": False, "admin": False,
                         "guest": user.lower() == "guest"})
            continue

        # Highlight table rows and module output (no [*]/[+]/[-]).
        if _SHARE_HEADER in msg:
            section = "shares"
            continue
        if msg.startswith("Share") and "Permissions" in msg:
            section = "shares"
            continue
        if _USER_TABLE_HEADER in msg:
            section = "users"
            continue
        if _GROUP_TABLE_HEADER in msg:
            section = "groups"
            continue
        if "Enumerated" in msg and "local users" in msg:
            section = "users"
            continue
        if set(msg) <= {"-", " "}:
            continue
        if "Spooler service enabled" in msg:
            add("finding", host,
                {"protocol": protocol, "host": host,
                 "template_id": "netexec-spooler-enabled"})
            continue
        if "Potentially vulnerable to SMBGhost" in msg:
            add("finding", host,
                {"protocol": protocol, "host": host,
                 "template_id": "netexec-smbghost",
                 "detail": "SMB dialect 3.1.1 with compression "
                           "(SMBGhost indicator, CVE-2020-0796)"})
            continue
        maq = _MAQ_RE.search(msg)
        if maq:
            quota = int(maq.group(1))
            add("finding", host,
                {"protocol": protocol, "host": host,
                 "template_id": "netexec-ldap-misconfig",
                 "detail": f"MachineAccountQuota is {quota}",
                 "machine_account_quota": quota,
                 "misconfigured": quota > 0})
            continue
        loggedon = _LOGGEDON_RE.match(msg)
        if loggedon and "logon_server" in msg:
            domain, user, server = loggedon.groups()
            add("session", f"{host} {domain}\\{user}",
                {"protocol": protocol, "host": host,
                 "username": user, "domain": domain,
                 "logged_on": True, "logon_server": server})
            continue

        if section == "shares":
            parts = re.split(r"\s{2,}", msg)
            if len(parts) >= 2 and parts[0] not in ("Share", "-----"):
                name = parts[0].strip()
                perms = parts[1].strip().upper()
                access = ("write" if "WRITE" in perms else
                          "read" if "READ" in perms else "none")
                add("share", f"\\\\{host}\\{name}",
                    {"protocol": protocol, "host": host,
                     "access": access, "guest": False,
                     "remark": parts[2].strip() if len(parts) > 2 else ""})
            continue
        if section == "users":
            # Fixed-width table: username<30 last-pw-set<20 badpw<9 desc
            user = msg[:30].strip()
            if user and not user.startswith("-"):
                add("user", user,
                    {"protocol": protocol, "host": host,
                     "admin": False, "groups": []})
            continue
        if section == "groups":
            group = msg[:40].strip()
            if group and not group.startswith("-"):
                add("group", group,
                    {"protocol": protocol, "host": host, "members": []})
            continue
        if section == "local_groups":
            local = _LOCAL_GROUP_RE.match(msg)
            if local:
                add("group", local.group(2).strip(),
                    {"protocol": protocol, "host": host,
                     "rid": int(local.group(1)), "members": []})
            continue
    return rows


def findings_from_rows(rows: list[dict], *, preset: str,
                       protocol: str) -> list[dict]:
    """Map parsed rows to vulnerability-finding dicts for
    store_findings_for_engine(source='netexec') — brief §2.7
    templates, MosNIC-assigned severity, no CVE/CVSS. A failed
    login is never a finding."""
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def emit(template_id: str, host: str, detail: str = "") -> None:
        if template_id not in FINDING_TEMPLATES or not host:
            return
        if (template_id, host) in seen:
            return
        seen.add((template_id, host))
        severity, name, plain, remediation = FINDING_TEMPLATES[template_id]
        findings.append({
            "template_id": template_id, "severity": severity,
            "name": name, "host": host,
            "port": PROTOCOL_PORTS.get(protocol),
            "protocol": "tcp",
            "description": plain + (f" ({detail})" if detail else ""),
            "matched_at": host, "remediation": remediation,
            "plain_summary": plain, "module": f"netexec-{preset.lower()}",
        })

    for row in rows or []:
        extra = row.get("extra") or {}
        host = extra.get("host") or (
            row["value"] if row["kind"] == "host" else "")
        if row["kind"] == "host":
            if extra.get("signing") is False and protocol == "smb":
                emit("netexec-smb-signing-off", host)
            if extra.get("smbv1") is True:
                emit("netexec-smbv1-enabled", host)
            if extra.get("guest_session") is True:
                emit("netexec-guest-access", host)
            if extra.get("null_session") is True:
                emit("netexec-blank-password", host,
                     "null session accepted")
            if extra.get("nla") is False:
                emit("netexec-rdp-nla-off", host)
        elif row["kind"] == "share":
            if extra.get("access") == "write":
                emit("netexec-share-writable", host, row["value"])
            elif extra.get("access") == "read":
                emit("netexec-share-readable", host, row["value"])
        elif row["kind"] == "login" and extra.get("success"):
            user = str(extra.get("username") or "")
            if preset == "P6":
                emit("netexec-weak-password", host,
                     f"account {user}")
            if user.lower() == "guest" or extra.get("guest"):
                emit("netexec-guest-access", host)
            if user == "":
                emit("netexec-blank-password", host)
            if extra.get("admin"):
                emit("netexec-admin-access", host, f"account {user}")
            if protocol == "mssql" and user.lower() == "sa":
                emit("netexec-mssql-sa-login", host)
        elif row["kind"] == "finding":
            template_id = extra.get("template_id")
            if template_id == "netexec-ldap-misconfig" \
                    and not extra.get("misconfigured"):
                continue  # quota 0 is the safe setting, not a finding
            if template_id:
                emit(template_id, host, str(extra.get("detail") or ""))
    return findings


def _redact(text: str, secrets: list[str]) -> str:
    """Remove every exact secret value from captured output. nxc
    echoes 'DOMAIN\\user:password' on login lines, so this runs
    before parsing, storing or logging anything."""
    out = text or ""
    for secret in secrets:
        if secret:
            out = out.replace(secret, "[redacted]")
    return out


def _output_is_unreachable(text: str) -> bool:
    lowered = _strip_ansi(text).lower()
    return any(marker in lowered for marker in _UNREACHABLE_MARKERS)


def _targets_for_run(run, options: dict) -> list[str]:
    targets = options.get("targets") or getattr(run, "targets", None) \
        or [run.target]
    if isinstance(targets, str):
        targets = [targets]
    return [str(t).strip() for t in targets if str(t).strip()]


def _protocols_for_preset(preset: str, options: dict) -> list[str]:
    """Protocols to run a preset over: the user's inferred set when
    the backend supplied one (options.protocols), intersected with
    the preset's own list; otherwise the preset's first protocol
    for single-protocol presets and all of them for P5/P6."""
    wanted = options.get("protocols") or []
    if isinstance(wanted, str):
        wanted = [wanted]
    wanted = [str(p).lower() for p in wanted]
    allowed = PRESETS[preset]["protocols"]
    if wanted:
        chosen = [p for p in allowed if p in wanted]
        return chosen or allowed[:1]
    return list(allowed)


def run_netexec(run_id: str, target=None, options: dict | None = None,
                credential: dict | None = None, *, db_factory=None) -> dict:
    """Run one NetExec run row to completion.

    Signature per the 1.32.0 contract: run_netexec(run_id, target,
    options, credential) where credential is the transient
    {username, password, domain, local_auth} dict or None and
    options may carry the transient spray_passwords. Persisted run
    options (run.options) are the fallback for everything except
    secrets, which are NEVER read from the DB. The backend worker
    adds the 'netexec' engine spec/tables; models are imported
    lazily so this module imports without them."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    nxc_path = None
    run = None
    try:
        run_model = engine_run_model("netexec")
        result_model = engine_result_model("netexec")
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        stored_options = dict(run.options or {})
        merged = {**stored_options, **(options or {})}
        targets = _targets_for_run(
            run, {**merged, "targets": [target] if target else
                  merged.get("targets")})
        # Non-secret credential identity may arrive only in the
        # transient credential dict; policy needs the username.
        if credential:
            for field in ("username", "domain", "local_auth"):
                if not merged.get(field) and credential.get(field):
                    merged[field] = credential[field]
        # Re-validate policy at execution (defence in depth), then
        # scope BEFORE building any argv that carries a password.
        normalised = validate_netexec_request(merged, targets)
        normalised["protocols"] = merged.get("protocols")
        from backend.app.services.scope import enforce as scope_enforce
        scope_enforce(targets, db=db)
        # Own-LAN allowlist re-checked at execution, before any
        # argv carrying a password is built (brief §3.3).
        validate_netexec_targets(targets)

        if shutil.which(netexec_bin()) is None and \
                not os.path.isfile(netexec_bin()):
            raise RuntimeError(
                f"{netexec_bin()} is not installed — rebuild the "
                "scanner image (scanner/Dockerfile)")

        secrets = []
        if credential and credential.get("password"):
            secrets.append(str(credential["password"]))
        secrets.extend(normalised.get("spray_passwords") or [])

        timeout = normalised.get("timeout_seconds")
        if timeout is None:
            try:
                timeout = int(engine_setting(
                    db, "netexec_timeout_seconds", "0") or 0)
            except ValueError:
                timeout = 0
        # Per-invocation hard bound; 0 = no timeout (1.10.1 rule).
        proc_timeout = timeout if timeout and timeout > 0 else None

        out_dir = Path(os.environ.get("SCAN_OUTPUT_DIR",
                                      "/app/reports/scans"))
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / f"{run.id}.netexec.txt"
        run.raw_output_path = str(out_file)
        db.commit()

        # Per-run NXC_PATH: nxc's own credential/host DB lives here
        # and is deleted with the run, in finally, whatever happens.
        nxc_path = tempfile.mkdtemp(prefix="mosnic-nxc-")
        os.chmod(nxc_path, 0o700)
        # Seed audit mode so nxc itself masks passwords in its own
        # output (process_secret: audit_mode='*' + reveal 0 chars).
        # Our exact-value redaction still runs on everything stored.
        Path(nxc_path, "nxc.conf").write_text(
            "[nxc]\naudit_mode = *\nreveal_chars_of_pwd = 0\n")
        _RUN_LOCK.acquire()
        previous_nxc_path = os.environ.get("NXC_PATH")
        os.environ["NXC_PATH"] = nxc_path

        all_rows: list[dict] = []
        all_findings: list[dict] = []
        raw_parts: list[str] = []
        reachable = 0
        attempted = 0
        try:
            for preset in normalised["presets"]:
                for protocol in _protocols_for_preset(preset, normalised):
                    for variant in preset_phases(preset):
                        for one_target in targets:
                            check_cancelled(db, run)
                            # Policy re-validated per preset phase.
                            validate_netexec_request(
                                {**normalised, "presets": [preset]},
                                targets)
                            scope_enforce([one_target], db=db)
                            argv = build_argv(preset, protocol, one_target,
                                              normalised, credential,
                                              variant=variant)
                            run.stage = f"{preset.lower()}-{protocol}"
                            db.commit()
                            attempted += 1
                            try:
                                proc = run_process(db, run, argv,
                                                   proc_timeout)
                            except RunCancelled:
                                raise
                            combined = _redact(
                                (proc.stdout or "") + "\n"
                                + (proc.stderr or ""), secrets)
                            raw_parts.append(
                                f"### {preset} {protocol} {one_target}"
                                f" ({variant or 'main'})\n{combined}")
                            rows = parse_netexec_output(combined, protocol)
                            if rows:
                                reachable += 1
                            elif _output_is_unreachable(combined):
                                raw_parts.append(
                                    f"### {one_target} unreachable "
                                    f"over {protocol}\n")
                            all_rows.extend(rows)
                            all_findings.extend(findings_from_rows(
                                rows, preset=preset, protocol=protocol))
        finally:
            if previous_nxc_path is None:
                os.environ.pop("NXC_PATH", None)
            else:
                os.environ["NXC_PATH"] = previous_nxc_path
            _RUN_LOCK.release()

        # Dedupe rows across phases (same host/share seen twice).
        deduped: list[dict] = []
        seen_keys: set[tuple[str, str, str]] = set()
        for row in all_rows:
            key = (row["kind"], row["value"], str(row.get("source")))
            if key in seen_keys:
                continue
            seen_keys.add(key)
            row["extra"] = scrub_secrets(row.get("extra") or {})
            deduped.append(row)
        # Finding rows mirror the vulnerability findings (§2.6).
        for finding in all_findings:
            deduped.append({
                "kind": "finding", "value": finding["host"],
                "source": finding["template_id"],
                "extra": {"template_id": finding["template_id"],
                          "severity": finding["severity"],
                          "name": finding["name"]}})

        out_file.write_text(_redact("\n".join(raw_parts), secrets),
                            errors="replace")

        if attempted and reachable == 0:
            raise RuntimeError(
                "NetExec got no answer from any target — every host "
                "was unreachable or produced no parseable output "
                f"({attempted} attempt(s) across "
                f"{', '.join(targets)}). Check the hosts are on and "
                "the services are reachable.")
        if not deduped:
            raise RuntimeError(
                "NetExec produced no parseable output — the run "
                "cannot be reported as a clean zero. See the raw "
                "output on the run detail page.")

        stored = store_results(db, run, deduped, result_model)
        if all_findings:
            # Dedupe findings by (template, host) across phases.
            unique = {(f["template_id"], f["host"]): f
                      for f in all_findings}
            store_findings_for_engine(
                db, list(unique.values()), "netexec",
                engine_run_id=run.id)
        record_engine_version(
            db, "netexec", NETEXEC_VERSION,
            f"NetExec {NETEXEC_VERSION} · {len(normalised['presets'])} "
            f"preset(s) over {len(targets)} target(s)",
            status="current")
        logins = [r for r in deduped if r["kind"] == "login"]
        return finish_run(db, run, counts={
            "hosts": sum(1 for r in deduped if r["kind"] == "host"),
            "results": stored,
            "logins_tested": len(logins),
            "logins_succeeded": sum(
                1 for r in logins if r["extra"].get("success")),
            "findings": len({(f["template_id"], f["host"])
                             for f in all_findings}),
        })
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as exc:
        # Never let a secret ride out in an error message.
        message = str(exc)
        if credential and credential.get("password"):
            message = message.replace(str(credential["password"]),
                                      "[redacted]")
        for password in (options or {}).get("spray_passwords") or []:
            if password:
                message = message.replace(str(password), "[redacted]")
        record_engine_version(db, "netexec", NETEXEC_VERSION,
                              f"NetExec {NETEXEC_VERSION}",
                              status="failed", error=message[:500])
        if run is None:
            raise RuntimeError(message) from exc
        return fail_run(db, run, message)
    finally:
        if nxc_path:
            shutil.rmtree(nxc_path, ignore_errors=True)
        db.close()
