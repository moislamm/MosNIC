"""Linux inventory over SSH — paramiko password auth (MosNIC 1.28.0
authenticated deep scan, brief §3.1).

Read-only only (brief D5): the collector never writes to a host,
never installs anything, never runs a package manager in
install/upgrade mode. Commands are a fixed allow-list below; user
input (targets, credentials) never reaches a shell — targets are
split into host:port and passed to paramiko, never interpolated
into a command string.

Host-key policy (brief §0.5 override, Mo 2026-12-04 ~12:53 — this
overrides §3.1's ask-once refusal): host-key checks are IGNORED —
no verification, no first-contact refusal. The runner still
RECORDS the presented fingerprint + banner on the run (audit
trail; the key itself is never stored) and FLAGS a host whose
presented fingerprint differs from the most recent prior run for
that host ("host key changed" — worth a note, not a silent pass).
Mo was told plainly: ignoring the check removes the proof you are
talking to the right box. The accept-once store (run options
``accepted_host_keys`` / the ``ssh_accepted_host_keys`` setting)
was deleted in 1.30.1 (D3, Mo 2026-12-05) — it never gated
collection, and no host-key check is performed at all.

Sudo (Mo Q6=yes): only the steps that need it (``sshd -T`` /
``/etc/ssh/sshd_config``, ``ss -tlnp``) are retried with
``sudo -S`` feeding the SSH login password on stdin, and only when
the unprivileged read fails. A sudo failure records "not collected
— needs sudo" and the run continues; the password is never logged,
never stored on a row, never echoed.

Proven facts as findings ONLY where the collector proved something
from data it read: sshd effective config showing root login
permitted, password authentication permitted, or protocol 1
offered — each quoting the exact line. Package-version matches are
NEVER findings (that is the matching engine's job).

A host that does not answer, refuses the login, or times out
records the failure on the run with the reason and the run
continues to the next host. A run that fails on EVERY host fails
loudly (fail_run with the per-host reasons), never silently
COMPLETED.
"""
from __future__ import annotations

import base64
import hashlib
import logging
import re
import threading

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run, record_engine_version,
    start_run, store_findings_for_engine, store_results,
)
from scanner.snmp_deep import redact_secrets, secret_fingerprint

_ensure_project_root()

logger = logging.getLogger("mosnic.ssh")

SSH_VERSION = "ssh 1.28.0 (paramiko 3.5.1)"

DEFAULT_CONNECT_TIMEOUT = 10
DEFAULT_COMMAND_TIMEOUT = 30

# Commands the collector may run. (cmd, needs_sudo_retry).
# Nothing here writes state; `sshd -T` / `ss -tlnp` / the config
# read are the only ones that may need sudo (Q6).
COMMANDS = (
    ("os_release", "cat /etc/os-release", False),
    ("lsb_release", "lsb_release -a 2>/dev/null || true", False),
    ("kernel", "uname -r", False),
    ("pkg_manager", "command -v dpkg || command -v rpm", False),
    ("services", "systemctl list-units --type=service --state=running "
                 "--no-legend --no-pager 2>/dev/null "
                 "|| service --status-all 2>/dev/null || true", False),
    ("sshd", "sshd -T 2>/dev/null || cat /etc/ssh/sshd_config", True),
    ("listening", "ss -tlnp 2>/dev/null", True),
)

_DPKG_QUERY = "dpkg -l"
_RPM_QUERY = "rpm -qa --queryformat '%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\t%{ARCH}\\n'"


# ---------------------------------------------------------------------------
# Debian version parsing + comparison (dpkg --compare-versions
# semantics, brief §3.4: epoch, upstream version, Debian revision).
# ---------------------------------------------------------------------------

def parse_debian_version(version: str) -> tuple[int, str, str]:
    """'1:2.3-4ubuntu1' -> (epoch 1, upstream '2.3', revision
    '4ubuntu1'). Missing epoch is 0; missing revision is ''."""
    version = (version or "").strip()
    epoch = 0
    if ":" in version:
        head, _, rest = version.partition(":")
        if head.isdigit():
            epoch = int(head)
            version = rest
    if "-" in version:
        upstream, _, revision = version.rpartition("-")
    else:
        upstream, revision = version, ""
    return epoch, upstream, revision


def _order_char(ch: str) -> int:
    """dpkg verrevcmp order: '~' sorts before everything (even end
    of string), letters sort before non-letters, the rest by ASCII.
    The empty string (end of segment) sorts before '~' is handled
    by the caller comparing lengths; here '' is given -1."""
    if ch == "":
        return -1
    if ch == "~":
        return -2
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _verrevcmp(a: str, b: str) -> int:
    """Compare two upstream/revision strings the dpkg way."""
    i = j = 0
    while i < len(a) or j < len(b):
        # Non-digit segment.
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or \
                (j < len(b) and not b[j].isdigit()):
            ac = _order_char(a[i]) if i < len(a) else -1
            bc = _order_char(b[j]) if j < len(b) else -1
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        # Digit segment: strip leading zeroes, longer wins, else lexical.
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        start_i, start_j = i, j
        while i < len(a) and a[i].isdigit():
            i += 1
        while j < len(b) and b[j].isdigit():
            j += 1
        len_i, len_j = i - start_i, j - start_j
        if len_i != len_j:
            return -1 if len_i < len_j else 1
        for k in range(len_i):
            if a[start_i + k] != b[start_j + k]:
                return -1 if a[start_i + k] < b[start_j + k] else 1
    return 0


def compare_debian_versions(a: str, b: str) -> int:
    """-1 / 0 / 1, dpkg semantics: epoch first (numeric), then
    upstream, then revision. The backport case must hold:
    8.9p1-3ubuntu0.1 < 8.9p1-3ubuntu0.4, and both share upstream
    8.9p1 (so upstream-only comparison would call them equal)."""
    ea, ua, ra = parse_debian_version(a)
    eb, ub, rb = parse_debian_version(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _verrevcmp(ua, ub)
    if c:
        return c
    return _verrevcmp(ra, rb)


# ---------------------------------------------------------------------------
# Output parsers (pure functions — unit-tested without SSH)
# ---------------------------------------------------------------------------

def parse_dpkg_output(text: str) -> list[dict]:
    """dpkg -l rows (status 'ii' only — installed). Each row:
    {name, version, arch, epoch, upstream, revision}."""
    out: list[dict] = []
    for line in (text or "").splitlines():
        if len(line) < 4 or line[0] != "i" or line[1] != "i":
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        _status, name, version, arch = parts[0], parts[1], parts[2], parts[3]
        epoch, upstream, revision = parse_debian_version(version)
        out.append({"name": name, "version": version, "arch": arch,
                    "epoch": epoch, "upstream": upstream,
                    "revision": revision})
    return out


def parse_rpm_output(text: str) -> list[dict]:
    """rpm -qa --queryformat rows: 'name<TAB>epoch<TAB>version-release
    <TAB>arch'. Epoch '(none)' means no epoch. Each row: {name,
    version, release, arch, epoch} where version is the upstream
    version and release the distro release (e.g. '4.el9')."""
    out: list[dict] = []
    for line in (text or "").splitlines():
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        name, epoch_raw, ver_rel, arch = (p.strip() for p in parts)
        if not name or not ver_rel:
            continue
        epoch = None
        if epoch_raw and epoch_raw != "(none)":
            try:
                epoch = int(epoch_raw)
            except ValueError:
                epoch = None
        if "-" in ver_rel:
            version, _, release = ver_rel.rpartition("-")
        else:
            version, release = ver_rel, ""
        out.append({"name": name, "version": version, "release": release,
                    "arch": arch, "epoch": epoch})
    return out


def parse_os_release(text: str) -> dict:
    """'/etc/os-release' key=value lines (quotes stripped)."""
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or "=" not in line or line.startswith("#"):
            continue
        key, _, value = line.partition("=")
        value = value.strip().strip('"').strip("'")
        out[key.strip()] = value
    return out


def parse_sshd_effective(text: str) -> dict:
    """'sshd -T' output ('key value' lines) or sshd_config lines
    ('Key value', '#' comments skipped). Keys lower-cased; the first
    occurrence wins (sshd -T already resolves precedence)."""
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key = parts[0].lower()
        if key not in out:
            out[key] = parts[1].strip()
    return out


def parse_services_output(text: str) -> list[dict]:
    """systemctl --no-legend rows ('name loaded active running ...')
    or `service --status-all` rows ('[ + ]  name')."""
    out: list[dict] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^(\S+\.service)\s+\S+\s+(\S+)\s+(\S+)", line)
        if m:
            out.append({"name": m.group(1), "state": m.group(3)})
            continue
        m = re.match(r"^\[\s*([+-?])\s*\]\s+(\S+)", line)
        if m:
            out.append({"name": m.group(2),
                        "state": "running" if m.group(1) == "+" else "stopped"})
    return out


def parse_listening_output(text: str) -> list[dict]:
    """ss -tlnp rows: state, local address:port, process. The
    process column ('users:(("sshd",pid=123,fd=3))') is optional —
    without sudo ss hides it, and the row is still recorded."""
    out: list[dict] = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0] not in ("LISTEN", "UNCONN"):
            continue
        local = parts[3]
        proc = ""
        for part in parts[4:]:
            m = re.search(r'\(\("([^"]+)",pid=(\d+)', part)
            if m:
                proc = f"{m.group(1)} (pid {m.group(2)})"
                break
        out.append({"local": local, "state": parts[0], "process": proc})
    return out


def parse_target(raw: str) -> tuple[str, int]:
    """'host' or 'host:port' (default 22). A trailing ':port' that
    is not numeric is left to paramiko to reject, never guessed."""
    raw = (raw or "").strip()
    if ":" in raw and not raw.startswith("["):
        host, _, port = raw.rpartition(":")
        if port.isdigit():
            return host.strip(), int(port)
    return raw, 22


def host_key_fingerprint(key) -> str | None:
    """SHA-256 base64 fingerprint, ssh-keygen -lf style
    ('SHA256:<base64>'), or None when there is no key."""
    if key is None:
        return None
    return "SHA256:" + base64.b64encode(
        hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


# ---------------------------------------------------------------------------
# sshd findings — only what the collector itself proved (§3.1)
# ---------------------------------------------------------------------------

def ssh_findings(host: str, sshd: dict, raw_lines: dict) -> list[dict]:
    """One finding per proven sshd fact, quoting the exact line
    read. 'prohibit-password' for PermitRootLogin is NOT a finding
    (root login by key only) — it is recorded on the result row's
    extra instead, so the fact is visible without overstating it."""
    findings: list[dict] = []
    root = (sshd.get("permitrootlogin") or "").lower()
    if root == "yes":
        findings.append({
            "template_id": "ssh-root-login", "name": "SSH root login is permitted",
            "severity": "high", "host": host,
            "description": f"SSH on {host} permits root login "
                           f"({raw_lines.get('permitrootlogin', 'PermitRootLogin yes')}).",
            "matched_at": host,
            "remediation": "Set PermitRootLogin no (or prohibit-password) in sshd_config and restart sshd.",
            "plain_summary": "Root can log in over SSH.",
            "module": "ssh"})
    pw = (sshd.get("passwordauthentication") or "").lower()
    if pw == "yes":
        findings.append({
            "template_id": "ssh-password-auth", "name": "SSH password authentication is permitted",
            "severity": "medium", "host": host,
            "description": f"SSH on {host} permits password authentication "
                           f"({raw_lines.get('passwordauthentication', 'PasswordAuthentication yes')}).",
            "matched_at": host,
            "remediation": "Disable PasswordAuthentication and use key-only SSH login.",
            "plain_summary": "SSH allows password logins.",
            "module": "ssh"})
    proto = (sshd.get("protocol") or "").replace(",", " ").split()
    if "1" in proto:
        findings.append({
            "template_id": "ssh-protocol-1", "name": "SSH protocol version 1 is offered",
            "severity": "high", "host": host,
            "description": f"SSH on {host} offers protocol 1 "
                           f"({raw_lines.get('protocol', 'Protocol 1')}) — protocol 1 is obsolete and insecure.",
            "matched_at": host,
            "remediation": "Set Protocol 2 in sshd_config and restart sshd.",
            "plain_summary": "SSH protocol 1 is offered — obsolete and insecure.",
            "module": "ssh"})
    return findings


def _exact_line(text: str, key: str) -> str | None:
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.lower().startswith(key.lower()):
            return stripped
    return None


# ---------------------------------------------------------------------------
# Transport — host-key checks are IGNORED (brief §0.5, Mo's decision).
# The presented key is still recorded (fingerprint only, never the
# key itself) via _fetch_banner_and_key below, and a changed key is
# flagged against the most recent prior run (see
# _prior_host_key_fingerprints). There is deliberately no refusal
# policy class any more: paramiko's AutoAddPolicy accepts whatever
# the host presents.
# ---------------------------------------------------------------------------

def _fetch_banner_and_key(host: str, port: int, timeout: int) -> dict:
    """Banner + host key without auth (the banner-runner shape):
    a Transport that starts the client side and reads the remote
    key, then closes. Raises on connect failure / no SSH."""
    import paramiko
    import socket as _socket
    sock = _socket.create_connection((host, int(port)), timeout=timeout)
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        return {"banner": transport.remote_version,
                "key_type": key.get_name() if key is not None else None,
                "key_fingerprint": host_key_fingerprint(key)}
    finally:
        try:
            transport.close()
        except Exception:
            pass


def _exec(client, command: str, timeout: int, password: str = "",
          use_sudo: bool = False) -> tuple[str, str, int, bool]:
    """Run one command. Returns (stdout, stderr, exit_code,
    used_sudo). With use_sudo the command is retried as
    `sudo -S` with the login password on stdin when the plain run
    fails; the password is never in any returned string."""
    stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    code = stdout.channel.recv_exit_status()
    if code == 0 and "permission denied" not in err.lower():
        return out, err, code, False
    if not use_sudo or not password:
        return out, err, code, False
    sudo_cmd = f"sudo -S -p '' {command}"
    stdin, stdout, stderr = client.exec_command(sudo_cmd, timeout=timeout)
    try:
        stdin.write(password + "\n")
        stdin.flush()
    except Exception:
        pass
    try:
        stdin.close()
    except Exception:
        pass
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    code = stdout.channel.recv_exit_status()
    if code == 0 and "permission denied" not in err.lower() \
            and "sorry, try again" not in err.lower() \
            and not err.strip().lower().startswith("sudo:"):
        return out, err, code, True
    return out, err, code, False


def _connect_and_collect(host: str, port: int, username: str, password: str,
                         connect_timeout: int,
                         command_timeout: int) -> tuple[dict, str | None, dict]:
    """One host, one connection. Returns (data, error, key_info).
    data: {area: text}; error is None on success. key_info carries
    banner + fingerprint (recorded on the run either way — §0.5:
    host-key checks are ignored, so there is no refusal here; the
    fingerprint is the audit trail, and a changed key is flagged by
    the caller against the prior run)."""
    import paramiko
    try:
        key_info = _fetch_banner_and_key(host, port, connect_timeout)
    except Exception as exc:  # noqa: BLE001 — per-host, plain words
        return {}, f"no SSH on {host}:{port} ({exc})", {}
    client = paramiko.SSHClient()
    # §0.5: ignore host-key checks — accept whatever the host
    # presents (Mo's decision for his own network).
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(hostname=host, port=port, username=username,
                       password=password, timeout=connect_timeout,
                       banner_timeout=connect_timeout,
                       auth_timeout=connect_timeout,
                       allow_agent=False, look_for_keys=False)
    except Exception as exc:  # noqa: BLE001 — per-host, plain words
        name = type(exc).__name__
        if "Authentication" in name:
            return {}, "Login failed", key_info
        return {}, f"SSH connect to {host}:{port} failed ({exc})", key_info
    data: dict[str, str] = {}
    sudo_used: list[str] = []
    sudo_failed: list[str] = []
    try:
        for area, cmd, sudo_retry in COMMANDS:
            try:
                out, err, code, used_sudo = _exec(
                    client, cmd, command_timeout, password=password,
                    use_sudo=sudo_retry)
            except Exception as exc:  # noqa: BLE001 — per-command
                data[area] = ""
                sudo_failed.append(f"{area}: {exc}")
                continue
            if used_sudo:
                sudo_used.append(area)
            if sudo_retry and code != 0 and not out.strip():
                sudo_failed.append(area)
            data[area] = out
        # Package list, by the manager the host actually has.
        manager = (data.get("pkg_manager") or "").strip().splitlines()
        manager = manager[0].strip() if manager else ""
        if "dpkg" in manager:
            try:
                out, _err, _code, used = _exec(client, _DPKG_QUERY,
                                               command_timeout)
                data["packages"] = out
                data["pkg_family"] = "debian"
                if used:
                    sudo_used.append("packages")
            except Exception as exc:  # noqa: BLE001 — per-command
                data["packages"] = ""
                sudo_failed.append(f"packages: {exc}")
        elif "rpm" in manager:
            try:
                out, _err, _code, used = _exec(client, _RPM_QUERY,
                                               command_timeout)
                data["packages"] = out
                data["pkg_family"] = "rhel"
                if used:
                    sudo_used.append("packages")
            except Exception as exc:  # noqa: BLE001 — per-command
                data["packages"] = ""
                sudo_failed.append(f"packages: {exc}")
        else:
            data["packages"] = ""
            data["pkg_family"] = ""
        data["sudo_used"] = ",".join(sudo_used)
        data["sudo_failed"] = ",".join(sudo_failed)
        return data, None, key_info
    finally:
        try:
            client.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Shaping
# ---------------------------------------------------------------------------

def shape_ssh_results(data: dict, host: str, credential_name: str | None) -> list[dict]:
    """One result row per inventoried item (not one JSON blob per
    host), each carrying the vault credential name that answered
    (never the value)."""
    rows: list[dict] = []
    os_rel = parse_os_release(data.get("os_release") or "")
    kernel = (data.get("kernel") or "").strip()
    pretty = os_rel.get("PRETTY_NAME") or os_rel.get("NAME") or ""
    os_value = pretty
    if kernel:
        os_value = f"{pretty} (kernel {kernel})" if pretty else f"kernel {kernel}"
    if os_value:
        rows.append({"kind": "os", "value": os_value[:500], "source": "ssh",
                     "extra": {
                         "host": host, "os_release": os_rel,
                         "kernel": kernel,
                         "credential_name": credential_name}})
    family = data.get("pkg_family") or ""
    if family == "debian":
        packages = parse_dpkg_output(data.get("packages") or "")
    elif family == "rhel":
        packages = parse_rpm_output(data.get("packages") or "")
    else:
        packages = []
    for pkg in packages:
        version = pkg["version"]
        if family == "rhel" and pkg.get("release"):
            version = f"{version}-{pkg['release']}"
        rows.append({"kind": "package",
                     "value": f"{pkg['name']} {version}"[:500],
                     "source": "ssh",
                     "extra": {
                         "host": host, "name": pkg["name"],
                         "version": version, "arch": pkg.get("arch"),
                         "epoch": pkg.get("epoch"),
                         "distro_family": family,
                         "credential_name": credential_name}})
    for svc in parse_services_output(data.get("services") or ""):
        rows.append({"kind": "service", "value": svc["name"][:500],
                     "source": "ssh",
                     "extra": {
                         "host": host, "state": svc.get("state"),
                         "credential_name": credential_name}})
    sshd_text = data.get("sshd") or ""
    sshd = parse_sshd_effective(sshd_text)
    if sshd:
        for key in ("permitrootlogin", "passwordauthentication", "protocol",
                    "port", "pubkeyauthentication"):
            if key in sshd:
                rows.append({"kind": "sshd_config",
                             "value": (_exact_line(sshd_text, key)
                                       or f"{key} {sshd[key]}")[:500],
                             "source": "ssh",
                             "extra": {
                                 "host": host, "key": key,
                                 "value": sshd[key],
                                 "credential_name": credential_name}})
    for listen in parse_listening_output(data.get("listening") or ""):
        value = listen["local"]
        if listen.get("process"):
            value = f"{value} ({listen['process']})"
        rows.append({"kind": "listening", "value": value[:500],
                     "source": "ssh",
                     "extra": {
                         "host": host, "state": listen.get("state"),
                         "process": listen.get("process"),
                         "credential_name": credential_name}})
    return rows


# ---------------------------------------------------------------------------
# Credential resolution (vault kind ssh_password, Q5/Q8)
# ---------------------------------------------------------------------------

def resolve_ssh_credential(db, host: str, options: dict,
                           secrets: dict | None = None
                           ) -> tuple[str, str, dict | None]:
    """(username, password, vault_row_or_None) for one host.

    Precedence (1.30.1 D4): transient per-run secrets first (the
    Celery task arg — never persisted), then the run form's
    per-host vault reference, then its global vault reference,
    then the vault's scoped rows — device, then group (a tag on
    the host's device), then engine ('ssh') — then the vault's
    global ssh_password default. Only the vault row's id + name
    are ever recorded; the value is never returned to a caller
    that stores it."""
    from backend.app.services.credentials import decrypt_credential

    secrets = secrets or {}
    ssh_secrets = secrets.get("ssh") if isinstance(secrets.get("ssh"), dict) else secrets
    per_host = ssh_secrets.get(host) if isinstance(ssh_secrets.get(host), dict) else None
    if per_host and per_host.get("username") and per_host.get("password"):
        return (str(per_host["username"]), str(per_host["password"]), None)
    if ssh_secrets.get("username") and ssh_secrets.get("password"):
        return (str(ssh_secrets["username"]), str(ssh_secrets["password"]), None)

    host_creds = options.get("host_credentials") or {}
    cred_id = (host_creds.get(host) if isinstance(host_creds, dict) else None) \
        or options.get("credential_id")
    from backend.app.services.credentials import select_ssh_credential_row
    row = select_ssh_credential_row(
        db, credential_id=cred_id, host=host,
        host_credentials=host_creds if isinstance(host_creds, dict) else None)
    if row is None:
        raise ValueError("no SSH credentials supplied — SSH needs a "
                         "password credential from the vault "
                         "(Settings → Credentials, kind ssh_password)")
    username = str((row.identifiers or {}).get("username") or "")
    password = decrypt_credential(row) or ""
    if not username or not password:
        raise ValueError(f"SSH credential '{row.name}' has no usable "
                         "username/password — re-enter it in the vault")
    return username, password, row


def _prior_host_key_fingerprints(db, exclude_run_id=None) -> dict:
    """{host-or-target: fingerprint} from the most recent prior ssh
    runs' recorded host_keys — the baseline a presented key is
    compared against (brief §0.5). Newest run wins per host; a host
    with no prior run has no baseline and is never flagged (first
    sight becomes the baseline). Only fingerprints are read — the
    key itself is never stored anywhere."""
    from backend.app.models import engine_run_model
    import uuid as _uuid
    run_model = engine_run_model("ssh")
    q = db.query(run_model).order_by(run_model.created_at.desc())
    if exclude_run_id is not None:
        try:
            q = q.filter(run_model.id != _uuid.UUID(str(exclude_run_id)))
        except (ValueError, TypeError):
            pass
    seen: dict[str, str] = {}
    for prior in q.limit(100).all():
        keys = (prior.options or {}).get("host_keys") or {}
        if not isinstance(keys, dict):
            continue
        for host, info in keys.items():
            if not isinstance(info, dict):
                continue
            fp = info.get("key_fingerprint")
            if fp and str(host) not in seen:
                seen[str(host)] = str(fp)
    return seen


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run_ssh_run(run_id: str, *, db_factory=None,
                secrets: dict | None = None) -> dict:
    """Run one SSH inventory run over the target host(s).

    Credentials arrive via the transient `secrets` task arg (never
    persisted) or via vault references in the run options (Q8:
    per-host `host_credentials` + global `credential_id`). The run
    records WHICH vault row (id + name) answered each host — never
    the value."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("ssh")
    result_model = engine_result_model("ssh")
    password = ""
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        connect_timeout = int(options.get(
            "connect_timeout_seconds",
            engine_setting(db, "ssh_connect_timeout_seconds", "10") or 10))
        command_timeout = int(options.get(
            "command_timeout_seconds",
            engine_setting(db, "ssh_command_timeout_seconds", "30") or 30))
        try:
            import paramiko  # noqa: F401 — presence check, fails loud
        except ImportError:
            raise RuntimeError(
                "paramiko is not installed in the scanner image — "
                "rebuild the scanner image (scanner/requirements.txt)")
        # §0.5: host-key checks are ignored — the accept-once store
        # was deleted in 1.30.1 (D3); nothing gates collection on
        # host keys. Presented fingerprints are recorded below and
        # a change vs the prior run is flagged, never a refusal.
        prior_keys = _prior_host_key_fingerprints(db, run.id)
        targets = [t.strip() for t in str(run.target or "").split(",")
                   if t.strip()]
        if not targets:
            raise ValueError("no target host — give one or more Linux hosts")
        rows: list[dict] = []
        findings: list[dict] = []
        notes: list[str] = []
        host_keys: dict[str, dict] = {}
        credentials_used: dict[str, dict] = {}
        collected_hosts = 0
        failures: list[str] = []
        for target in targets:
            check_cancelled(db, run)
            host, port = parse_target(target)
            run.stage = f"inventorying {host}:{port}"
            db.commit()
            try:
                username, password, row = resolve_ssh_credential(
                    db, target, options, secrets)
            except ValueError as exc:
                failures.append(f"{target}: {exc}")
                notes.append(f"{target}: {exc}")
                rows.append({"kind": "error", "value": f"{target}: {exc}"[:500],
                             "source": "ssh",
                             "extra": {"host": target, "reason": str(exc)[:300]}})
                continue
            cred_name = row.name if row is not None else None
            credentials_used[target] = {
                "id": str(row.id) if row is not None else None,
                "name": cred_name}
            data, error, key_info = _connect_and_collect(
                host, port, username, password,
                connect_timeout, command_timeout)
            if key_info:
                host_keys[target] = key_info
                # §0.5 change detection: a presented fingerprint that
                # differs from the most recent prior run for this
                # host is flagged on the run (a note + a marker on
                # the recorded key) — first sight is the baseline
                # and is never flagged.
                fp = key_info.get("key_fingerprint")
                prior = prior_keys.get(target) or prior_keys.get(host)
                if fp and prior and fp != prior:
                    host_keys[target]["host_key_changed"] = True
                    host_keys[target]["previous_host_key_fingerprint"] = prior
                    notes.append(
                        f"{target}: host key changed — was {prior}, "
                        f"now {fp}. If this host was not reinstalled or "
                        f"rekeyed, treat it as suspicious and check "
                        f"which box you are talking to.")
            if error:
                reason = error
                if reason == "Login failed" and cred_name:
                    reason = (f"Login failed for {target} with credential "
                              f"'{cred_name}'")
                # The reason can carry exception text: strip any
                # password-shaped value before it is stored anywhere.
                reason = redact_secrets(reason, [password]) if password else reason
                failures.append(f"{target}: {reason}")
                notes.append(f"{target}: {reason}")
                rows.append({"kind": "error",
                             "value": f"{target}: {reason}"[:500],
                             "source": "ssh",
                             "extra": {
                                 "host": target, "reason": reason[:300],
                                 "credential_id": credentials_used[target]["id"],
                                 "credential_name": cred_name,
                                 "host_key_fingerprint": key_info.get(
                                     "key_fingerprint")}}) 
                continue
            collected_hosts += 1
            rows.extend(shape_ssh_results(data, target, cred_name))
            sshd_text = data.get("sshd") or ""
            sshd = parse_sshd_effective(sshd_text)
            raw_lines = {k: (_exact_line(sshd_text, k) or "")
                         for k in sshd}
            findings.extend(ssh_findings(target, sshd, raw_lines))
            if (data.get("sudo_failed") or "").strip():
                failed = (data["sudo_failed"] or "").split(",")
                notes.append(
                    f"{target}: not collected — needs sudo: "
                    + ", ".join(failed[:3]))
            if (data.get("sudo_used") or "").strip():
                notes.append(f"{target}: sudo used for: "
                             + data["sudo_used"])
            if not (data.get("packages") or "").strip():
                notes.append(f"{target}: package list empty — neither "
                             "dpkg nor rpm answered")
            logger.info("SSH %s collected (%s packages area)",
                        target, data.get("pkg_family") or "no")
        stored = store_results(db, run, rows, result_model)
        if findings:
            store_findings_for_engine(db, findings, "ssh", engine_run_id=run.id)
        run.options = {**options,
                       "host_keys": host_keys,
                       "credentials_used": credentials_used,
                       "sudo_steps": "sshd -T / sshd_config, ss -tlnp "
                                     "(only where the unprivileged read failed)",
                       "notes": notes[:50]}
        db.commit()
        record_engine_version(
            db, "ssh", SSH_VERSION,
            f"{len(targets)} host(s), {collected_hosts} collected",
            status="current")
        if collected_hosts == 0:
            # Every host failed: fail loudly with the reasons, never
            # silently COMPLETED (brief §3.1).
            summary = "; ".join(failures[:5]) or "no host collected"
            return fail_run(db, run, redact_secrets(summary, [password] if password else []))
        return finish_run(db, run, counts={"hosts": collected_hosts,
                                           "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "ssh", SSH_VERSION, "ssh run",
                              status="failed", error=str(e)[:500])
        return fail_run(db, run, redact_secrets(str(e), [password] if password else []))
    finally:
        db.close()
