"""Managed TACACS+ server service (tac_plus-ng) — 1.38.0.

MosNIC is the management plane; tac_plus-ng owns the wire protocol.
MosNIC never hand-rolls a TACACS+ server. Default OFF, fail-closed:
no clients/secrets are invented and enabling in the UI publishes no
listener by itself (compose profile + recreate, like RADIUS).

Passwords: SHA512-crypt ($6$) one-way hashes, verified natively by
tac_plus-ng (`password login = crypt ...`, `password pap = login`).
CHAP/MS-CHAP need cleartext and are deliberately not offered.
Client shared secrets: Fernet-encrypted, masked, shown once.
Generated config contains secrets: written 0600, never returned.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets as _secrets
import shutil
import subprocess
import warnings
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy.orm import Session

from ..models import (
    TacacsAvProfile, TacacsClient, TacacsClientGroup, TacacsCommandPolicy,
    TacacsConfigVersion, TacacsEvent, TacacsGroup, TacacsServiceState,
    TacacsUser, TacacsUserGroup,
)
from .secrets import decrypt_secret, secret_fingerprint

MASK = "********"
DAEMON = "tac_plus-ng"
# Pinned upstream commit (event-driven-servers HEAD reviewed
# 2026-12-09; upstream publishes no release tags). Verify/advance
# deliberately at deploy; never track a floating branch.
DAEMON_PIN = "e7a6eead2f3f32058f69708dc9d4dffaf4f20c1e"
CONFIG_ROOT = Path(os.environ.get("MOSNIC_TACACS_CONFIG_DIR",
                                  "/srv/tacacs-config"))

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-@]{0,127}$")
_AV_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9\-]{0,63}$")
# Catalogue of well-known AV pairs; custom pairs are validated and
# warned about, unknown mandatory pairs can prevent device login.
AV_CATALOGUE = {
    "priv-lvl", "timeout", "idletime", "service", "protocol",
    "addr", "acl", "autocmd", "noescape", "nohangup", "shell",
    "cisco-av-pair", "juniper-local-user-name", "roles",
}
BREAK_GLASS_ITEMS = [
    "local_break_glass_tested", "console_or_oob_known",
    "second_admin_path", "device_clock_checked",
    "source_address_nat_checked", "secret_in_vault",
    "rollback_known",
]
COMMAND_TEMPLATES = {
    "read_only": {
        "description": "Vendor-dependent example: show/display/get only.",
        "default_action": "deny",
        "rules": [
            {"action": "deny", "command": r"^(configure|conf|write|copy|reload|erase|delete|clear)\b",
             "args": None, "description": "No configuration/destructive commands"},
            {"action": "allow", "command": r"^(show|display|get|ping|traceroute)\b",
             "args": None, "description": "Read-only commands"},
        ],
    },
    "operator": {
        "description": "Vendor-dependent example: read-only plus interface bounce.",
        "default_action": "deny",
        "rules": [
            {"action": "deny", "command": r"^(reload|erase|write erase|delete)\b",
             "args": None, "description": "No destructive commands"},
            {"action": "allow", "command": r"^(show|display|get|ping|traceroute|clear counters)\b",
             "args": None, "description": "Operator commands"},
        ],
    },
    "full_admin": {
        "description": "Allow everything (still logged by accounting).",
        "default_action": "allow", "rules": [],
    },
}
_SECRET_ARG_RE = re.compile(
    r"(?i)\b(password|secret|key|community|token)\s+\S+")


class TacacsValidationError(ValueError):
    pass


# --- validation -----------------------------------------------------------

def validate_safe_name(name, label="name"):
    name = (name or "").strip()
    if not _NAME_RE.match(name):
        raise TacacsValidationError(
            f"{label} must be letters/digits/._- and start alphanumeric")
    return name


def validate_username(username):
    username = (username or "").strip()
    if not _USERNAME_RE.match(username):
        raise TacacsValidationError("invalid TACACS+ username")
    return username


def validate_ip_or_cidr(value):
    value = (value or "").strip()
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise TacacsValidationError("invalid IP address or CIDR")
    if net.prefixlen == 0:
        raise TacacsValidationError(
            "0.0.0.0/0 and ::/0 clients are rejected: use the "
            "narrowest device address/CIDR")
    return str(net) if "/" in value else str(net.network_address)


def validate_secret(secret, label="shared secret"):
    if not secret or len(secret) < 12:
        raise TacacsValidationError(f"{label} must be at least 12 characters")
    if any(c in secret for c in "\r\n\"'{}#"):
        raise TacacsValidationError(
            f"{label} must not contain quotes, braces, # or newlines "
            "(config-injection guard)")
    return secret


def validate_privilege(value, label="privilege_level"):
    if value is None:
        return None
    if not isinstance(value, int) or not 0 <= value <= 15:
        raise TacacsValidationError(f"{label} must be 0-15")
    return value


def validate_av_pairs(pairs):
    out = []
    for p in pairs or []:
        if not isinstance(p, dict):
            raise TacacsValidationError("av_pairs entries must be objects")
        name = str(p.get("name") or "").strip()
        value = str(p.get("value") if p.get("value") is not None else "")
        if not _AV_NAME_RE.match(name):
            raise TacacsValidationError(f"invalid AV-pair name: {name!r}")
        if len(value) > 255 or any(c in value for c in "\r\n\"{};"):
            raise TacacsValidationError(
                f"invalid AV-pair value for {name}")
        if name == "priv-lvl":
            try:
                validate_privilege(int(value))
            except (ValueError, TacacsValidationError):
                raise TacacsValidationError("priv-lvl must be 0-15")
        out.append({"name": name, "value": value,
                    "mandatory": bool(p.get("mandatory", True)),
                    "catalogue": name in AV_CATALOGUE})
    return out


def validate_regex(pattern, label):
    if pattern is None:
        return None
    pattern = str(pattern)
    if not pattern or len(pattern) > 200:
        raise TacacsValidationError(f"{label} pattern must be 1-200 chars")
    # Reject classic catastrophic shapes: nested quantifiers.
    if re.search(r"\([^)]*[+*][^)]*\)\s*[+*{]", pattern):
        raise TacacsValidationError(
            f"{label} pattern has nested quantifiers (backtracking risk)")
    try:
        re.compile(pattern)
    except re.error as e:
        raise TacacsValidationError(f"{label} pattern invalid: {e}")
    return pattern


def validate_rules(rules):
    out = []
    for r in rules or []:
        if not isinstance(r, dict) or r.get("action") not in ("allow", "deny"):
            raise TacacsValidationError("rule action must be allow or deny")
        out.append({
            "action": r["action"],
            "command": validate_regex(r.get("command"), "command"),
            "args": validate_regex(r.get("args"), "args"),
            "description": str(r.get("description") or "")[:255],
        })
    if len(out) > 100:
        raise TacacsValidationError("at most 100 rules per policy")
    return out


def hash_password(password: str) -> str:
    """SHA512-crypt hash tac_plus-ng verifies via `crypt`."""
    if not password or len(password) < 8:
        raise TacacsValidationError("password must be at least 8 characters")
    salt = _secrets.token_hex(8)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            import crypt  # Python 3.12 backend image; removed in 3.13
            hashed = crypt.crypt(password, f"$6$rounds=5000${salt}")
    except ImportError:
        hashed = None
    if not hashed:
        # Fallback: openssl passwd -6 (password via stdin, never argv).
        proc = subprocess.run(
            ["openssl", "passwd", "-6", "-salt", salt, "-stdin"],
            input=password, capture_output=True, text=True, timeout=10)
        hashed = proc.stdout.strip()
    if not hashed or not hashed.startswith("$6$"):
        raise TacacsValidationError("could not hash password")
    return hashed


def verify_password(password: str, hashed: str | None) -> bool:
    if not password or not hashed:
        return False
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            import crypt
            return _secrets.compare_digest(
                crypt.crypt(password, hashed) or "", hashed)
    except ImportError:
        return False


def redact_command(command: str | None) -> str | None:
    if not command:
        return command
    return _SECRET_ARG_RE.sub(r"\1 ********", command)


# --- state / effective policy ----------------------------------------------

def get_or_create_state(db: Session) -> TacacsServiceState:
    state = db.query(TacacsServiceState).filter_by(key="default").first()
    if state is None:
        state = TacacsServiceState(key="default", enabled=False)
        db.add(state)
        db.commit()
        db.refresh(state)
    return state


def _user_groups(db, user: TacacsUser):
    return (db.query(TacacsGroup)
            .join(TacacsUserGroup,
                  TacacsUserGroup.group_id == TacacsGroup.id)
            .filter(TacacsUserGroup.user_id == user.id)
            .order_by(TacacsGroup.name).all())


def effective_policy(db, user: TacacsUser) -> dict:
    """Deterministic: user override -> primary group -> global default.
    Privilege is never the max of unrelated groups."""
    primary = (db.query(TacacsGroup).filter_by(id=user.primary_group_id)
               .first() if user.primary_group_id else None)
    priv = user.privilege_level
    if priv is None and primary is not None:
        priv = primary.privilege_level
    if priv is None:
        priv = 1
    av_id = user.av_profile_id or (primary.av_profile_id if primary else None)
    av = (db.query(TacacsAvProfile).filter_by(id=av_id).first()
          if av_id else None)
    pol_id = (user.command_policy_id
              or (primary.command_policy_id if primary else None))
    policy = (db.query(TacacsCommandPolicy).filter_by(id=pol_id).first()
              if pol_id else None)
    pairs = [{"name": "priv-lvl", "value": str(priv), "mandatory": True}]
    seen = {"priv-lvl"}
    for p in (av.av_pairs if av else []):
        if p["name"] not in seen:
            pairs.append({"name": p["name"], "value": p["value"],
                          "mandatory": bool(p.get("mandatory", True))})
            seen.add(p["name"])
    if primary is not None:
        if primary.session_timeout:
            pairs.append({"name": "timeout",
                          "value": str(primary.session_timeout),
                          "mandatory": False})
        if primary.idle_timeout:
            pairs.append({"name": "idletime",
                          "value": str(primary.idle_timeout),
                          "mandatory": False})
    return {"privilege_level": priv, "av_pairs": pairs,
            "primary_group": primary.name if primary else None,
            "av_profile": av.name if av else None,
            "command_policy": policy.name if policy else None,
            "_policy_row": policy}


def evaluate_command(policy: TacacsCommandPolicy | None,
                     command: str) -> dict:
    """Deny wins on overlap; else first allow; else policy default
    (deny when no policy). Mirrors generated daemon script."""
    command = (command or "").strip()
    if policy is None or not policy.enabled:
        return {"decision": "deny", "rule": None,
                "reason": "no enabled command policy (default deny)"}
    parts = command.split(None, 1)
    cmd = parts[0] if parts else ""
    args = parts[1] if len(parts) > 1 else ""
    first_allow = None
    for idx, rule in enumerate(policy.rules or []):
        if not re.search(rule["command"], command):
            continue
        if rule.get("args") and not re.search(rule["args"], args):
            continue
        hit = {"index": idx, **rule}
        if rule["action"] == "deny":
            return {"decision": "deny", "rule": hit,
                    "reason": f"deny rule {idx} matched (deny wins)"}
        if first_allow is None:
            first_allow = hit
    if first_allow is not None:
        return {"decision": "allow", "rule": first_allow,
                "reason": f"allow rule {first_allow['index']} matched"}
    return {"decision": policy.default_action, "rule": None,
            "reason": f"no rule matched; policy default "
                      f"{policy.default_action}"}


def _client_for_source(db, source_ip: str | None):
    if not source_ip:
        return None
    try:
        addr = ipaddress.ip_address(source_ip)
    except ValueError:
        return None
    for client in db.query(TacacsClient).all():
        try:
            if addr in ipaddress.ip_network(client.ip_or_cidr,
                                            strict=False):
                return client
        except ValueError:
            continue
    return None


def _scope_allowed(db, user, client) -> bool:
    groups = _user_groups(db, user)
    if client.allowed_group_ids:
        if not {str(g.id) for g in groups} & set(client.allowed_group_ids):
            return False
    for g in groups:
        if g.allowed_client_group_ids and client.client_group_id:
            if str(client.client_group_id) in g.allowed_client_group_ids:
                return True
    # If any group restricts client groups and none matched, deny only
    # when every group restricts; unrestricted group allows.
    if groups and all(g.allowed_client_group_ids for g in groups):
        return False
    return True


def simulate(db, *, username=None, client_name=None, command=None) -> dict:
    """Policy simulation without contacting a device/daemon."""
    user = (db.query(TacacsUser).filter_by(username=username).first()
            if username else None)
    client = (db.query(TacacsClient).filter_by(name=client_name).first()
              if client_name else None)
    out = {"username": username, "client": client_name,
           "command": command}
    if user is None:
        out.update(auth="deny", reason="unknown user")
        return out
    now = datetime.utcnow()
    if not user.enabled:
        out.update(auth="deny", reason="user disabled")
        return out
    if user.valid_until and user.valid_until < now:
        out.update(auth="deny", reason="user expired")
        return out
    if user.valid_from and user.valid_from > now:
        out.update(auth="deny", reason="user not yet valid")
        return out
    if client is not None:
        if not client.enabled:
            out.update(auth="deny", reason="client disabled")
            return out
        if not _scope_allowed(db, user, client):
            out.update(auth="deny",
                       reason="user group not allowed on this client")
            return out
    eff = effective_policy(db, user)
    out.update(auth="allow", privilege_level=eff["privilege_level"],
               av_pairs=eff["av_pairs"],
               primary_group=eff["primary_group"],
               command_policy=eff["command_policy"])
    if command is not None:
        if command.strip() == "":
            out["command_decision"] = {
                "decision": "allow", "rule": None,
                "reason": "session authorisation (exec)"}
        else:
            out["command_decision"] = evaluate_command(
                eff["_policy_row"], command)
    return out


def harness_auth(db, *, username, password, source_ip=None,
                 command=None) -> dict:
    """Local harness mirroring daemon decisions (auth + session authz
    + command authz). Real wire proof needs the pinned daemon; this
    never contacts a device and never logs the password."""
    client = _client_for_source(db, source_ip) if source_ip else None
    if source_ip and client is None:
        _record_event(db, "unknown_client", username=username,
                      source_address=source_ip, result="reject",
                      reason="unknown client", source="local_harness")
        return {"result": "reject", "reason": "unknown client"}
    if client is not None and not client.enabled:
        return {"result": "reject", "reason": "client disabled"}
    user = db.query(TacacsUser).filter_by(username=username).first()
    now = datetime.utcnow()
    ok = bool(user and user.enabled
              and not (user.valid_until and user.valid_until < now)
              and verify_password(password, user.password_hash)
              and (client is None or _scope_allowed(db, user, client)))
    if user is not None:
        user.last_auth_at = now
        user.last_auth_result = "accept" if ok else "reject"
        user.failure_count = 0 if ok else (user.failure_count or 0) + 1
    if client is not None:
        client.last_seen_at = now
        client.last_auth_result = "accept" if ok else "reject"
    _record_event(db, "auth_success" if ok else "auth_failure",
                  username=username,
                  client_id=client.id if client else None,
                  client_name=client.name if client else None,
                  source_address=source_ip,
                  result="accept" if ok else "reject",
                  reason=None if ok else "authentication failed",
                  source="local_harness")
    db.commit()
    if not ok:
        return {"result": "reject", "reason": "authentication failed"}
    eff = effective_policy(db, user)
    out = {"result": "accept", "privilege_level": eff["privilege_level"],
           "av_pairs": eff["av_pairs"]}
    if command is not None:
        out["command_decision"] = evaluate_command(
            eff["_policy_row"], command) if command.strip() else {
                "decision": "allow", "rule": None,
                "reason": "session authorisation (exec)"}
    return out


# --- config compiler --------------------------------------------------------

def _q(value: str) -> str:
    # Values are validated to exclude quotes/braces/newlines.
    return f'"{value}"'


def _policy_script(policy: TacacsCommandPolicy | None, priv: int,
                   pairs: list) -> list[str]:
    lines = ["\t\tscript {"]
    lines.append("\t\t\tif (service == shell) {")
    lines.append('\t\t\t\tif (cmd == "") {')
    for p in pairs:
        sep = "=" if p.get("mandatory", True) else "*"
        lines.append(f"\t\t\t\t\tset {p['name']} {sep} {p['value']}")
    lines.append("\t\t\t\t\tpermit")
    lines.append("\t\t\t\t}")
    if policy is None or not policy.enabled:
        lines.append("\t\t\t\tdeny")
    else:
        # Deny rules first so deny wins, matching evaluate_command.
        for rule in [r for r in policy.rules if r["action"] == "deny"]:
            lines.append(f"\t\t\t\tif (cmd =~ /{rule['command']}/) deny")
        for rule in [r for r in policy.rules if r["action"] == "allow"]:
            lines.append(f"\t\t\t\tif (cmd =~ /{rule['command']}/) permit")
        lines.append("\t\t\t\tpermit" if policy.default_action == "allow"
                     else "\t\t\t\tdeny")
    lines.append("\t\t\t}")
    lines.append("\t\t\tdeny")
    lines.append("\t\t}")
    return lines


def generate_config(db, *, port: int = 49) -> str:
    """Deterministic tac_plus-ng config. Contains secrets — private."""
    state = get_or_create_state(db)
    lines = [
        "# Generated by MosNIC — do not edit. Contains secrets.",
        f"# daemon tac_plus-ng pin {DAEMON_PIN}",
        "id = spawnd {",
        "\tbackground = no",
        f"\tlisten {{ port = {port} }}",
        "\tspawn { instances min = 1 instances max = 32 }",
        "}",
        "id = tac_plus-ng {",
        "\tlog authlog { destination = /srv/tacacs-config/logs/auth.log }",
        "\tlog authorlog { destination = /srv/tacacs-config/logs/author.log }",
        "\tlog acctlog { destination = /srv/tacacs-config/logs/acct.log }",
        "\tauthentication log = authlog",
        "\tauthorization log = authorlog",
        "\taccounting log = acctlog",
    ]
    groups = db.query(TacacsGroup).order_by(TacacsGroup.name).all()
    for g in groups:
        if g.enabled:
            lines.append(f"\tgroup {g.name}")
    clients = (db.query(TacacsClient).filter_by(enabled=True)
               .order_by(TacacsClient.name).all())
    for c in clients:
        secret = decrypt_secret(c.secret_encrypted)
        if not secret:
            raise TacacsValidationError(
                f"client {c.name} secret unusable; re-enter it")
        lines += [f"\tdevice {c.name} {{",
                  f"\t\taddress = {c.ip_or_cidr}",
                  f"\t\tkey = {_q(secret)}",
                  "\t}"]
    users = (db.query(TacacsUser).filter_by(enabled=True)
             .order_by(TacacsUser.username).all())
    for u in users:
        if not u.password_hash:
            continue
        eff = effective_policy(db, u)
        lines.append(f"\tuser {u.username} {{")
        lines.append(f"\t\tpassword login = crypt {u.password_hash}")
        lines.append("\t\tpassword pap = login")
        if u.enable_password_hash:
            lines.append(
                f"\t\tenable {eff['privilege_level']} = crypt "
                f"{u.enable_password_hash}")
        members = [g.name for g in _user_groups(db, u) if g.enabled]
        if members:
            lines.append(f"\t\tmember = {','.join(members)}")
        if u.valid_until:
            lines.append(f"\t\tvalid until = "
                         f"{u.valid_until.strftime('%Y-%m-%d')}")
        lines.append("\t\tprofile {")
        lines += _policy_script(eff["_policy_row"],
                                eff["privilege_level"], eff["av_pairs"])
        lines.append("\t\t}")
        lines.append("\t}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def config_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def redacted_summary(db, text: str) -> dict:
    return {
        "hash": config_hash(text),
        "lines": text.count("\n"),
        "clients": db.query(TacacsClient).filter_by(enabled=True).count(),
        "users": db.query(TacacsUser).filter_by(enabled=True).count(),
        "groups": db.query(TacacsGroup).filter_by(enabled=True).count(),
        "note": "Raw config contains secrets and is never returned.",
    }


def validate_config(db, text: str) -> tuple[str, str]:
    """Daemon check if binary present, else honest structural check."""
    # Semantic checks first.
    if "0.0.0.0/0" in text or "::/0" in text:
        return "failed", "broad client CIDR present"
    if text.count("{") != text.count("}"):
        return "failed", "unbalanced braces"
    binary = shutil.which("tac_plus-ng")
    if not binary:
        return ("structural_only",
                "tac_plus-ng binary not present in this environment; "
                "structural + semantic checks only — daemon validation "
                "required before live enable")
    CONFIG_ROOT.mkdir(parents=True, exist_ok=True)
    candidate = CONFIG_ROOT / "candidate.cfg"
    candidate.write_text(text)
    os.chmod(candidate, 0o600)
    proc = subprocess.run([binary, "-P", str(candidate)],
                          capture_output=True, text=True, timeout=15)
    # -P parses config in tac_plus-ng; any non-zero = invalid.
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "parse failed")[:500]
        # Never echo config lines (secrets) back.
        return "failed", "daemon rejected candidate config"
    return "daemon_validated", "tac_plus-ng parsed candidate config"


def stage_and_promote(db, actor_id=None) -> TacacsConfigVersion:
    state = get_or_create_state(db)
    try:
        text = generate_config(db, port=state.port or 49)
    except TacacsValidationError as e:
        version = TacacsConfigVersion(
            config_hash=config_hash(""), status="validation_failed",
            validation_status="failed", validation_detail=str(e),
            created_by=actor_id)
        db.add(version)
        state.last_validation_status = "failed"
        state.last_error = str(e)
        db.commit()
        db.refresh(version)
        return version
    status, detail = validate_config(db, text)
    version = TacacsConfigVersion(
        config_hash=config_hash(text),
        status="validated" if status != "failed" else "validation_failed",
        validation_status=status, validation_detail=detail,
        redacted_summary=redacted_summary(db, text), created_by=actor_id)
    db.add(version)
    db.flush()
    state.last_validation_status = status
    state.last_validation_at = datetime.utcnow()
    if status == "failed":
        state.last_error = detail
        db.commit()
        db.refresh(version)
        return version
    # Atomic promote: current -> previous, candidate -> current (0600).
    try:
        CONFIG_ROOT.mkdir(parents=True, exist_ok=True)
        (CONFIG_ROOT / "logs").mkdir(exist_ok=True)
        current = CONFIG_ROOT / "current.cfg"
        previous = CONFIG_ROOT / "previous.cfg"
        tmp = CONFIG_ROOT / "candidate.cfg"
        tmp.write_text(text)
        os.chmod(tmp, 0o600)
        if current.exists():
            os.replace(current, previous)
            os.chmod(previous, 0o600)
        os.replace(tmp, current)
        os.chmod(current, 0o600)
    except OSError as e:
        # Filesystem may be unavailable in tests/dev; DB state still
        # records validation, running_state stays honest.
        state.last_error = f"config write failed: {e.__class__.__name__}"
        version.status = "validated"
        db.commit()
        db.refresh(version)
        return version
    version.status = "promoted"
    version.promoted_at = datetime.utcnow()
    state.current_config_version_id = version.id
    state.current_config_hash = version.config_hash
    state.last_promoted_at = version.promoted_at
    state.last_error = None
    db.commit()
    db.refresh(version)
    return version


def rollback(db) -> dict:
    state = get_or_create_state(db)
    previous = CONFIG_ROOT / "previous.cfg"
    current = CONFIG_ROOT / "current.cfg"
    if not previous.exists():
        return {"ok": False,
                "detail": "no previous known-good config retained"}
    os.replace(previous, current)
    os.chmod(current, 0o600)
    state.current_config_hash = config_hash(current.read_text())
    db.commit()
    return {"ok": True, "detail": "previous config restored; reload "
            "the daemon (compose profile restart) to apply",
            "config_hash": state.current_config_hash}


# --- events / accounting ------------------------------------------------------

def _record_event(db, event_type, *, username=None, client_id=None,
                  client_name=None, source_address=None, session_id=None,
                  command=None, result=None, reason=None, av_pairs=None,
                  event_time=None, source="daemon_log"):
    event_time = event_time or datetime.utcnow()
    dedupe_src = json.dumps(
        [event_type, event_time.isoformat(), username, client_name,
         source_address, session_id, command, result],
        sort_keys=True, default=str)
    dedupe = hashlib.sha256(dedupe_src.encode()).hexdigest()
    existing = db.query(TacacsEvent).filter_by(dedupe_key=dedupe).first()
    if existing:
        return existing, False
    row = TacacsEvent(
        dedupe_key=dedupe, event_type=event_type, event_time=event_time,
        username=username, client_id=client_id, client_name=client_name,
        source_address=source_address, session_id=session_id,
        command=redact_command(command), result=result, reason=reason,
        av_pairs=av_pairs or {}, source=source)
    db.add(row)
    db.flush()
    return row, True


def ingest_event(db, payload: dict) -> dict:
    event_type = str(payload.get("event_type") or "")
    allowed = {"auth_success", "auth_failure", "authz_allow",
               "authz_deny", "acct_start", "acct_stop", "acct_command",
               "unknown_client", "config", "daemon"}
    if event_type not in allowed:
        raise TacacsValidationError(f"unknown event_type {event_type!r}")
    event_time = payload.get("event_time")
    if isinstance(event_time, str):
        event_time = datetime.fromisoformat(
            event_time.replace("Z", "+00:00")).replace(tzinfo=None)
    client = None
    if payload.get("client_name"):
        client = (db.query(TacacsClient)
                  .filter_by(name=payload["client_name"]).first())
    row, created = _record_event(
        db, event_type, username=payload.get("username"),
        client_id=client.id if client else None,
        client_name=payload.get("client_name"),
        source_address=payload.get("source_address"),
        session_id=payload.get("session_id"),
        command=payload.get("command"), result=payload.get("result"),
        reason=payload.get("reason"), av_pairs=payload.get("av_pairs"),
        event_time=event_time, source=payload.get("source", "daemon_log"))
    state = get_or_create_state(db)
    state.last_accounting_at = datetime.utcnow()
    db.commit()
    return {"id": str(row.id), "created": created,
            "event_type": row.event_type}


def parse_daemon_log_line(line: str) -> dict | None:
    """Best-effort parser for tac_plus-ng auth/acct log lines.
    Format varies by version; unknown lines return None rather
    than inventing data. Passwords/secrets are never extracted."""
    line = line.strip()
    if not line:
        return None
    m = re.search(r"(?P<user>\S+)\s+@\s+(?P<client>\S+)", line)
    username = m.group("user") if m else None
    client = m.group("client") if m else None
    low = line.lower()
    if "accounting" in low or "acct" in low:
        etype = "acct_command" if "cmd" in low else "acct_start"
    elif "denied" in low or "reject" in low or "fail" in low:
        etype = "auth_failure"
    elif "permit" in low or "accept" in low or "success" in low:
        etype = "auth_success"
    else:
        return None
    cmd = None
    cm = re.search(r"cmd[= ]+\"?([^\"]+)", line)
    if cm:
        cmd = cm.group(1).strip()
    return {"event_type": etype, "username": username,
            "client_name": client, "command": cmd,
            "result": "reject" if etype == "auth_failure" else "accept"}


def purge_old_events(db, retention_days: int) -> int:
    cutoff = datetime.utcnow() - timedelta(days=retention_days)
    deleted = (db.query(TacacsEvent)
               .filter(TacacsEvent.event_time < cutoff).delete())
    db.commit()
    return deleted


def status_summary(db) -> dict:
    state = get_or_create_state(db)
    day_ago = datetime.utcnow() - timedelta(days=1)
    recent_failures = (db.query(TacacsEvent)
                       .filter(TacacsEvent.event_type == "auth_failure",
                               TacacsEvent.event_time >= day_ago).count())
    checklist = state.break_glass_checklist or {}
    return {
        "enabled": state.enabled,
        "running_state": state.running_state,
        "daemon": DAEMON, "daemon_pin": DAEMON_PIN,
        "bind_address": state.bind_address, "port": state.port,
        "accounting_retention_days": state.accounting_retention_days,
        "current_config_hash": state.current_config_hash,
        "last_validation_status": state.last_validation_status,
        "last_validation_at": (state.last_validation_at.isoformat()
                               if state.last_validation_at else None),
        "last_promoted_at": (state.last_promoted_at.isoformat()
                             if state.last_promoted_at else None),
        "last_accounting_at": (state.last_accounting_at.isoformat()
                               if state.last_accounting_at else None),
        "last_error": state.last_error,
        "break_glass_checklist": {k: bool(checklist.get(k))
                                  for k in BREAK_GLASS_ITEMS},
        "break_glass_complete": all(checklist.get(k)
                                    for k in BREAK_GLASS_ITEMS),
        "counts": {
            "users": db.query(TacacsUser).count(),
            "enabled_users": db.query(TacacsUser)
            .filter_by(enabled=True).count(),
            "groups": db.query(TacacsGroup).count(),
            "clients": db.query(TacacsClient).count(),
            "enabled_clients": db.query(TacacsClient)
            .filter_by(enabled=True).count(),
            "client_groups": db.query(TacacsClientGroup).count(),
            "command_policies": db.query(TacacsCommandPolicy).count(),
            "av_profiles": db.query(TacacsAvProfile).count(),
            "events": db.query(TacacsEvent).count(),
            "recent_auth_failures_24h": recent_failures,
        },
        "warnings": [
            "Off by default: enabling here publishes no listener. "
            "Start the compose tacacs profile on the host to listen "
            "on TCP/49 (HOST_LAN_IP only).",
            "Legacy TACACS+ is obfuscation, not encryption: trusted "
            "management network only, never internet-exposed.",
            "Every device must keep a local break-glass admin "
            "independent of MosNIC.",
            "Command authorisation only works when the device is "
            "configured to ask for it.",
        ],
    }


def report_summary(db: Session) -> dict:
    """Executive counts only — no names, IPs, commands or secrets."""
    s = status_summary(db)
    return {"enabled": s["enabled"], **s["counts"]}
