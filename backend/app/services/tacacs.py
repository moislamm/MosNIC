"""TACACS+ authentication (PAP/ASCII) — in-tree minimal client.

Brief D1: pin ``tacacs_plus==2.6`` and verify, else build the minimal
in-tree client. Verified 2026-12-09: the library installs, but its
``TACACSAuthenticationStart.__str__`` includes the PAP password in the
``data`` field and ``client.send`` debug-logs that body — a password
in a log line, which MosNIC's vault rules forbid outright. Its
``authorize()`` also defaults a missing ``priv-lvl`` to 15. So this
module is the brief's in-tree fallback: AUTHEN (PAP + ASCII) plus one
AUTHOR request to read role AV pairs, RFC 8907 MD5 body obfuscation,
no new dependency. CHAP is not implemented and is not offered in the
UI or accepted by settings validation.

Three-state contract mirrors services/radius.py: accept / reject /
unavailable. Unavailable (timeout, unreachable, misconfigured, bad
secret surfacing as a protocol error) never means reject, so the
login chain can fall through and the local admin is never locked out
by a TACACS+ outage. The shared secret and password are never logged
or returned in ``detail``. Body obfuscation is NOT encryption —
TACACS+ belongs on a trusted LAN only.
"""
from __future__ import annotations

import hashlib
import json
import logging
import secrets as _secrets
import socket
import struct
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Setting
from ..permissions import BASE_ROLES, LEGACY_ROLE_MAP
from .secrets import decrypt_secret, looks_like_fernet_token

logger = logging.getLogger("mosnic.tacacs")

MASKED_SECRET = "********"
VALID_ROLES = tuple(BASE_ROLES)
AUTH_TYPES = ("pap", "ascii")

_MAJOR = 0xC
_TYPE_AUTHEN = 0x01
_TYPE_AUTHOR = 0x02
_ACTION_LOGIN = 0x01
_SVC_LOGIN = 0x01
_AUTHEN_ASCII = 0x01
_AUTHEN_PAP = 0x02
_METH_TACACSPLUS = 0x06
_STATUS_PASS = 0x01
_STATUS_FAIL = 0x02
_STATUS_GETPASS = 0x05
_STATUS_ERROR = 0x07
_AUTHOR_PASS_ADD = 0x01
_AUTHOR_PASS_REPL = 0x02
_PORT_NAME = b"mosnic"
_REM_ADDR = b"mosnic"


@dataclass
class TacacsConfig:
    enabled: bool = False
    host: str = ""
    port: int = 49
    secret: str = ""
    auth_type: str = "pap"
    timeout: int = 5
    retries: int = 2
    role_map: dict = field(default_factory=dict)
    role_attr: str = "mosnic-role"
    priv_map: dict = field(default_factory=dict)


@dataclass
class TacacsResult:
    status: str  # accept | reject | unavailable
    attributes: dict = field(default_factory=dict)  # {"av_pairs": [...]}
    detail: str = ""


def _json_obj(raw) -> dict:
    try:
        parsed = json.loads(raw or "{}")
        if isinstance(parsed, dict):
            return {str(k): str(v) for k, v in parsed.items()}
    except (ValueError, TypeError):
        logger.warning("tacacs role/priv map is not valid JSON; ignoring it")
    return {}


def _int_or(raw, default):
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def load_tacacs_config(db: Session | None = None, rows: dict | None = None) -> TacacsConfig:
    env = get_settings()
    values = {
        "tacacs_enabled": str(getattr(env, "TACACS_ENABLED", False)).lower(),
        "tacacs_host": getattr(env, "TACACS_HOST", ""),
        "tacacs_port": str(getattr(env, "TACACS_PORT", 49)),
        "tacacs_secret": getattr(env, "TACACS_SECRET", ""),
        "tacacs_auth_type": getattr(env, "TACACS_AUTH_TYPE", "pap"),
        "tacacs_timeout": str(getattr(env, "TACACS_TIMEOUT", 5)),
        "tacacs_retries": str(getattr(env, "TACACS_RETRIES", 2)),
        "tacacs_role_map": getattr(env, "TACACS_ROLE_MAP", "{}"),
        "tacacs_role_attr": getattr(env, "TACACS_ROLE_ATTR", "mosnic-role"),
        "tacacs_priv_map": getattr(env, "TACACS_PRIV_MAP", "{}"),
    }
    stored_secret = None
    if rows is not None:
        for key, value in rows.items():
            if key in values and value is not None:
                values[key] = value
                if key == "tacacs_secret":
                    stored_secret = value
    elif db is not None:
        for row in db.query(Setting).filter(Setting.key.like("tacacs_%")).all():
            if row.key in values and row.value is not None:
                values[row.key] = row.value
                if row.key == "tacacs_secret":
                    stored_secret = row.value
    secret = values["tacacs_secret"] or ""
    if stored_secret:
        # Stored secrets are Fernet-encrypted (settings PUT encrypts).
        # Undecryptable = unusable (SECRET_KEY rotated): report the
        # server unavailable rather than sending ciphertext as secret.
        secret = decrypt_secret(stored_secret) or ""
    auth_type = str(values["tacacs_auth_type"] or "pap").lower()
    if auth_type not in AUTH_TYPES:
        auth_type = "pap"
    return TacacsConfig(
        enabled=str(values["tacacs_enabled"]).lower() == "true",
        host=(values["tacacs_host"] or "").strip(),
        port=_int_or(values["tacacs_port"], 49),
        secret=secret,
        auth_type=auth_type,
        timeout=_int_or(values["tacacs_timeout"], 5),
        retries=max(1, _int_or(values["tacacs_retries"], 2)),
        role_map=_json_obj(values["tacacs_role_map"]),
        role_attr=(values["tacacs_role_attr"] or "mosnic-role").strip() or "mosnic-role",
        priv_map=_json_obj(values["tacacs_priv_map"]),
    )


def _obfuscate(body: bytes, secret: bytes, session_id: int, version: int, seq: int) -> bytes:
    if not secret:
        return body
    out = bytearray()
    pad = b""
    while len(out) < len(body):
        pad = hashlib.md5(secret + struct.pack("!I", session_id)
                          + bytes([version, seq]) + pad).digest()
        out.extend(pad)
    return bytes(b ^ p for b, p in zip(body, out))


def _send_recv(sock, cfg, version, ptype, session_id, seq, body):
    secret = cfg.secret.encode()
    header = struct.pack("!BBBBII", version, ptype, seq, 0, session_id, len(body))
    sock.sendall(header + _obfuscate(body, secret, session_id, version, seq))
    raw_header = b""
    while len(raw_header) < 12:
        chunk = sock.recv(12 - len(raw_header))
        if not chunk:
            raise ConnectionError("TACACS+ server closed the connection")
        raw_header += chunk
    r_version, r_type, r_seq, _flags, r_session, r_len = struct.unpack("!BBBBII", raw_header)
    if (r_version >> 4) != _MAJOR or r_type != ptype or r_session != session_id:
        raise ConnectionError("Unexpected TACACS+ reply header")
    if r_len > 65536:
        raise ConnectionError("TACACS+ reply too large")
    raw_body = b""
    while len(raw_body) < r_len:
        chunk = sock.recv(r_len - len(raw_body))
        if not chunk:
            raise ConnectionError("TACACS+ server closed the connection")
        raw_body += chunk
    return r_seq, _obfuscate(raw_body, secret, session_id, r_version, r_seq)


def _connect(cfg):
    return socket.create_connection((cfg.host, cfg.port), timeout=cfg.timeout)


def _authen_once(cfg, username: str, password: str) -> TacacsResult:
    user_b = username.encode()[:255]
    pass_b = password.encode()
    if len(pass_b) > 255 and cfg.auth_type == "pap":
        return TacacsResult(status="unavailable",
                            detail="Password too long for TACACS+ PAP")
    minor = 1 if cfg.auth_type == "pap" else 0
    version = (_MAJOR << 4) | minor
    authen_type = _AUTHEN_PAP if cfg.auth_type == "pap" else _AUTHEN_ASCII
    data = pass_b if cfg.auth_type == "pap" else b""
    body = struct.pack("BBBBBBBB", _ACTION_LOGIN, 1, authen_type, _SVC_LOGIN,
                       len(user_b), len(_PORT_NAME), len(_REM_ADDR), len(data))
    body += user_b + _PORT_NAME + _REM_ADDR + data
    session_id = _secrets.randbits(32) or 1
    with _connect(cfg) as sock:
        sock.settimeout(cfg.timeout)
        seq, reply = _send_recv(sock, cfg, version, _TYPE_AUTHEN, session_id, 1, body)
        for _ in range(4):  # GETPASS (ASCII) / GETUSER rounds
            if len(reply) < 6:
                raise ConnectionError("Short TACACS+ AUTHEN reply")
            status = reply[0]
            msg_len, data_len = struct.unpack("!HH", reply[2:6])
            server_msg = reply[6:6 + msg_len].decode("utf-8", "replace")
            if status == _STATUS_PASS:
                return TacacsResult(status="accept", detail="AUTHEN PASS")
            if status == _STATUS_FAIL:
                return TacacsResult(status="reject",
                                    detail=server_msg or "AUTHEN FAIL")
            if status == _STATUS_ERROR:
                return TacacsResult(status="unavailable",
                                    detail=f"TACACS+ server error: {server_msg or 'ERROR'}")
            if status == _STATUS_GETPASS:
                cont = struct.pack("!HHB", len(pass_b), 0, 0) + pass_b
                seq, reply = _send_recv(sock, cfg, version, _TYPE_AUTHEN,
                                        session_id, seq + 1, cont)
                continue
            return TacacsResult(status="unavailable",
                                detail=f"Unexpected TACACS+ AUTHEN status {status}")
    return TacacsResult(status="unavailable", detail="TACACS+ authentication did not complete")


def _authorize_av_pairs(cfg, username: str) -> list:
    """One AUTHOR request for role AV pairs. Failure is not fatal:
    authentication already passed, so an authorisation problem means
    junior, never a failed login."""
    user_b = username.encode()[:255]
    args = [b"service=shell", b"cmd="]
    authen_type = _AUTHEN_PAP if cfg.auth_type == "pap" else _AUTHEN_ASCII
    body = struct.pack("BBBBBBBB", _METH_TACACSPLUS, 1, authen_type, _SVC_LOGIN,
                       len(user_b), len(_PORT_NAME), len(_REM_ADDR), len(args))
    body += bytes(len(a) for a in args) + user_b + _PORT_NAME + _REM_ADDR
    for a in args:
        body += a
    version = (_MAJOR << 4)
    session_id = _secrets.randbits(32) or 1
    try:
        with _connect(cfg) as sock:
            sock.settimeout(cfg.timeout)
            _seq, reply = _send_recv(sock, cfg, version, _TYPE_AUTHOR,
                                     session_id, 1, body)
        if len(reply) < 6:
            return []
        status, arg_cnt = reply[0], reply[1]
        if status not in (_AUTHOR_PASS_ADD, _AUTHOR_PASS_REPL):
            return []
        msg_len, data_len = struct.unpack("!HH", reply[2:6])
        lens = list(reply[6:6 + arg_cnt])
        pos = 6 + arg_cnt + msg_len + data_len
        pairs = []
        for n in lens:
            pairs.append(reply[pos:pos + n].decode("utf-8", "replace"))
            pos += n
        return [p for p in pairs if p]
    except Exception as exc:  # noqa: BLE001 - authorisation is best-effort
        logger.warning("TACACS+ authorisation lookup failed: %s", type(exc).__name__)
        return []


def authenticate_tacacs(cfg: TacacsConfig, username: str, password: str) -> TacacsResult:
    """Never raises for server-side problems: those are "unavailable"."""
    if not cfg.host or not cfg.secret:
        return TacacsResult(status="unavailable",
                            detail="TACACS+ host or shared secret is not configured")
    last_detail = ""
    for _attempt in range(max(1, cfg.retries)):
        try:
            result = _authen_once(cfg, username, password)
        except (socket.timeout, TimeoutError):
            last_detail = (f"No response from TACACS+ server {cfg.host}:{cfg.port} "
                           f"(timeout {cfg.timeout}s x {cfg.retries} attempts)")
            continue
        except OSError as exc:
            last_detail = f"TACACS+ server {cfg.host}:{cfg.port} unreachable: {exc}"
            continue
        except Exception as exc:  # noqa: BLE001 - protocol/config errors
            last_detail = f"TACACS+ request failed: {type(exc).__name__}"
            continue
        if result.status == "accept":
            result.attributes = {"av_pairs": _authorize_av_pairs(cfg, username)}
        return result
    logger.warning("TACACS+ server %s:%s unavailable", cfg.host, cfg.port)
    return TacacsResult(status="unavailable", detail=last_detail)


def resolve_role(attributes: dict, role_map: dict, priv_map: dict | None = None,
                 role_attr: str = "mosnic-role", valid_roles=None) -> str:
    """AV pair named by ``role_attr`` first, then the priv-lvl map,
    then junior. Map values / direct values follow the RADIUS rules
    (legacy translation, custom roles, unmapped -> junior). priv-lvl
    only maps when explicitly present in ``priv_map``."""
    valid = set(VALID_ROLES)
    if valid_roles:
        valid |= {str(r) for r in valid_roles}

    def _canonical(name):
        name = str(name).strip()
        return LEGACY_ROLE_MAP.get(name, name)

    def _mapped(candidate):
        if candidate in role_map:
            mapped = _canonical(role_map[candidate])
            return mapped if mapped in valid else "junior"
        mapped = _canonical(candidate)
        return mapped if mapped in valid else "junior"

    pairs = {}
    for raw in (attributes or {}).get("av_pairs") or []:
        text = str(raw)
        for sep in ("=", "*"):
            if sep in text:
                name, value = text.split(sep, 1)
                pairs.setdefault(name.strip(), value.strip())
                break
    if role_attr in pairs:
        return _mapped(pairs[role_attr])
    priv = pairs.get("priv-lvl")
    if priv is not None and priv_map and str(priv) in priv_map:
        mapped = _canonical(priv_map[str(priv)])
        return mapped if mapped in valid else "junior"
    return "junior"
