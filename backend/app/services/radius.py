"""RADIUS (PAP) authentication via pyrad.

Design notes:
- No schema change: RADIUS users are auto-provisioned as ordinary User
  rows (auth_source records the method since 1.36.0). A provisioned
  account gets an
  Argon2 hash of a random 64-char secret, so it can never be logged into
  locally by guessing a password.
- The shared secret and the user's password are NEVER logged.
- An unreachable server / timeout is reported as status "unavailable"
  (never as "reject"), so callers can fall back to local DB auth and the
  local admin is never locked out by a RADIUS outage.
- pyrad ships no dictionary file, so a minimal one (the attributes we
  send/read) is embedded here and loaded from a StringIO.
- pyrad's ``retries`` is the TOTAL number of send attempts
  (``range(retries)`` in ``Client._SendPacket``), so 0 would never send;
  validation in settings.py therefore requires retries >= 1.
"""
from __future__ import annotations

import io
import json
import logging
from dataclasses import dataclass, field

from pyrad import packet as radius_packet
from pyrad.client import Client, Timeout as RadiusTimeout
from pyrad.dictionary import Dictionary
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Setting
from ..permissions import BASE_ROLES, LEGACY_ROLE_MAP
from .secrets import decrypt_secret_or_legacy

logger = logging.getLogger("mosnic.radius")

# Placeholder shown by GET /settings when a secret is stored. PUT treats
# this exact value as "keep the stored secret" (never overwrites it).
MASKED_SECRET = "********"

# Current (post-RBAC) role names. Legacy names (admin /
# network_admin / readonly) are translated by resolve_role() via
# LEGACY_ROLE_MAP — they are accepted in radius_role_map values and
# in group attributes, but never returned.
VALID_ROLES = tuple(BASE_ROLES)

# Minimal RADIUS dictionary: only the attributes this module sends or
# reads. User-Password is encrypt=1 (RFC 2865 password hiding).
_DICTIONARY = """
ATTRIBUTE User-Name 1 string
ATTRIBUTE User-Password 2 string encrypt=1
ATTRIBUTE Reply-Message 18 string
ATTRIBUTE Filter-Id 11 string
ATTRIBUTE Class 25 octets
"""


@dataclass
class RadiusConfig:
    enabled: bool = False
    host: str = ""
    port: int = 1812
    secret: str = ""
    timeout: int = 5
    retries: int = 2
    role_map: dict = field(default_factory=dict)


@dataclass
class RadiusResult:
    """Outcome of one Access-Request.

    status: "accept" | "reject" | "unavailable".
    attributes: reply attributes as lists of decoded strings
        (only Filter-Id / Class / Reply-Message are collected).
    detail: human-readable explanation; never contains the secret or
        the user's password.
    """
    status: str
    attributes: dict = field(default_factory=dict)
    detail: str = ""


def load_radius_config(db: Session | None = None, rows: dict | None = None) -> RadiusConfig:
    """Effective RADIUS config: env vars (config.py) as the fallback,
    overridden by any rows stored in the settings table."""
    env = get_settings()
    values = {
        "radius_enabled": str(env.RADIUS_ENABLED).lower(),
        "radius_host": env.RADIUS_HOST,
        "radius_port": str(env.RADIUS_PORT),
        "radius_secret": env.RADIUS_SECRET,
        "radius_timeout": str(env.RADIUS_TIMEOUT),
        "radius_retries": str(env.RADIUS_RETRIES),
        "radius_role_map": env.RADIUS_ROLE_MAP,
    }
    stored_secret = None
    if rows is not None:
        for key, value in rows.items():
            if key in values and value is not None:
                values[key] = value
                if key == "radius_secret":
                    stored_secret = value
    elif db is not None:
        for row in db.query(Setting).filter(Setting.key.like("radius_%")).all():
            if row.key in values and row.value is not None:
                values[row.key] = row.value
                if row.key == "radius_secret":
                    stored_secret = row.value
    if stored_secret:
        # Fernet at rest since 1.36.0; legacy plaintext still works
        # and is re-encrypted on the next settings save.
        values["radius_secret"] = decrypt_secret_or_legacy(stored_secret)
    role_map: dict = {}
    try:
        parsed = json.loads(values["radius_role_map"] or "{}")
        if isinstance(parsed, dict):
            role_map = {str(k): str(v) for k, v in parsed.items()}
    except (ValueError, TypeError):
        logger.warning("radius_role_map is not valid JSON; ignoring it")
    try:
        port = int(values["radius_port"])
    except (TypeError, ValueError):
        port = 1812
    try:
        timeout = int(values["radius_timeout"])
    except (TypeError, ValueError):
        timeout = 5
    try:
        retries = int(values["radius_retries"])
    except (TypeError, ValueError):
        retries = 2
    return RadiusConfig(
        enabled=values["radius_enabled"] == "true",
        host=(values["radius_host"] or "").strip(),
        port=port,
        secret=values["radius_secret"] or "",
        timeout=timeout,
        retries=retries,
        role_map=role_map,
    )


def _build_client(cfg: RadiusConfig) -> Client:
    """Seam for tests: monkeypatch this to avoid real network I/O."""
    dictionary = Dictionary(io.StringIO(_DICTIONARY))
    return Client(server=cfg.host, authport=cfg.port, secret=cfg.secret.encode(),
                  timeout=cfg.timeout, retries=cfg.retries, dict=dictionary)


def _decode_values(raw) -> list:
    out = []
    for v in raw or []:
        if isinstance(v, bytes):
            out.append(v.decode("utf-8", errors="replace"))
        else:
            out.append(str(v))
    return out


def authenticate_radius(cfg: RadiusConfig, username: str, password: str) -> RadiusResult:
    """Send one PAP Access-Request. Never raises for server-side
    problems: those come back as status "unavailable"."""
    if not cfg.host or not cfg.secret:
        return RadiusResult(status="unavailable",
                            detail="RADIUS host or shared secret is not configured")
    try:
        client = _build_client(cfg)
        req = client.CreateAuthPacket(code=radius_packet.AccessRequest, User_Name=username)
        req["User-Password"] = req.PwCrypt(password)
        reply = client.SendPacket(req)
    except RadiusTimeout:
        logger.warning("RADIUS server %s:%s did not respond", cfg.host, cfg.port)
        return RadiusResult(status="unavailable",
                            detail=f"No response from RADIUS server {cfg.host}:{cfg.port} "
                                   f"(timeout {cfg.timeout}s x {cfg.retries} attempts)")
    except OSError as exc:
        logger.warning("RADIUS server %s:%s unreachable: %s", cfg.host, cfg.port, exc)
        return RadiusResult(status="unavailable",
                            detail=f"RADIUS server {cfg.host}:{cfg.port} unreachable: {exc}")
    except Exception as exc:  # pyrad PacketError, bad config, etc.
        logger.warning("RADIUS request failed: %s", exc)
        return RadiusResult(status="unavailable", detail=f"RADIUS request failed: {exc}")
    attributes = {
        "Filter-Id": _decode_values(reply.get("Filter-Id")),
        "Class": _decode_values(reply.get("Class")),
        "Reply-Message": _decode_values(reply.get("Reply-Message")),
    }
    if reply.code == radius_packet.AccessAccept:
        return RadiusResult(status="accept", attributes=attributes, detail="Access-Accept")
    if reply.code == radius_packet.AccessReject:
        detail = attributes["Reply-Message"][0] if attributes["Reply-Message"] else "Access-Reject"
        return RadiusResult(status="reject", attributes=attributes, detail=detail)
    if reply.code == radius_packet.AccessChallenge:
        return RadiusResult(status="reject", attributes=attributes,
                            detail="Access-Challenge: server requires further authentication (not supported)")
    return RadiusResult(status="unavailable", attributes=attributes,
                        detail=f"Unexpected RADIUS reply code {reply.code}")


def resolve_role(attributes: dict, role_map: dict,
                 valid_roles=None) -> str:
    """Map RADIUS group attributes to an MosNIC role name (current
    names: junior / senior / manager / superadmin).

    Filter-Id wins over Class; first value wins. The value is looked
    up in radius_role_map first; if it is itself a valid role name it
    is used directly. Legacy names (admin / network_admin / readonly)
    are translated via LEGACY_ROLE_MAP, wherever they appear (group
    attribute or map value). `valid_roles` optionally extends the
    accepted names with custom roles from the DB (pass the names of
    the roles that exist); anything else defaults to junior.
    """
    valid = set(VALID_ROLES)
    if valid_roles:
        valid |= {str(r) for r in valid_roles}

    def _canonical(name):
        name = str(name).strip()
        if name in LEGACY_ROLE_MAP:
            return LEGACY_ROLE_MAP[name]
        return name

    candidate = None
    for attr in ("Filter-Id", "Class"):
        values = attributes.get(attr) or []
        if values:
            candidate = values[0]
            break
    if candidate is None:
        return "junior"
    if candidate in role_map:
        mapped = _canonical(role_map[candidate])
        return mapped if mapped in valid else "junior"
    mapped = _canonical(candidate)
    return mapped if mapped in valid else "junior"
