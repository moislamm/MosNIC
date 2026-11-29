# MosNIC upgrader — auth.py
"""JWT auth for the upgrader sidecar. Stdlib only (no PyJWT).

The upgrader validates the SAME token the backend issues at login,
signed HS256 (or JWT_ALGORITHM from .env) with the shared SECRET_KEY.
See UPGRADER_CONTRACT.md section 2 for the full story, including the
known gap: backend tokens today carry only ``sub`` (no ``role``
claim), so the role is resolved read-only from Postgres as a fallback
until workstream 1 adds a ``role`` claim to create_access_token().

Secrets are never logged. Tokens are never logged.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import subprocess
import time
from typing import Callable, Optional

# Role names accepted as "superadmin". Legacy "admin" maps to
# superadmin per backend/app/permissions.py::LEGACY_ROLE_MAP.
SUPERADMIN_ROLES = {"superadmin", "admin"}


class AuthError(Exception):
    """Carries the HTTP status the caller should return."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_token(subject: str, secret: str, role: Optional[str] = None,
               expires_in: int = 3600, algorithm: str = "HS256",
               issued_at: Optional[int] = None) -> str:
    """Mint a token (used by tests; the backend mints real ones)."""
    now = issued_at if issued_at is not None else int(time.time())
    header = {"alg": algorithm, "typ": "JWT"}
    payload: dict = {"sub": subject, "exp": now + expires_in, "iat": now}
    if role is not None:
        payload["role"] = role
    h = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h}.{p}".encode("ascii")
    if algorithm == "HS256":
        sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    else:
        raise ValueError(f"unsupported algorithm: {algorithm}")
    return f"{h}.{p}.{_b64url_encode(sig)}"


def verify_token(token: str, secret: str, algorithm: str = "HS256") -> dict:
    """Verify signature + expiry. Returns the payload dict.

    Raises AuthError(401) on any failure. Never raises the raw
    exception (which could leak details); never logs the token.
    """
    if not secret:
        raise AuthError(503, "upgrader SECRET_KEY is not configured")
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(sig_b64)
    except Exception:
        raise AuthError(401, "Invalid token")
    if header.get("alg") != algorithm:
        raise AuthError(401, "Invalid token")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    if algorithm == "HS256":
        expected = hmac.new(secret.encode(), signing_input,
                            hashlib.sha256).digest()
    else:
        raise AuthError(401, "Invalid token")
    if not hmac.compare_digest(expected, signature):
        raise AuthError(401, "Invalid token")
    exp = payload.get("exp")
    if exp is not None and int(exp) <= int(time.time()):
        raise AuthError(401, "Token expired")
    if not payload.get("sub"):
        raise AuthError(401, "Invalid token")
    return payload


def resolve_role_from_db(username: str,
                         resolver: Optional[Callable[[str], Optional[str]]] = None) -> Optional[str]:
    """Read-only role lookup for a username.

    Default resolver shells out to ``docker exec mosnic-postgres psql``
    (SELECT only — the upgrader NEVER writes to the DB). A custom
    resolver can be injected (tests, or a future direct-DB path).
    Returns the role name, or None if unknown / DB unreachable.
    """
    if resolver is not None:
        try:
            return resolver(username)
        except Exception:
            return None
    container = os.environ.get("MOSNIC_POSTGRES_CONTAINER", "mosnic-postgres")
    user = os.environ.get("POSTGRES_USER", "nnic")
    db = os.environ.get("POSTGRES_DB", "nnic")
    # Username is passed as a psql variable, never interpolated into
    # the SQL string (no injection via a crafted `sub` claim).
    sql = ("SELECT r.name FROM users u JOIN roles r ON r.id = u.role_id "
           "WHERE u.username = :'u'")
    try:
        proc = subprocess.run(
            ["docker", "exec", "-T", container, "psql", "-U", user, "-d", db,
             "-tA", "-v", f"u={username}", "-c", sql],
            capture_output=True, text=True, timeout=15)
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    name = (proc.stdout or "").strip().splitlines()
    return name[0].strip() if name and name[0].strip() else None


def require_superadmin(authorization: Optional[str], secret: str,
                       algorithm: str = "HS256",
                       db_resolver: Optional[Callable[[str], Optional[str]]] = None) -> dict:
    """Validate a Bearer token and require a superadmin role.

    Returns the verified payload. Raises AuthError(401/403/503).
    Role resolution: `role` claim first; if absent, read-only DB
    lookup by `sub` (see UPGRADER_CONTRACT.md section 2).
    """
    if not authorization or not authorization.startswith("Bearer "):
        raise AuthError(401, "Not authenticated")
    token = authorization[len("Bearer "):].strip()
    if not token:
        raise AuthError(401, "Not authenticated")
    payload = verify_token(token, secret, algorithm)
    role = payload.get("role")
    if role is None:
        role = resolve_role_from_db(str(payload["sub"]), resolver=db_resolver)
        if role is None:
            raise AuthError(503, "Could not resolve caller role")
    if str(role) not in SUPERADMIN_ROLES:
        raise AuthError(403, "Insufficient role")
    return payload
