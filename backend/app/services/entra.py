"""Entra ID SSO — OIDC authorization-code flow + PKCE (brief §4.2).

No new OIDC dependency: discovery / token exchange via httpx,
id_token verification via python-jose (RS256 against the tenant
JWKS). State is a signed single-use JWT (the totp_token pattern);
the PKCE verifier + nonce live in Redis keyed by the state jti
(10-minute TTL), with an in-process fallback when Redis is down so
a Redis outage cannot break sign-in on the single-backend deploy.
The redirect URI is built only from entra_public_base_url — never
from the request Host header. Entra tokens are never stored.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets as _secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import urlencode

import httpx
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Setting
from ..permissions import BASE_ROLES, LEGACY_ROLE_MAP
from .secrets import decrypt_secret

logger = logging.getLogger("mosnic.entra")

MASKED_SECRET = "********"
VALID_ROLES = tuple(BASE_ROLES)
DEFAULT_AUTHORITY = "https://login.microsoftonline.com"
STATE_TTL_SECONDS = 600
HANDOFF_TTL_MINUTES = 5

_lock = threading.Lock()
_used_jtis: set[str] = set()
_memory_store: dict[str, tuple[float, str]] = {}
_discovery_cache: dict[str, tuple[float, dict]] = {}
_jwks_cache: dict[str, tuple[float, dict]] = {}


class EntraError(Exception):
    """Named SSO failure; str() is safe for audit, never token material."""


@dataclass
class EntraConfig:
    enabled: bool = False
    tenant_id: str = ""
    client_id: str = ""
    client_secret: str = ""
    public_base_url: str = "https://192.168.1.23:8443"
    role_map: dict = field(default_factory=dict)
    authority_base_url: str = DEFAULT_AUTHORITY

    @property
    def redirect_uri(self) -> str:
        return self.public_base_url.rstrip("/") + "/auth/entra/callback"

    @property
    def issuer(self) -> str:
        return f"{self.authority_base_url.rstrip('/')}/{self.tenant_id}/v2.0"


def load_entra_config(db: Session | None = None, rows: dict | None = None) -> EntraConfig:
    env = get_settings()
    values = {
        "entra_enabled": str(getattr(env, "ENTRA_ENABLED", False)).lower(),
        "entra_tenant_id": getattr(env, "ENTRA_TENANT_ID", ""),
        "entra_client_id": getattr(env, "ENTRA_CLIENT_ID", ""),
        "entra_client_secret": getattr(env, "ENTRA_CLIENT_SECRET", ""),
        "entra_public_base_url": getattr(
            env, "ENTRA_PUBLIC_BASE_URL", "https://192.168.1.23:8443"),
        "entra_role_map": getattr(env, "ENTRA_ROLE_MAP", "{}"),
    }
    stored_secret = None
    if rows is not None:
        for key, value in rows.items():
            if key in values and value is not None:
                values[key] = value
                if key == "entra_client_secret":
                    stored_secret = value
    elif db is not None:
        for row in db.query(Setting).filter(Setting.key.like("entra_%")).all():
            if row.key in values and row.value is not None:
                values[row.key] = row.value
                if row.key == "entra_client_secret":
                    stored_secret = row.value
    secret = values["entra_client_secret"] or ""
    if stored_secret:
        secret = decrypt_secret(stored_secret) or ""
    role_map = {}
    try:
        parsed = json.loads(values["entra_role_map"] or "{}")
        if isinstance(parsed, dict):
            role_map = {str(k): str(v) for k, v in parsed.items()}
    except (ValueError, TypeError):
        logger.warning("entra_role_map is not valid JSON; ignoring it")
    authority = (getattr(env, "ENTRA_AUTHORITY_BASE_URL", "") or DEFAULT_AUTHORITY)
    return EntraConfig(
        enabled=str(values["entra_enabled"]).lower() == "true",
        tenant_id=(values["entra_tenant_id"] or "").strip(),
        client_id=(values["entra_client_id"] or "").strip(),
        client_secret=secret,
        public_base_url=(values["entra_public_base_url"]
                         or "https://192.168.1.23:8443").strip().rstrip("/"),
        role_map=role_map,
        authority_base_url=authority.rstrip("/"),
    )


def _http_get_json(url: str) -> dict:
    """Seam for tests (fake IdP)."""
    resp = httpx.get(url, timeout=10, trust_env=False)
    resp.raise_for_status()
    return resp.json()


def _http_post_form(url: str, data: dict) -> dict:
    resp = httpx.post(url, data=data, timeout=10, trust_env=False)
    if resp.status_code >= 400:
        # Never include the response body verbatim beyond the error
        # code: token endpoints echo request details in descriptions.
        try:
            err = resp.json().get("error", "token_error")
        except Exception:
            err = "token_error"
        raise EntraError(f"token exchange rejected ({err})")
    return resp.json()


def discovery(cfg: EntraConfig, force: bool = False) -> dict:
    key = f"{cfg.authority_base_url}|{cfg.tenant_id}"
    now = time.time()
    with _lock:
        cached = _discovery_cache.get(key)
        if cached and not force and now - cached[0] < 86400:
            return cached[1]
    url = (f"{cfg.authority_base_url}/{cfg.tenant_id}"
           "/v2.0/.well-known/openid-configuration")
    try:
        doc = _http_get_json(url)
    except Exception as exc:
        raise EntraError(f"discovery unavailable ({type(exc).__name__})") from exc
    issuer = str(doc.get("issuer") or "")
    if cfg.tenant_id not in issuer:
        raise EntraError("discovery issuer does not match the configured tenant")
    for field_name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not doc.get(field_name):
            raise EntraError(f"discovery document missing {field_name}")
    with _lock:
        _discovery_cache[key] = (now, doc)
    return doc


def jwks(cfg: EntraConfig, doc: dict, force: bool = False) -> dict:
    uri = doc["jwks_uri"]
    now = time.time()
    with _lock:
        cached = _jwks_cache.get(uri)
        if cached and not force and now - cached[0] < 86400:
            return cached[1]
    try:
        keys = _http_get_json(uri)
    except Exception as exc:
        raise EntraError(f"JWKS unavailable ({type(exc).__name__})") from exc
    with _lock:
        _jwks_cache[uri] = (now, keys)
    return keys


def verify_id_token(token: str, cfg: EntraConfig, nonce: str, doc: dict) -> dict:
    """RS256 signature, iss, aud, exp and nonce — any failure is a
    named EntraError. Unknown kid triggers one JWKS refresh."""
    try:
        header = jwt.get_unverified_header(token)
    except JWTError as exc:
        raise EntraError("id_token is not a readable JWT") from exc
    kid = header.get("kid")
    keys = jwks(cfg, doc)
    key = next((k for k in keys.get("keys", []) if k.get("kid") == kid), None)
    if key is None:
        keys = jwks(cfg, doc, force=True)
        key = next((k for k in keys.get("keys", []) if k.get("kid") == kid), None)
    if key is None:
        raise EntraError("id_token signing key (kid) not found in tenant JWKS")
    try:
        claims = jwt.decode(token, key, algorithms=["RS256"],
                            audience=cfg.client_id, issuer=cfg.issuer,
                            options={"verify_at_hash": False})
    except JWTError as exc:
        raise EntraError(f"id_token verification failed ({exc})") from exc
    if claims.get("nonce") != nonce:
        raise EntraError("id_token nonce mismatch")
    if not claims.get("preferred_username"):
        raise EntraError("id_token has no preferred_username claim")
    return claims


def resolve_role(groups, role_map: dict, valid_roles=None) -> str:
    valid = set(VALID_ROLES)
    if valid_roles:
        valid |= {str(r) for r in valid_roles}
    for group in groups or []:
        group = str(group)
        if group in role_map:
            mapped = LEGACY_ROLE_MAP.get(str(role_map[group]).strip(),
                                         str(role_map[group]).strip())
            return mapped if mapped in valid else "junior"
    return "junior"


def groups_overage(claims: dict) -> bool:
    return bool(claims.get("_claim_names") or claims.get("_claim_sources")) \
        and not claims.get("groups")


# --- state / PKCE / handoff -------------------------------------------

def _redis_client():
    try:
        import redis as redis_lib
        client = redis_lib.Redis.from_url(
            get_settings().REDIS_URL, socket_connect_timeout=2,
            socket_timeout=2, decode_responses=True)
        client.ping()
        return client
    except Exception:
        return None


def _store_put(key: str, value: str) -> None:
    client = _redis_client()
    if client is not None:
        try:
            client.setex(key, STATE_TTL_SECONDS, value)
            return
        except Exception:
            pass
    with _lock:
        _memory_store[key] = (time.time() + STATE_TTL_SECONDS, value)


def _store_pop(key: str) -> str | None:
    client = _redis_client()
    if client is not None:
        try:
            value = client.getdel(key)
            if value is not None:
                return value
        except Exception:
            pass
    with _lock:
        item = _memory_store.pop(key, None)
    if item and item[0] > time.time():
        return item[1]
    return None


def _signed_token(purpose: str, subject: str, minutes: int) -> tuple[str, str]:
    jti = str(uuid.uuid4())
    payload = {"sub": subject, "purpose": purpose, "jti": jti,
               "exp": datetime.utcnow() + timedelta(minutes=minutes)}
    token = jwt.encode(payload, get_settings().SECRET_KEY, algorithm="HS256")
    return token, jti


def _resolve_signed(token: str, purpose: str) -> dict | None:
    try:
        payload = jwt.decode(token, get_settings().SECRET_KEY,
                             algorithms=["HS256"],
                             options={"verify_aud": False})
    except JWTError:
        return None
    if payload.get("purpose") != purpose or not payload.get("jti"):
        return None
    with _lock:
        if payload["jti"] in _used_jtis:
            return None
    return payload


def _consume_jti(jti: str) -> None:
    with _lock:
        _used_jtis.add(jti)


def create_login_state() -> tuple[str, str, str]:
    """Returns (state_jwt, code_challenge, nonce); verifier+nonce are
    stored server-side keyed by the state jti."""
    verifier = _secrets.token_urlsafe(64)[:128]
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    nonce = _secrets.token_urlsafe(32)
    state, jti = _signed_token("sso_state", "entra", STATE_TTL_SECONDS // 60)
    _store_put(f"mosnic:sso:state:{jti}",
               json.dumps({"verifier": verifier, "nonce": nonce}))
    return state, challenge, nonce


def consume_login_state(state: str) -> dict | None:
    payload = _resolve_signed(state, "sso_state")
    if payload is None:
        return None
    stored = _store_pop(f"mosnic:sso:state:{payload['jti']}")
    _consume_jti(payload["jti"])
    if not stored:
        return None
    try:
        return json.loads(stored)
    except ValueError:
        return None


def authorize_url(cfg: EntraConfig, doc: dict, state: str,
                  challenge: str, nonce: str) -> str:
    params = {
        "client_id": cfg.client_id,
        "response_type": "code",
        "redirect_uri": cfg.redirect_uri,
        "response_mode": "query",
        "scope": "openid profile email",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return doc["authorization_endpoint"] + "?" + urlencode(params)


def exchange_code(cfg: EntraConfig, doc: dict, code: str, verifier: str) -> str:
    data = {
        "client_id": cfg.client_id,
        "client_secret": cfg.client_secret,
        "code": code,
        "redirect_uri": cfg.redirect_uri,
        "grant_type": "authorization_code",
        "code_verifier": verifier,
    }
    body = _http_post_form(doc["token_endpoint"], data)
    id_token = body.get("id_token")
    if not id_token:
        raise EntraError("token response has no id_token")
    return id_token


def create_handoff(username: str) -> str:
    token, _jti = _signed_token("sso_handoff", username, HANDOFF_TTL_MINUTES)
    return token


def consume_handoff(token: str) -> str | None:
    payload = _resolve_signed(token, "sso_handoff")
    if payload is None or not payload.get("sub"):
        return None
    _consume_jti(payload["jti"])
    return str(payload["sub"])
