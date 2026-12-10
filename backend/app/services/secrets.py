"""Shared credential vault (1.10.7 ARP sync).

ONE key derivation for the whole app, factored out of
``services/totp.py`` (which previously owned it at ``_fernet()``):

  Fernet key = base64.urlsafe_b64encode(SHA-256(SECRET_KEY)),
  derived from the app's existing SECRET_KEY env var on every use.

Fernet is AES-128-CBC + HMAC-SHA256 (authenticated encryption) from
the ``cryptography`` package. No new key material is stored anywhere
and there is NO second derivation and NO new FERNET_KEY env var —
``totp.py`` now imports these helpers (its ``encrypt_totp_secret`` /
``decrypt_totp_secret`` are thin wrappers, so nothing else breaks).

Consequence (same as TOTP, documented): rotating SECRET_KEY orphans
every stored credential — decryption fails and returns None. The
recovery is re-entering the credential in the source form (ARP
sources) or a superadmin TOTP reset. Callers must treat a None
decryption as "credential unusable, needs re-entry", never as an
empty secret.

Rules (ARP-sync brief §3, Deep Discovery vault §3):
- secrets are masked on read ("********", the UserSetting pattern);
- never appear in Celery logs, runner output, run rows, audit
  descriptions, reports, error messages, or the project notes;
- passed to workers only as transient Celery task args, never
  persisted on a run row.
"""
from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from ..config import get_settings


def _fernet() -> Fernet:
    """Fernet keyed by SHA-256(SECRET_KEY) — see module docstring."""
    digest = hashlib.sha256(get_settings().SECRET_KEY.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(secret: str) -> str:
    """Fernet-encrypt ``secret``; returns the ciphertext string."""
    return _fernet().encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_secret(encrypted: str | None) -> str | None:
    """Returns the plaintext secret, or None when there is nothing
    stored or the stored value cannot be decrypted (e.g. SECRET_KEY
    rotated — caller treats that as 'credential unusable, re-enter
    it'). Never raises on bad input."""
    if not encrypted:
        return None
    try:
        return _fernet().decrypt(encrypted.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


def secret_fingerprint(secret: str) -> str:
    """Display/dedup fingerprint only: sha256 hex, first 12 chars.
    Never a substitute for the secret itself."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:12]


def looks_like_fernet_token(value: str | None) -> bool:
    """True when ``value`` is plausibly a Fernet token (urlsafe-b64
    whose first decoded byte is the 0x80 version marker)."""
    if not value:
        return False
    try:
        raw = base64.urlsafe_b64decode(value.encode("utf-8"))
    except Exception:
        return False
    return len(raw) > 57 and raw[0] == 0x80


def decrypt_secret_or_legacy(value: str | None) -> str:
    """Fernet-decrypt when possible; a non-Fernet value is legacy
    plaintext (radius_secret before 1.36.0) and is used as-is — the
    settings save path re-encrypts it. A Fernet-looking value that
    fails decryption is unusable (SECRET_KEY rotated) -> ""."""
    if not value:
        return ""
    plain = decrypt_secret(value)
    if plain is not None:
        return plain
    return "" if looks_like_fernet_token(value) else value
