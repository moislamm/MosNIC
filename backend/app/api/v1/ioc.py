"""Threat-intelligence IOC endpoints (MosNIC 1.23.0, misp-brief.md).

  GET  /ioc/lookup?ip=… | ?domain=… — one IP/domain against the LOCAL
         cache only (findings.view). No per-lookup call to any
         provider. Private addresses are never matched; the response
         carries a top-level "note" (string or null) saying why when
         there is something to note.
  GET  /ioc/status — enabled flag, cache age, one row per feed
         (settings.view).
  POST /ioc/rotate-token — fresh blocklist token, returned ONCE,
         never logged (settings.edit).
  GET  /ioc/blocklist.txt | /blocklist-domains.txt | /suricata.rules
         — the static exports, token auth only (OPNsense is not a
         user): ?token= query param OR HTTP Basic with the token as
         the password. No/wrong token -> 401 with no hint; feature
         disabled -> 503. Served as-is from REPORTS_DIR.
"""
from __future__ import annotations

import base64
import binascii

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import User
from ...permissions import require_permission
from ...services import ioc as ioc_svc
from ...services.audit import write_audit

router = APIRouter()

_require_findings_view = require_permission("findings.view")
_require_settings_view = require_permission("settings.view")
_require_settings_edit = require_permission("settings.edit")


def _allowlist(db: Session) -> dict:
    raw = ioc_svc._get_setting(db, "ioc_allowlist", "") or ""
    return ioc_svc.parse_allowlist(raw)


@router.get("/ioc/lookup")
def lookup_ioc(ip: str | None = None, domain: str | None = None,
               db: Session = Depends(get_db),
               user: User = Depends(_require_findings_view)):
    if (ip and domain) or (not ip and not domain):
        raise HTTPException(
            status_code=400,
            detail="Give exactly one of ?ip= or ?domain=")
    cache = ioc_svc.load_cache()
    allowlist = _allowlist(db)
    if ip is not None:
        if ioc_svc.parse_ip(ip.strip()) is None:
            raise HTTPException(
                status_code=400,
                detail="ip must be a valid IPv4 or IPv6 address")
        return ioc_svc.lookup_ioc(cache, ip=ip.strip(),
                                  allowlist=allowlist)
    if ioc_svc.normalise_domain(domain) is None:
        raise HTTPException(
            status_code=400, detail="domain must be a valid domain name")
    return ioc_svc.lookup_ioc(cache, domain=domain.strip(),
                              allowlist=allowlist)


@router.get("/ioc/status")
def ioc_status(db: Session = Depends(get_db),
               user: User = Depends(_require_settings_view)):
    enabled = str(ioc_svc._get_setting(db, "ioc_enabled", "false")
                  or "false").lower() == "true"
    cache = ioc_svc.load_cache()
    return {"enabled": enabled,
            "cache_age_seconds": ioc_svc.cache_age_seconds(cache),
            "feeds": ioc_svc.feed_statuses(cache)}


@router.post("/ioc/rotate-token")
def rotate_token(request: Request, db: Session = Depends(get_db),
                 user: User = Depends(_require_settings_edit)):
    # The token value is returned ONCE here and never logged — the
    # audit row names the rotation, never the token.
    token = ioc_svc.rotate_blocklist_token(db)
    write_audit(db, action="ioc_blocklist_token_rotated",
                component="ioc",
                description="IOC blocklist token rotated",
                user=user,
                ip_address=request.client.host if request.client else None)
    return {"token": token}


def _request_token(request: Request) -> str | None:
    """Token from ?token= or HTTP Basic (token as the password).
    Returns None when neither is present."""
    token = request.query_params.get("token")
    if token:
        return token
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth[6:].strip()).decode(
                "utf-8", errors="replace")
        except (binascii.Error, ValueError):
            return None
        if ":" in decoded:
            return decoded.split(":", 1)[1] or None
        return decoded or None
    return None


def _serve_export(request: Request, db: Session, filename: str):
    # Auth first (401, no hint), then the enabled gate (503) — an
    # unauthenticated caller learns nothing about the feature state.
    if not ioc_svc.token_matches(db, _request_token(request)):
        raise HTTPException(status_code=401, detail="Unauthorized")
    enabled = str(ioc_svc._get_setting(db, "ioc_enabled", "false")
                  or "false").lower() == "true"
    if not enabled:
        raise HTTPException(status_code=503,
                            detail="IOC feeds are disabled")
    import os
    path = ioc_svc.export_path(filename)
    if not os.path.exists(path):
        raise HTTPException(status_code=503,
                            detail="Blocklist not generated yet — "
                                   "run the vulnerability-data update")
    with open(path) as f:
        return PlainTextResponse(f.read(), media_type="text/plain")


@router.get("/ioc/blocklist.txt")
def blocklist_txt(request: Request, db: Session = Depends(get_db)):
    return _serve_export(request, db, ioc_svc.BLOCKLIST_FILENAME)


@router.get("/ioc/blocklist-domains.txt")
def blocklist_domains_txt(request: Request,
                          db: Session = Depends(get_db)):
    return _serve_export(request, db, ioc_svc.BLOCKLIST_DOMAINS_FILENAME)


@router.get("/ioc/suricata.rules")
def suricata_rules(request: Request, db: Session = Depends(get_db)):
    return _serve_export(request, db, ioc_svc.SURICATA_FILENAME)
