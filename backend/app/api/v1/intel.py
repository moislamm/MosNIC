"""WHOIS + DNS info endpoints (MosNIC 1.17.9, whois-dns-info-brief.md).

GET /api/v1/intel/whois?ip=8.8.8.8 | ?domain=example.com |
?range=203.0.113.0/24 — WHOIS for one IP, domain, or range. Exactly
one of ip / domain / range must be present, else 400.
GET /api/v1/intel/dns?name=example.com — DNS records for one name.

No new RBAC key: any of inventory.view / scans.view / findings.view /
reports.view (require_any_permission). A private-IP lookup is a 400
(refusal), not a 403 — it is not a permission failure. Rate limit
20/minute per endpoint; the two functions have unique names so slowapi
keys the limit per endpoint (the 1.14.1 lesson: ten factory engines
sharing one `create_run` name stacked into ~2/min).
"""
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import User
from ...permissions import require_any_permission
from ...ratelimit import limiter
from ...services import intel as intel_service
from ...services.scope import dns_config_for_scope, load_scope

router = APIRouter()

_VIEW_KEYS = ("inventory.view", "scans.view", "findings.view", "reports.view")


@router.get("/intel/whois")
@limiter.limit("20/minute")
def intel_whois(request: Request, ip: str | None = Query(None),
                domain: str | None = Query(None),
                range_: str | None = Query(None, alias="range"),
                db: Session = Depends(get_db),
                user: User = Depends(require_any_permission(*_VIEW_KEYS))):
    """WHOIS for one IP, domain, or range (exactly one)."""
    given = [v for v in (ip, domain, range_) if v is not None]
    if len(given) != 1:
        raise HTTPException(status_code=400,
                            detail=intel_service.MSG_ONE_PARAM)
    cfg = dns_config_for_scope(load_scope(db))
    try:
        return intel_service.lookup_whois(ip=ip, domain=domain,
                                          range_=range_, cfg=cfg)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/intel/dns")
@limiter.limit("20/minute")
def intel_dns(request: Request, name: str | None = Query(None),
              db: Session = Depends(get_db),
              user: User = Depends(require_any_permission(*_VIEW_KEYS))):
    """DNS records for one name."""
    if name is None:
        raise HTTPException(status_code=400, detail="name is required")
    cfg = dns_config_for_scope(load_scope(db))
    try:
        return intel_service.lookup_dns(name, cfg=cfg)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
