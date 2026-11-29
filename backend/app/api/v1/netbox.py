"""NetBox browser API — GET /netbox/status, /netbox/devices,
POST /netbox/test, POST /netbox/scan-targets.

Read-only against NetBox (the service only ever GETs). The API token is
never returned in any response and never logged; only the backend sends
it, server-side, to NetBox.

PER-USER (Alembic 0025): each user connects their OWN NetBox (My
settings → netbox_url / netbox_token). Every endpoint below resolves
the CALLER's effective config (own rows > system default > env), so
two users browsing NetBox can be talking to two different instances
with two different tokens. GET /netbox/status reports which one:
"source" is "mine" (own connection), "system_default" (the global
settings rows, for users who never set their own) or "none".
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import User
from ...permissions import require_permission
from ...services.audit import write_audit
from ...services.netbox import (
    NetBoxClient, NetBoxError, NetBoxNotConfigured, load_netbox_config,
)
from ...services.scope import estimate_hosts, validate_preview

router = APIRouter()


def _client(db: Session, user: User) -> NetBoxClient:
    cfg = load_netbox_config(db, user=user)
    try:
        return NetBoxClient(cfg)
    except NetBoxNotConfigured as e:
        raise HTTPException(status_code=400, detail=str(e))


def _netbox_error(e: NetBoxError) -> HTTPException:
    # NetBox down / bad token / bad URL: 502 (an upstream problem, not
    # a MosNIC bug), except 401/403 from NetBox which is a bad token —
    # still surfaced as 502 with a plain message, never the raw body.
    return HTTPException(status_code=502, detail=e.detail)


@router.get("/netbox/status")
def netbox_status(db: Session = Depends(get_db),
                  user: User = Depends(require_permission("inventory.view"))):
    """Whether NetBox is configured (URL + token present) for the
    CALLER. The token itself is never returned — only has_token.
    `source` says whose connection this is: "mine" (the caller's own
    My-settings connection), "system_default" (the global settings
    rows), or "none"."""
    cfg = load_netbox_config(db, user=user)
    return {"configured": cfg.configured, "url": cfg.url or None,
            "has_token": bool(cfg.token), "source": cfg.source}


@router.post("/netbox/test")
def netbox_test(db: Session = Depends(get_db),
                user: User = Depends(require_permission("inventory.view"))):
    """Test connection: GET NetBox /api/. Returns HTTP 200 with
    ok=true/false for every outcome (it is a diagnostic): ok=false
    with a plain detail when NetBox is unreachable or rejects the
    token, so the UI can show the reason instead of a raw error."""
    cfg = load_netbox_config(db, user=user)
    if not cfg.configured:
        return {"ok": False, "detail": "NetBox URL and API token are not configured yet"}
    try:
        client = NetBoxClient(cfg)
        result = client.test_connection()
    except NetBoxNotConfigured as e:
        return {"ok": False, "detail": str(e)}
    except NetBoxError as e:
        return {"ok": False, "detail": e.detail,
                "status_code": e.status}
    write_audit(db, action="netbox_test", component="netbox",
                description="NetBox connection test succeeded", user=user)
    return result


@router.get("/netbox/devices")
def netbox_devices(site: str | None = Query(None),
                   role: str | None = Query(None),
                   status: str | None = Query(None),
                   tag: str | None = Query(None),
                   search: str | None = Query(None, alias="q"),
                   limit: int = Query(50, ge=1, le=200),
                   offset: int = Query(0, ge=0),
                   db: Session = Depends(get_db),
                   user: User = Depends(require_permission("inventory.view"))):
    """NetBox devices, paginated (limit/offset, count + next_offset).
    Filters are passed to NetBox: site, role and tag are NetBox slugs,
    status is a NetBox status value (e.g. active), q is a free-text
    search. Each device: id, name, primary_ip, site, role, status,
    tags. primary_ip is the bare host address (no /prefix)."""
    client = _client(db, user)
    try:
        return client.list_devices(site=site, role=role, status=status,
                                   tag=tag, search=search,
                                   limit=limit, offset=offset)
    except NetBoxError as e:
        raise _netbox_error(e)


class NetBoxScanTargetsIn(BaseModel):
    device_ids: list[int] = Field(default_factory=list,
                                  description="NetBox device ids to resolve")
    ips: list[str] = Field(default_factory=list,
                           description="Primary IPs supplied directly (used when device_ids is empty)")
    public_confirmed: bool = False


@router.post("/netbox/scan-targets")
def netbox_scan_targets(payload: NetBoxScanTargetsIn,
                        db: Session = Depends(get_db),
                        user: User = Depends(get_current_user)):
    """Resolve selected NetBox devices to scan targets and validate them
    with the same scope rules as typed targets. Returns:
    {targets (accepted primary IPs), rejected: [{input, reason}],
     requires_public_confirmation, total_hosts, errors}. Nothing is
    scanned and no scan is created here — the caller POSTs /scans with
    the accepted targets. `public_confirmed` is accepted and
    ignored (public checks removed 2026-11-29); the returned
    `requires_public_confirmation` is always False."""
    if not payload.device_ids and not payload.ips:
        raise HTTPException(status_code=400,
                            detail="Select at least one NetBox device (device_ids) or supply ips")
    candidates: list[str] = [ip.strip() for ip in payload.ips if ip and ip.strip()]
    unresolved: list[dict] = []
    if payload.device_ids:
        client = _client(db, user)
        for device_id in payload.device_ids:
            try:
                device = client.get_device(device_id)
            except NetBoxError as e:
                raise _netbox_error(e)
            if device.primary_ip:
                candidates.append(device.primary_ip)
            else:
                unresolved.append({"input": device.name or str(device_id),
                                   "reason": "Device has no primary IP in NetBox"})
    if not candidates and unresolved:
        return {"targets": [], "rejected": unresolved,
                "requires_public_confirmation": False, "total_hosts": 0,
                "errors": [u["reason"] for u in unresolved], "allowed": False}
    preview = validate_preview(candidates, user=user,
                               public_confirmed=payload.public_confirmed, db=db)
    rejected = list(unresolved)
    for entry in preview.get("entries", []):
        if entry["input"] in preview.get("out_of_scope", []):
            reason = next(
                (e for e in preview.get("errors", [])
                 if entry["input"] in e),
                "Target failed scope validation")
            rejected.append({"input": entry["input"], "reason": reason})
    accepted = [e["input"] for e in preview.get("entries", [])
                if e["input"] not in preview.get("out_of_scope", [])]
    # `allowed` here is about the ACCEPTED targets, not the whole
    # preview: validate_preview's `allowed` is False whenever ANY
    # input failed, but a rejected device must not block scanning the
    # accepted ones. Errors that name a rejected input are explained
    # by that rejection; anything else (e.g. the host cap) blocks.
    rejected_inputs = {r["input"] for r in rejected}
    blocking_errors = [e for e in preview.get("errors", [])
                       if not any(inp in e for inp in rejected_inputs)]
    requires_public = preview.get("requires_public_confirmation", False)
    allowed = (bool(accepted) and not blocking_errors
               and not (requires_public and not payload.public_confirmed))
    # total_hosts counts only the ACCEPTED targets: validate_preview's
    # total counts every parsed input (including rejected ones), which
    # would overstate the scan size here.
    total_hosts = estimate_hosts(accepted) if accepted else 0
    return {"targets": accepted, "rejected": rejected,
            "requires_public_confirmation": requires_public,
            "total_hosts": total_hosts,
            "errors": preview.get("errors", []),
            "allowed": allowed}
