"""Report branding / customisation endpoints (Round 2 workstream A7,
2026-11-28) — all under /api/v1/branding.

- GET  /branding        — effective branding (anyone who can view reports)
- PUT  /branding        — change text / colours / per-type sections (superadmin)
- POST /branding/logo   — upload a logo PNG/JPG/SVG, 1 MB cap (superadmin)
- GET  /branding/logo   — serve the stored logo file (anyone who can view reports)
- DELETE /branding/logo — remove the logo (superadmin)
- POST /branding/reset  — restore the stock MosNIC branding (superadmin)

Changing branding is superadmin-only (settings.edit — only the
superadmin role holds it). Every change is audit-logged. The logo is
stored as a file on the shared reports volume, never as a DB blob
(see services/branding.py).
"""
import os

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import User
from ...permissions import require_permission
from ...services.audit import write_audit
from ...services.branding import (
    BRANDING_DEFAULTS, BRANDING_KEYS, LOGO_MEDIA_TYPES, delete_logo_file,
    clear_branding, load_branding, logo_file_path, save_logo_file,
    store_branding_value, validate_branding_value, validate_logo_bytes,
)

router = APIRouter()


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("/branding")
def get_branding(db: Session = Depends(get_db),
                 user: User = Depends(require_permission("reports.view"))):
    branding = load_branding(db)
    branding.pop("logo_path", None)  # internal path — never leak it
    return branding


@router.put("/branding")
def update_branding(payload: dict, request: Request,
                    db: Session = Depends(get_db),
                    user: User = Depends(require_permission("settings.edit"))):
    if not isinstance(payload, dict) or not payload:
        raise HTTPException(
            status_code=400, detail="Branding payload must be a non-empty JSON object")
    unknown = sorted(set(payload) - set(BRANDING_KEYS))
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown branding key(s): {', '.join(unknown)}. "
                   f"Accepted keys: {', '.join(BRANDING_KEYS)}")
    # branding_logo is managed by the upload/delete endpoints, not by
    # hand — a PUT that tries to point it at an arbitrary file is a 400.
    if "branding_logo" in payload:
        raise HTTPException(
            status_code=400,
            detail="branding_logo is managed by POST/DELETE /branding/logo, "
                   "not by PUT /branding")
    stored = {}
    for key, value in payload.items():
        try:
            stored[key] = validate_branding_value(key, value)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    for key, value in stored.items():
        store_branding_value(db, key, value)
    db.commit()
    write_audit(db, action="branding_updated", component="reports",
                description=f"Report branding updated: {', '.join(sorted(stored))}",
                user=user, ip_address=_ip(request))
    branding = load_branding(db)
    branding.pop("logo_path", None)
    return branding


@router.post("/branding/logo")
async def upload_logo(request: Request, file: UploadFile = File(...),
                      db: Session = Depends(get_db),
                      user: User = Depends(require_permission("settings.edit"))):
    from ...services.branding import MAX_LOGO_BYTES

    filename = file.filename or ""
    raw = await file.read(MAX_LOGO_BYTES + 1)
    if len(raw) > MAX_LOGO_BYTES:
        raise HTTPException(
            status_code=413, detail="Logo is larger than the 1 MB limit")
    try:
        ext, width, height = validate_logo_bytes(raw, filename)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    stored_name = save_logo_file(raw, ext)
    store_branding_value(db, "branding_logo", stored_name)
    db.commit()
    dims = f" {width}x{height} px" if width and height else ""
    write_audit(db, action="branding_logo_uploaded", component="reports",
                description=f"Report logo uploaded: {stored_name}{dims}",
                user=user, ip_address=_ip(request))
    branding = load_branding(db)
    branding.pop("logo_path", None)
    return branding


@router.get("/branding/logo")
def get_logo(db: Session = Depends(get_db),
             user: User = Depends(require_permission("reports.view"))):
    branding = load_branding(db)
    path = branding.get("logo_path")
    if not path or not os.path.exists(path):
        raise HTTPException(status_code=404, detail="No report logo is set")
    ext = os.path.splitext(path)[1].lower()
    return FileResponse(path, media_type=LOGO_MEDIA_TYPES.get(ext, "application/octet-stream"),
                        filename=os.path.basename(path))


@router.delete("/branding/logo")
def delete_logo(request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_permission("settings.edit"))):
    branding = load_branding(db)
    old = branding.get("logo") or ""
    delete_logo_file(old or None)
    store_branding_value(db, "branding_logo", "")
    db.commit()
    write_audit(db, action="branding_logo_deleted", component="reports",
                description=f"Report logo removed{f' ({old})' if old else ''}",
                user=user, ip_address=_ip(request))
    result = load_branding(db)
    result.pop("logo_path", None)
    return result


@router.post("/branding/reset")
def reset_branding(request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("settings.edit"))):
    """Restore the stock MosNIC branding: delete the logo file and
    every branding_* settings row, so the defaults apply again."""
    branding = load_branding(db)
    delete_logo_file(branding.get("logo") or None)
    clear_branding(db)
    db.commit()
    write_audit(db, action="branding_reset", component="reports",
                description="Report branding reset to the MosNIC defaults",
                user=user, ip_address=_ip(request))
    result = load_branding(db)
    result.pop("logo_path", None)
    return result
