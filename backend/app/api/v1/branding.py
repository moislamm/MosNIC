"""Report branding / customisation endpoints (Round 2 workstream A7,
2026-11-28; templates added 1.26.0) — all under /api/v1/branding.

- GET  /branding        — effective branding = the Default template
- PUT  /branding        — change text / colours / per-type sections (superadmin)
- POST /branding/logo   — upload a logo PNG/JPG/SVG, 1 MB cap (superadmin)
- GET  /branding/logo   — serve the stored logo file (anyone who can view reports)
- DELETE /branding/logo — remove the logo (superadmin)
- POST /branding/reset  — restore the stock MosNIC branding (superadmin)
- GET  /branding/templates — list templates (anyone who can view reports)
- POST /branding/templates — create a template (superadmin; max 3 in v1)
- GET /branding/templates/{id} — one template
- PUT /branding/templates/{id} — edit a template (superadmin)
- DELETE /branding/templates/{id} — delete (guarded; superadmin)
- POST /branding/templates/{id}/duplicate — save as copy (superadmin)
- POST /branding/templates/{id}/reassign — move its reports (superadmin)
- POST /branding/templates/{id}/logo — upload that template's logo
- GET /branding/templates/{id}/logo — serve it
- DELETE /branding/templates/{id}/logo — remove it

The Default template IS today's branding (1.26.0, report-branding-
templates-brief.md §3 D4): GET/PUT /branding and the logo endpoints
now operate on the Default row, and every Default edit is mirrored
back to the six branding_* settings keys, so existing consumers keep
working. Creating/editing/deleting a template is gated by
settings.edit (superadmin only by default); using a template to
generate a report needs only reports.generate. No new RBAC key.
The logo is stored as a file on the shared reports volume, never as
a DB blob (see services/branding.py). The Default's logo file is
kept in both places — its template folder AND the legacy
branding/logo.<ext> — so the old load_branding path keeps working.
"""
import os
import shutil
import uuid

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import Report, ReportBrandingTemplate, User
from ...permissions import require_permission
from ...services.audit import write_audit
from ...services.branding import (
    BRANDING_DEFAULTS, BRANDING_KEYS, LOGO_MEDIA_TYPES,
    MAX_TEMPLATES, delete_logo_file, clear_branding,
    delete_template_logo_file, ensure_default_template,
    get_default_template, load_branding, load_template_branding,
    logo_file_path, mirror_default_to_settings, save_logo_file,
    save_template_logo_file, store_branding_value,
    template_logo_file_path, template_to_branding,
    validate_branding_value, validate_logo_bytes,
    validate_template_fields,
)

router = APIRouter()


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _serialise(template: ReportBrandingTemplate, db: Session) -> dict:
    """One template row for the API: the load_branding-shaped fields
    plus the record fields and the live report count."""
    import json

    branding = template_to_branding(template)
    try:
        sections = json.loads(template.sections or "{}")
        if not isinstance(sections, dict):
            sections = {}
    except ValueError:
        sections = {}
    count = (db.query(Report)
             .filter(Report.template_id == template.id).count())
    return {
        "id": str(template.id),
        "name": template.name,
        "org_name": branding["org_name"],
        "header_text": branding["header_text"],
        "footer_text": branding["footer_text"],
        "accent_color": branding["accent_color"],
        "sections": sections,
        "logo": branding["logo"],
        "logo_url": branding["logo_url"],
        "logo_pdf_supported": branding["logo_pdf_supported"],
        "is_default": bool(template.is_default),
        "created_by": str(template.created_by) if template.created_by else None,
        "created_at": template.created_at.isoformat() if template.created_at else None,
        "updated_at": template.updated_at.isoformat() if template.updated_at else None,
        "report_count": count,
    }


def _get_template_or_404(db: Session, template_id: str) -> ReportBrandingTemplate:
    try:
        tid = uuid.UUID(str(template_id))
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(status_code=404, detail="Template not found")
    row = (db.query(ReportBrandingTemplate)
           .filter(ReportBrandingTemplate.id == tid).first())
    if row is None:
        raise HTTPException(status_code=404, detail="Template not found")
    return row


def _default_logo_sync(db: Session, template: ReportBrandingTemplate,
                       filename: str | None) -> None:
    """Keep the Default's logo in both places: its template folder
    (the record) and the legacy branding/logo.<ext> (so the old
    load_branding path keeps working). `filename` is the stored name
    or None to remove both."""
    if filename:
        src = template_logo_file_path(template.id, filename)
        if os.path.exists(src):
            os.makedirs(os.path.dirname(logo_file_path(filename)),
                        exist_ok=True)
            shutil.copyfile(src, logo_file_path(filename))
            for ext in (".png", ".jpg", ".jpeg", ".svg"):
                other = f"logo{ext}"
                if other != filename:
                    try:
                        os.remove(logo_file_path(other))
                    except OSError:
                        pass
    else:
        delete_logo_file()


@router.get("/branding")
def get_branding(db: Session = Depends(get_db),
                 user: User = Depends(require_permission("reports.view"))):
    # The Default template IS today's branding (§3 D4): the response
    # keeps its old shape (logo_path is internal, never leaked).
    branding = load_template_branding(db)
    branding.pop("logo_path", None)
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
    default = ensure_default_template(db)
    field_map = {
        "branding_org_name": "org_name",
        "branding_header_text": "header_text",
        "branding_footer_text": "footer_text",
        "branding_accent_color": "accent_color",
        "branding_sections": "sections",
    }
    for key, value in stored.items():
        setattr(default, field_map[key], value)
    db.commit()
    # Mirror (one-way, Default → keys) so GET /branding and any
    # existing consumer keep working.
    mirror_default_to_settings(db, default)
    db.commit()
    write_audit(db, action="branding_updated", component="reports",
                description=f"Report branding updated: {', '.join(sorted(stored))}",
                user=user, ip_address=_ip(request))
    branding = load_template_branding(db)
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
    default = ensure_default_template(db)
    stored_name = save_template_logo_file(default.id, raw, ext)
    _default_logo_sync(db, default, stored_name)
    default.logo_path = stored_name
    db.commit()
    mirror_default_to_settings(db, default)
    db.commit()
    dims = f" {width}x{height} px" if width and height else ""
    write_audit(db, action="branding_logo_uploaded", component="reports",
                description=f"Report logo uploaded: {stored_name}{dims}",
                user=user, ip_address=_ip(request))
    branding = load_template_branding(db)
    branding.pop("logo_path", None)
    return branding


@router.get("/branding/logo")
def get_logo(db: Session = Depends(get_db),
             user: User = Depends(require_permission("reports.view"))):
    default = get_default_template(db)
    path = None
    if default is not None and default.logo_path:
        candidate = template_logo_file_path(default.id, default.logo_path)
        if os.path.exists(candidate):
            path = candidate
    if path is None:
        # Fall back to the legacy single-file location (a logo
        # uploaded before 1.26.0 that the migration did not copy).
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
    default = ensure_default_template(db)
    old = default.logo_path or ""
    delete_template_logo_file(default.id, old or None)
    _default_logo_sync(db, default, None)
    default.logo_path = None
    db.commit()
    mirror_default_to_settings(db, default)
    db.commit()
    write_audit(db, action="branding_logo_deleted", component="reports",
                description=f"Report logo removed{f' ({old})' if old else ''}",
                user=user, ip_address=_ip(request))
    result = load_template_branding(db)
    result.pop("logo_path", None)
    return result


@router.post("/branding/reset")
def reset_branding(request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("settings.edit"))):
    """Restore the stock MosNIC branding: delete the logo file and
    every branding_* settings row, so the defaults apply again."""
    default = ensure_default_template(db)
    delete_template_logo_file(default.id, default.logo_path or None)
    _default_logo_sync(db, default, None)
    default.org_name = BRANDING_DEFAULTS["branding_org_name"]
    default.header_text = BRANDING_DEFAULTS["branding_header_text"]
    default.footer_text = BRANDING_DEFAULTS["branding_footer_text"]
    default.accent_color = BRANDING_DEFAULTS["branding_accent_color"]
    default.sections = BRANDING_DEFAULTS["branding_sections"]
    default.logo_path = None
    db.commit()
    clear_branding(db)
    db.commit()
    write_audit(db, action="branding_reset", component="reports",
                description="Report branding reset to the MosNIC defaults",
                user=user, ip_address=_ip(request))
    result = load_template_branding(db)
    result.pop("logo_path", None)
    return result


# --------------------------------------------------------------------------
# Templates (1.26.0)
# --------------------------------------------------------------------------

@router.get("/branding/templates")
def list_templates(db: Session = Depends(get_db),
                   user: User = Depends(require_permission("reports.view"))):
    ensure_default_template(db)
    rows = (db.query(ReportBrandingTemplate)
            .order_by(ReportBrandingTemplate.is_default.desc(),
                      ReportBrandingTemplate.name).all())
    return [_serialise(r, db) for r in rows]


@router.post("/branding/templates", status_code=201)
def create_template(payload: dict, request: Request,
                    db: Session = Depends(get_db),
                    user: User = Depends(require_permission("settings.edit"))):
    ensure_default_template(db)
    if db.query(ReportBrandingTemplate).count() >= MAX_TEMPLATES:
        raise HTTPException(
            status_code=400,
            detail=f"Three templates is the limit in this version "
                   f"({MAX_TEMPLATES} total, including the Default) — "
                   f"delete one before creating another")
    try:
        clean = validate_template_fields(payload, partial=False)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    existing = (db.query(ReportBrandingTemplate)
                .filter(ReportBrandingTemplate.name == clean["name"]).first())
    if existing is not None:
        raise HTTPException(
            status_code=400,
            detail=f"A template called {clean['name']!r} already exists")
    default = get_default_template(db)
    row = ReportBrandingTemplate(
        name=clean["name"],
        org_name=clean.get("org_name", default.org_name if default else "MosNIC"),
        header_text=clean.get("header_text", default.header_text if default else ""),
        footer_text=clean.get("footer_text",
                              default.footer_text if default else "MosNIC network report"),
        accent_color=clean.get("accent_color",
                               default.accent_color if default else "#1f2937"),
        sections=clean.get("sections", default.sections if default else "{}"),
        logo_path=None,
        is_default=False,
        created_by=user.id)
    db.add(row)
    db.commit()
    db.refresh(row)
    write_audit(db, action="template_created", component="reports",
                description=f"Report template created: {row.name}",
                user=user, ip_address=_ip(request))
    return _serialise(row, db)


@router.get("/branding/templates/{template_id}")
def get_template(template_id: str, db: Session = Depends(get_db),
                 user: User = Depends(require_permission("reports.view"))):
    return _serialise(_get_template_or_404(db, template_id), db)


@router.put("/branding/templates/{template_id}")
def update_template(template_id: str, payload: dict, request: Request,
                    db: Session = Depends(get_db),
                    user: User = Depends(require_permission("settings.edit"))):
    row = _get_template_or_404(db, template_id)
    try:
        clean = validate_template_fields(payload, partial=True)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if "name" in clean and clean["name"] != row.name:
        clash = (db.query(ReportBrandingTemplate)
                 .filter(ReportBrandingTemplate.name == clean["name"]).first())
        if clash is not None:
            raise HTTPException(
                status_code=400,
                detail=f"A template called {clean['name']!r} already exists")
    changed = []
    for field in ("name", "org_name", "header_text", "footer_text",
                  "accent_color", "sections"):
        if field in clean and getattr(row, field) != clean[field]:
            setattr(row, field, clean[field])
            changed.append(field)
    db.commit()
    if row.is_default and changed:
        # The Default is the mirror source for the six settings keys.
        mirror_default_to_settings(db, row)
        db.commit()
    write_audit(db, action="template_updated", component="reports",
                description=f"Report template updated: {row.name}"
                            + (f" ({', '.join(changed)})" if changed else ""),
                user=user, ip_address=_ip(request))
    return _serialise(row, db)


@router.delete("/branding/templates/{template_id}")
def delete_template(template_id: str, request: Request,
                    db: Session = Depends(get_db),
                    user: User = Depends(require_permission("settings.edit"))):
    row = _get_template_or_404(db, template_id)
    if row.is_default:
        raise HTTPException(
            status_code=400, detail="The Default template cannot be deleted")
    count = (db.query(Report)
             .filter(Report.template_id == row.id).count())
    if count > 0:
        raise HTTPException(
            status_code=400,
            detail=f"This template is used by {count} report(s). Choose "
                   f"another template for those reports first, or delete "
                   f"the reports.")
    delete_template_logo_file(row.id, row.logo_path or None)
    try:
        shutil.rmtree(os.path.join(
            os.path.dirname(template_logo_file_path(row.id, "logo.png"))))
    except OSError:
        pass
    db.delete(row)
    db.commit()
    write_audit(db, action="template_deleted", component="reports",
                description=f"Report template deleted: {row.name}",
                user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(row.id)}


@router.post("/branding/templates/{template_id}/duplicate", status_code=201)
def duplicate_template(template_id: str, request: Request,
                       db: Session = Depends(get_db),
                       user: User = Depends(require_permission("settings.edit"))):
    src = _get_template_or_404(db, template_id)
    if db.query(ReportBrandingTemplate).count() >= MAX_TEMPLATES:
        raise HTTPException(
            status_code=400,
            detail=f"Three templates is the limit in this version "
                   f"({MAX_TEMPLATES} total, including the Default) — "
                   f"delete one before creating another")
    base = f"Copy of {src.name}"
    name = base
    n = 2
    while (db.query(ReportBrandingTemplate)
           .filter(ReportBrandingTemplate.name == name).first()) is not None:
        name = f"{base} ({n})"
        n += 1
    row = ReportBrandingTemplate(
        name=name, org_name=src.org_name, header_text=src.header_text,
        footer_text=src.footer_text, accent_color=src.accent_color,
        sections=src.sections, logo_path=None, is_default=False,
        created_by=user.id)
    db.add(row)
    db.commit()
    db.refresh(row)
    if src.logo_path:
        src_path = template_logo_file_path(src.id, src.logo_path)
        if os.path.exists(src_path):
            try:
                os.makedirs(os.path.dirname(
                    template_logo_file_path(row.id, src.logo_path)),
                    exist_ok=True)
                shutil.copyfile(
                    src_path, template_logo_file_path(row.id, src.logo_path))
                row.logo_path = src.logo_path
                db.commit()
            except OSError:
                pass
    write_audit(db, action="template_created", component="reports",
                description=f"Report template created: {row.name} "
                            f"(copy of {src.name})",
                user=user, ip_address=_ip(request))
    return _serialise(row, db)


@router.post("/branding/templates/{template_id}/reassign")
def reassign_template(template_id: str, payload: dict, request: Request,
                      db: Session = Depends(get_db),
                      user: User = Depends(require_permission("settings.edit"))):
    row = _get_template_or_404(db, template_id)
    target_id = (payload or {}).get("target_template_id")
    target = _get_template_or_404(db, str(target_id)) if target_id else None
    if target is None:
        raise HTTPException(
            status_code=400, detail="target_template_id is required and "
                                    "must name an existing template")
    if target.id == row.id:
        raise HTTPException(
            status_code=400, detail="A template cannot be reassigned to itself")
    count = (db.query(Report)
             .filter(Report.template_id == row.id)
             .update({"template_id": target.id},
                     synchronize_session=False))
    db.commit()
    write_audit(db, action="template_reassigned", component="reports",
                description=f"Reassigned {count} report(s) from template "
                            f"{row.name} to {target.name}",
                user=user, ip_address=_ip(request))
    return {"reassigned": count, "from": str(row.id), "to": str(target.id)}


@router.post("/branding/templates/{template_id}/logo")
async def upload_template_logo(template_id: str, request: Request,
                               file: UploadFile = File(...),
                               db: Session = Depends(get_db),
                               user: User = Depends(require_permission("settings.edit"))):
    from ...services.branding import MAX_LOGO_BYTES

    row = _get_template_or_404(db, template_id)
    filename = file.filename or ""
    raw = await file.read(MAX_LOGO_BYTES + 1)
    if len(raw) > MAX_LOGO_BYTES:
        raise HTTPException(
            status_code=413, detail="Logo is larger than the 1 MB limit")
    try:
        ext, width, height = validate_logo_bytes(raw, filename)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    stored_name = save_template_logo_file(row.id, raw, ext)
    row.logo_path = stored_name
    db.commit()
    if row.is_default:
        _default_logo_sync(db, row, stored_name)
        mirror_default_to_settings(db, row)
        db.commit()
    dims = f" {width}x{height} px" if width and height else ""
    write_audit(db, action="branding_logo_uploaded", component="reports",
                description=f"Report logo uploaded for template {row.name}: "
                            f"{stored_name}{dims}",
                user=user, ip_address=_ip(request))
    return _serialise(row, db)


@router.get("/branding/templates/{template_id}/logo")
def get_template_logo(template_id: str, db: Session = Depends(get_db),
                      user: User = Depends(require_permission("reports.view"))):
    row = _get_template_or_404(db, template_id)
    if not row.logo_path:
        raise HTTPException(status_code=404, detail="No logo is set for this template")
    path = template_logo_file_path(row.id, row.logo_path)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="No logo is set for this template")
    ext = os.path.splitext(path)[1].lower()
    return FileResponse(path, media_type=LOGO_MEDIA_TYPES.get(ext, "application/octet-stream"),
                        filename=os.path.basename(path))


@router.delete("/branding/templates/{template_id}/logo")
def delete_template_logo(template_id: str, request: Request,
                         db: Session = Depends(get_db),
                         user: User = Depends(require_permission("settings.edit"))):
    row = _get_template_or_404(db, template_id)
    old = row.logo_path or ""
    delete_template_logo_file(row.id, old or None)
    row.logo_path = None
    db.commit()
    if row.is_default:
        _default_logo_sync(db, row, None)
        mirror_default_to_settings(db, row)
        db.commit()
    write_audit(db, action="branding_logo_deleted", component="reports",
                description=f"Report logo removed for template {row.name}"
                            + (f" ({old})" if old else ""),
                user=user, ip_address=_ip(request))
    return _serialise(row, db)
