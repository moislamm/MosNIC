"""Asset classification + tagging API (A10, Round 2, Alembic 0023).

Routes (all under /api/v1):
  GET    /asset-classes            list classes (+ device_count)
  POST   /asset-classes            create a class (superadmin only)
  PUT    /asset-classes/{id}       rename / re-describe (superadmin only)
  DELETE /asset-classes/{id}       delete a custom class (superadmin only;
                                   built-ins 400; devices are unclassified
                                   by the FK ON DELETE SET NULL)
  GET    /tags                     list tags (+ device_count)
  POST   /tags                     create a tag
  PATCH  /tags/{id}                rename a tag
  POST   /tags/{id}/merge          merge a tag into another tag
  DELETE /tags/{id}                delete a tag (its device links go too)
  GET    /scans/resolve-targets    resolve a tag/class selector to IPs
                                   (no scan created, nothing validated)
  GET    /classification/settings  the auto-classification mode
                                   (suggest | apply) as the scanner sees it

Device class/tag editing itself lives in devices.py (PATCH
/devices/{id} and POST /devices/bulk-classify): a device has one
class and many tags; setting a class marks it 'manual', so scan
ingest in apply mode never overrides it. Class management is
superadmin-only (the task: classes are "editable by superadmin");
tag management needs inventory.edit. Reads need inventory.view.
"""
from __future__ import annotations

import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func
from sqlalchemy.orm import Session

from ...database import get_db
from ...permissions import canonical_role_name, require_permission
from ...models import AssetClass, Device, DeviceTag, Tag, User
from ...schemas import (AssetClassIn, AssetClassOut, AssetClassUpdate,
                        ScanResolveOut, TagIn, TagMergeIn, TagOut, TagRenameIn)
from ...services.audit import write_audit
from ...services.classification import (
    get_auto_mode, normalise_tag_name, resolve_scan_targets)

router = APIRouter()

_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,99}$")


def _ip(request: Request | None) -> str | None:
    return request.client.host if request and request.client else None


def _require_superadmin(user: User) -> None:
    """Asset classes are superadmin-only (A10 brief). The role name is
    read off the loaded relationship — the same pattern settings.py
    uses for its scope keys."""
    role_name = getattr(getattr(user, "role", None), "name", None)
    if canonical_role_name(role_name) != "superadmin":
        raise HTTPException(
            status_code=403,
            detail="Only a superadmin may manage asset classes")


def _validate_class_name(name: str) -> str:
    name = (name or "").strip().lower()
    if not _NAME_RE.match(name):
        raise HTTPException(
            status_code=400,
            detail="Class name must be lowercase letters, digits, '-' or '_', "
                   "starting with a letter (e.g. 'network-device')")
    return name


def _class_out(db: Session, cls: AssetClass) -> AssetClassOut:
    out = AssetClassOut.model_validate(cls)
    out.device_count = (db.query(Device).filter(
        Device.asset_class_id == cls.id).count())
    return out


def _tag_out(db: Session, tag: Tag) -> TagOut:
    out = TagOut.model_validate(tag)
    out.device_count = (db.query(DeviceTag).filter(
        DeviceTag.tag_id == tag.id).count())
    return out


def _get_class_or_404(db: Session, class_id: uuid.UUID) -> AssetClass:
    cls = db.query(AssetClass).filter(AssetClass.id == class_id).first()
    if not cls:
        raise HTTPException(status_code=404, detail="Asset class not found")
    return cls


def _get_tag_or_404(db: Session, tag_id: uuid.UUID) -> Tag:
    tag = db.query(Tag).filter(Tag.id == tag_id).first()
    if not tag:
        raise HTTPException(status_code=404, detail="Tag not found")
    return tag


# --- Asset classes -------------------------------------------------------

@router.get("/asset-classes", response_model=list[AssetClassOut])
def list_asset_classes(db: Session = Depends(get_db),
                       user: User = Depends(require_permission("inventory.view"))):
    rows = db.query(AssetClass).order_by(AssetClass.name).all()
    counts = dict(db.query(Device.asset_class_id, func.count(Device.id))
                  .filter(Device.asset_class_id.isnot(None))
                  .group_by(Device.asset_class_id).all())
    out = []
    for cls in rows:
        o = AssetClassOut.model_validate(cls)
        o.device_count = counts.get(cls.id, 0)
        out.append(o)
    return out


@router.post("/asset-classes", response_model=AssetClassOut, status_code=201)
def create_asset_class(payload: AssetClassIn, request: Request,
                       db: Session = Depends(get_db),
                       user: User = Depends(require_permission("inventory.view"))):
    _require_superadmin(user)
    name = _validate_class_name(payload.name)
    if db.query(AssetClass).filter(AssetClass.name.ilike(name)).first():
        raise HTTPException(status_code=409, detail=f"Asset class {name!r} already exists")
    cls = AssetClass(name=name, description=(payload.description or "").strip() or None,
                     is_builtin=False)
    db.add(cls)
    db.commit()
    db.refresh(cls)
    write_audit(db, action="asset_class_created", component="classification",
                description=f"Asset class {name!r} created", user=user, ip_address=_ip(request))
    return _class_out(db, cls)


@router.put("/asset-classes/{class_id}", response_model=AssetClassOut)
def update_asset_class(class_id: uuid.UUID, payload: AssetClassUpdate,
                       request: Request, db: Session = Depends(get_db),
                       user: User = Depends(require_permission("inventory.view"))):
    _require_superadmin(user)
    cls = _get_class_or_404(db, class_id)
    if payload.name is not None:
        name = _validate_class_name(payload.name)
        clash = db.query(AssetClass).filter(AssetClass.name.ilike(name),
                                            AssetClass.id != cls.id).first()
        if clash:
            raise HTTPException(status_code=409, detail=f"Asset class {name!r} already exists")
        cls.name = name
    if payload.description is not None:
        cls.description = payload.description.strip() or None
    db.commit()
    db.refresh(cls)
    write_audit(db, action="asset_class_updated", component="classification",
                description=f"Asset class {cls.name!r} updated", user=user, ip_address=_ip(request))
    return _class_out(db, cls)


@router.delete("/asset-classes/{class_id}")
def delete_asset_class(class_id: uuid.UUID, request: Request,
                       db: Session = Depends(get_db),
                       user: User = Depends(require_permission("inventory.view"))):
    _require_superadmin(user)
    cls = _get_class_or_404(db, class_id)
    if cls.is_builtin:
        raise HTTPException(status_code=400,
                            detail=f"Built-in asset class {cls.name!r} cannot be deleted")
    affected = db.query(Device).filter(Device.asset_class_id == cls.id).count()
    db.delete(cls)
    db.commit()
    write_audit(db, action="asset_class_deleted", component="classification",
                description=(f"Asset class {cls.name!r} deleted "
                             f"({affected} device(s) unclassified)"),
                user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(class_id), "unclassified": affected}


# --- Tags ------------------------------------------------------------------

@router.get("/tags", response_model=list[TagOut])
def list_tags(db: Session = Depends(get_db),
              user: User = Depends(require_permission("inventory.view"))):
    rows = db.query(Tag).order_by(Tag.name).all()
    counts = dict(db.query(DeviceTag.tag_id, func.count(DeviceTag.device_id))
                  .group_by(DeviceTag.tag_id).all())
    out = []
    for tag in rows:
        o = TagOut.model_validate(tag)
        o.device_count = counts.get(tag.id, 0)
        out.append(o)
    return out


@router.post("/tags", response_model=TagOut, status_code=201)
def create_tag(payload: TagIn, request: Request, db: Session = Depends(get_db),
               user: User = Depends(require_permission("inventory.edit"))):
    name = normalise_tag_name(payload.name)
    if not name:
        raise HTTPException(status_code=400, detail="Tag name must not be empty")
    if len(name) > 100:
        raise HTTPException(status_code=400, detail="Tag name is too long (max 100 characters)")
    existing = db.query(Tag).filter(Tag.name.ilike(name)).first()
    if existing:
        return _tag_out(db, existing)
    tag = Tag(name=name)
    db.add(tag)
    db.commit()
    db.refresh(tag)
    write_audit(db, action="tag_created", component="classification",
                description=f"Tag {name!r} created", user=user, ip_address=_ip(request))
    return _tag_out(db, tag)


@router.patch("/tags/{tag_id}", response_model=TagOut)
def rename_tag(tag_id: uuid.UUID, payload: TagRenameIn, request: Request,
               db: Session = Depends(get_db),
               user: User = Depends(require_permission("inventory.edit"))):
    tag = _get_tag_or_404(db, tag_id)
    name = normalise_tag_name(payload.name)
    if not name:
        raise HTTPException(status_code=400, detail="Tag name must not be empty")
    if len(name) > 100:
        raise HTTPException(status_code=400, detail="Tag name is too long (max 100 characters)")
    clash = db.query(Tag).filter(Tag.name.ilike(name), Tag.id != tag.id).first()
    if clash:
        raise HTTPException(status_code=409,
                            detail=f"Tag {name!r} already exists — merge instead of renaming")
    old = tag.name
    affected = [link.device_id for link in
                db.query(DeviceTag).filter(DeviceTag.tag_id == tag.id).all()]
    tag.name = name
    db.commit()
    db.refresh(tag)
    _sync_devices_tags_json(db, affected)
    db.commit()
    write_audit(db, action="tag_renamed", component="classification",
                description=f"Tag {old!r} renamed to {name!r}", user=user, ip_address=_ip(request))
    return _tag_out(db, tag)


def _sync_devices_tags_json(db: Session, device_ids) -> None:
    """Re-sync the legacy Device.tags JSON column from the association
    table for the given devices. The association table is the source
    of truth, but the JSON column is the fallback the device
    serializer reads when a device has no links — merge/delete must
    keep it in step or a deleted tag resurfaces in GET /devices."""
    from ...services.classification import tag_names_for_devices
    names = tag_names_for_devices(db, list(device_ids))
    for did in device_ids:
        dev = db.query(Device).filter(Device.id == did).first()
        if dev is not None:
            dev.tags = list(names.get(did, []))


@router.post("/tags/{tag_id}/merge", response_model=TagOut)
def merge_tag(tag_id: uuid.UUID, payload: TagMergeIn, request: Request,
              db: Session = Depends(get_db),
              user: User = Depends(require_permission("inventory.edit"))):
    """Merge this tag INTO another tag: every device carrying this tag
    gets the target tag instead (deduped — a device carrying both
    keeps one link), then this tag is deleted."""
    tag = _get_tag_or_404(db, tag_id)
    if payload.into_tag_id == tag.id:
        raise HTTPException(status_code=400, detail="Cannot merge a tag into itself")
    target = _get_tag_or_404(db, payload.into_tag_id)
    moved = 0
    affected = [link.device_id for link in
                db.query(DeviceTag).filter(DeviceTag.tag_id == tag.id).all()]
    for link in db.query(DeviceTag).filter(DeviceTag.tag_id == tag.id).all():
        already = db.query(DeviceTag).filter(
            DeviceTag.device_id == link.device_id,
            DeviceTag.tag_id == target.id).first()
        if already is None:
            db.add(DeviceTag(device_id=link.device_id, tag_id=target.id))
            moved += 1
    db.query(DeviceTag).filter(DeviceTag.tag_id == tag.id).delete(
        synchronize_session=False)
    db.delete(tag)
    _sync_devices_tags_json(db, affected)
    db.commit()
    write_audit(db, action="tag_merged", component="classification",
                description=(f"Tag {tag.name!r} merged into {target.name!r} "
                             f"({moved} device(s) retagged)"),
                user=user, ip_address=_ip(request))
    return _tag_out(db, target)


@router.delete("/tags/{tag_id}")
def delete_tag(tag_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
               user: User = Depends(require_permission("inventory.edit"))):
    tag = _get_tag_or_404(db, tag_id)
    affected = [link.device_id for link in
                db.query(DeviceTag).filter(DeviceTag.tag_id == tag.id).all()]
    affected_count = len(affected)
    db.query(DeviceTag).filter(DeviceTag.tag_id == tag.id).delete(
        synchronize_session=False)
    db.delete(tag)
    _sync_devices_tags_json(db, affected)
    db.commit()
    write_audit(db, action="tag_deleted", component="classification",
                description=(f"Tag {tag.name!r} deleted "
                             f"({affected_count} device link(s) removed)"),
                user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(tag_id), "unlinked": affected_count}


# --- Scan-target resolution --------------------------------------------------

@router.get("/scans/resolve-targets", response_model=ScanResolveOut)
def resolve_targets(tag: str | None = Query(None, description="Tag name to scan"),
                    asset_class: str | None = Query(None, description="Asset class name or id to scan"),
                    db: Session = Depends(get_db),
                    user: User = Depends(require_permission("scans.view"))):
    """Resolve a scan-by-tag / scan-by-class selector to device IPs.
    Creates nothing and validates nothing — POST /scans with the same
    tag/asset_class re-validates the resolved IPs against the scope
    rules (allowlist, public toggle + confirmation, 1024 host cap)."""
    if not tag and not asset_class:
        raise HTTPException(status_code=400,
                            detail="Provide tag or asset_class (or both)")
    if tag:
        if not db.query(Tag).filter(Tag.name.ilike(normalise_tag_name(tag))).first():
            raise HTTPException(status_code=404, detail=f"Unknown tag: {tag!r}")
    if asset_class:
        from ...services.classification import resolve_asset_class
        try:
            resolve_asset_class(db, asset_class)
        except ValueError as e:
            raise HTTPException(status_code=404, detail=str(e))
    targets, _ids = resolve_scan_targets(db, tag=tag, asset_class=asset_class)
    return {"tag": tag, "asset_class": asset_class,
            "targets": targets, "device_count": len(targets)}


@router.get("/classification/settings")
def classification_settings(db: Session = Depends(get_db),
                            user: User = Depends(require_permission("inventory.view"))):
    """How scan ingest treats the auto-classifier right now: "suggest"
    (default — only records a suggestion, never changes a class) or
    "apply" (sets the class, source 'auto', never overriding a manual
    class). Changed via PUT /settings auto_classification_mode."""
    return {"auto_classification_mode": get_auto_mode(db)}
