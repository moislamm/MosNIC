from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session
import uuid
from datetime import datetime

from ...auth import get_current_user
from ...permissions import require_permission
from ...database import get_db
from ...models import ScanProfile, User
from ...schemas import BulkIdsIn, ProfileIn, ProfileOut
from ...services.audit import write_audit

router = APIRouter()


@router.get("/profiles", response_model=list[ProfileOut])
def list_profiles(archived: bool = Query(False, description="True lists only archived profiles; default lists only non-archived"),
                  db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return (db.query(ScanProfile)
            .filter(ScanProfile.is_active == True, ScanProfile.archived == archived)  # noqa: E712
            .order_by(ScanProfile.name).all())


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


# --- Lifecycle: bulk BEFORE the /{profile_id} routes (see scans.py).
# No purge endpoint for profiles (contract). ---

@router.post("/profiles/bulk-archive")
def bulk_archive_profiles(payload: BulkIdsIn, request: Request, db: Session = Depends(get_db),
                          user: User = Depends(require_permission("profiles.manage"))):
    done, skipped = [], []
    for pid in payload.ids:
        p = db.query(ScanProfile).filter(ScanProfile.id == pid).first()
        if not p:
            skipped.append({"id": str(pid), "reason": "not found"})
            continue
        p.archived = True
        p.archived_at = datetime.utcnow()
        done.append(str(pid))
    db.commit()
    write_audit(db, action="profiles_bulk_archived", component="profiles",
                description=f"Bulk-archived {len(done)} profile(s): {', '.join(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"archived": len(done), "ids": done, "skipped": skipped}


@router.post("/profiles/bulk-delete")
def bulk_delete_profiles(payload: BulkIdsIn, request: Request, db: Session = Depends(get_db),
                         user: User = Depends(require_permission("profiles.manage"))):
    done, skipped = [], []
    for pid in payload.ids:
        p = db.query(ScanProfile).filter(ScanProfile.id == pid).first()
        if not p:
            skipped.append({"id": str(pid), "reason": "not found"})
            continue
        if p.is_builtin:
            skipped.append({"id": str(pid), "reason": "built-in profiles cannot be deleted"})
            continue
        db.delete(p)
        done.append(str(pid))
    db.commit()
    write_audit(db, action="profiles_bulk_deleted", component="profiles",
                description=f"Bulk-deleted {len(done)} profile(s): {', '.join(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"deleted": len(done), "ids": done, "skipped": skipped}


@router.post("/profiles/{profile_id}/archive", response_model=ProfileOut)
def archive_profile(profile_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("profiles.manage"))):
    p = db.query(ScanProfile).filter(ScanProfile.id == profile_id).first()
    if not p:
        raise HTTPException(status_code=404, detail="Profile not found")
    p.archived = True
    p.archived_at = datetime.utcnow()
    db.commit()
    db.refresh(p)
    write_audit(db, action="profile_archived", component="profiles",
                description=f"Profile {p.id} archived", user=user, ip_address=_ip(request))
    return p


@router.post("/profiles/{profile_id}/restore", response_model=ProfileOut)
def restore_profile(profile_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("profiles.manage"))):
    p = db.query(ScanProfile).filter(ScanProfile.id == profile_id).first()
    if not p:
        raise HTTPException(status_code=404, detail="Profile not found")
    p.archived = False
    p.archived_at = None
    db.commit()
    db.refresh(p)
    write_audit(db, action="profile_restored", component="profiles",
                description=f"Profile {p.id} restored", user=user, ip_address=_ip(request))
    return p


@router.post("/profiles", response_model=ProfileOut, status_code=201)
def create_profile(payload: ProfileIn, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("profiles.manage"))):
    if db.query(ScanProfile).filter(ScanProfile.name == payload.name).first():
        raise HTTPException(status_code=400, detail="Profile name already exists")
    p = ScanProfile(**payload.model_dump(), created_by=user.id)
    db.add(p)
    db.commit()
    db.refresh(p)
    return p


@router.get("/profiles/{profile_id}", response_model=ProfileOut)
def get_profile(profile_id: uuid.UUID, db: Session = Depends(get_db),
                user: User = Depends(get_current_user)):
    p = db.query(ScanProfile).filter(ScanProfile.id == profile_id).first()
    if not p:
        raise HTTPException(status_code=404, detail="Profile not found")
    return p


@router.put("/profiles/{profile_id}", response_model=ProfileOut)
def update_profile(profile_id: uuid.UUID, payload: ProfileIn, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("profiles.manage"))):
    p = db.query(ScanProfile).filter(ScanProfile.id == profile_id).first()
    if not p:
        raise HTTPException(status_code=404, detail="Profile not found")
    for k, v in payload.model_dump().items():
        setattr(p, k, v)
    db.commit()
    db.refresh(p)
    return p


@router.delete("/profiles/{profile_id}")
def delete_profile(profile_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("profiles.manage"))):
    p = db.query(ScanProfile).filter(ScanProfile.id == profile_id).first()
    if not p:
        raise HTTPException(status_code=404, detail="Profile not found")
    if p.is_builtin:
        raise HTTPException(status_code=400, detail="Built-in profiles cannot be deleted (deactivate instead)")
    db.delete(p)
    db.commit()
    write_audit(db, action="profile_deleted", component="profiles",
                description=f"Profile {p.id} deleted", user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(profile_id)}
