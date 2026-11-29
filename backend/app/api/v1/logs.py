from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from ...database import get_db
from ...permissions import require_permission
from ...models import AuditLog, User
from ...schemas import AuditLogOut, LogsPurgeIn
from ...services.audit import write_audit

router = APIRouter()


@router.get("/logs", response_model=list[AuditLogOut])
def list_logs(level: str | None = None, component: str | None = None,
              user: str | None = None, search: str | None = None,
              skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
              db: Session = Depends(get_db), current: User = Depends(require_permission("audit.view"))):
    q = db.query(AuditLog)
    if level:
        q = q.filter(AuditLog.severity == level)
    if component:
        q = q.filter(AuditLog.component == component)
    if user:
        q = q.filter(AuditLog.username == user)
    if search:
        like = f"%{search}%"
        q = q.filter((AuditLog.action.like(like)) | (AuditLog.description.like(like)))
    return q.order_by(AuditLog.created_at.desc()).offset(skip).limit(limit).all()


@router.post("/logs/purge")
def purge_logs(payload: LogsPurgeIn, request: Request, db: Session = Depends(get_db),
               user: User = Depends(require_permission("purge.run"))):
    """Permanently delete audit-log rows older than N days (ADMIN only).
    older_than_days is REQUIRED (ge=1) — purging logs with no age bound
    would wipe the whole audit trail. There is no archive for logs and
    no per-row delete. The audit row for this purge is written AFTER
    the delete, so it survives."""
    cutoff = datetime.utcnow() - timedelta(days=payload.older_than_days)
    deleted = (db.query(AuditLog).filter(AuditLog.created_at < cutoff)
               .delete(synchronize_session=False))
    db.commit()
    write_audit(db, action="logs_purged", component="logs",
                description=f"Purged {deleted} audit log row(s) older than "
                            f"{payload.older_than_days} day(s)",
                user=user,
                ip_address=request.client.host if request.client else None)
    return {"deleted": deleted}
