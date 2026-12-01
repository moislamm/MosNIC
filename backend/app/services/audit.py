"""Write audit-log rows for auth, scan, config and user changes."""
from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import AuditLog, User


def write_audit(db: Session, *, action: str, component: str, description: str,
                user: User | None = None, username: str | None = None,
                severity: str = "info", ip_address: str | None = None) -> AuditLog:
    row = AuditLog(
        user_id=user.id if user else None,
        username=username or (user.username if user else None),
        action=action, component=component, severity=severity,
        description=description, ip_address=ip_address,
    )
    db.add(row)
    db.commit()
    # 1.12.0 syslog / SIEM: the audit channel (brief §1.1) — every
    # audit_logs row fans out after commit. Best-effort only: the
    # enqueue is swallowed on any failure, so a syslog problem can
    # never fail the request or task that wrote the audit row. The
    # hook lives here (not in the callers) so all ~120 call sites
    # stream without touching any of them.
    try:
        from .syslog import dispatch_audit_syslog
        dispatch_audit_syslog(db, row)
    except Exception:
        import logging as _logging
        _logging.getLogger("mosnic.syslog").warning(
            "Syslog audit dispatch failed for %s", action, exc_info=True)
    return row
