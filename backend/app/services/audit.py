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
    return row
