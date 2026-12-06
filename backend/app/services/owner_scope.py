"""Per-user scan/run visibility (1.21.0, per-user-scans-brief.md).

One shared helper, applied in the two run-list factories and the
list endpoints — not a per-endpoint `if` (brief D5).

Rule (D1): a non-superadmin sees only the runs and scans they
created; a superadmin sees all. A detail view for another user's
run returns 404 (not 403), so the response does not confirm the run
exists. Rows with created_by NULL are superadmin-only (D2).
Findings follow their owning scan; unattributed findings
(scan_id NULL) are visible to all findings viewers (D3). Reports
follow their own created_by.
"""
from __future__ import annotations

import uuid

from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..models import Role, Scan, User, VulnerabilityFinding
from ..permissions import canonical_role_name


def is_superadmin(db: Session, user: User | None) -> bool:
    """Role re-read from the DB (never trusted from the JWT), so a
    role change applies to the very next request — the same pattern
    as services.bulk.require_superadmin."""
    if user is None:
        return False
    role = None
    if getattr(user, "role_id", None):
        role = db.query(Role).filter(Role.id == user.role_id).first()
    name = canonical_role_name(
        getattr(role, "name", None)
        or getattr(getattr(user, "role", None), "name", None))
    return name == "superadmin"


def apply_owner_scope(q, model, db: Session, user: User):
    """Scope a query on a model with a `created_by` column: a
    superadmin sees everything (including NULL-owner rows); anyone
    else sees only rows they created (D1/D2)."""
    if is_superadmin(db, user):
        return q
    return q.filter(model.created_by == user.id)


def parse_owner_param(db: Session, user: User, owner: str | None):
    """Resolve the superadmin `owner` list filter (D4): "mine" ->
    the caller's own id; a UUID -> that user id. Returns None when
    the param is absent. Non-superadmins ignore the param entirely
    (their scope is already only-theirs; passing another owner
    returns their own list, not an error — an error would confirm
    the other user's runs exist). Raises 400 for a value that is
    neither "mine" nor a UUID."""
    if not owner or not is_superadmin(db, user):
        return None
    if owner == "mine":
        return user.id
    try:
        return uuid.UUID(str(owner))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="owner must be a user id or 'mine'")


def apply_owner_param(q, model, db: Session, user: User, owner: str | None):
    """Apply the superadmin `owner`/`mine` filter to an already
    owner-scoped query (D4)."""
    owner_id = parse_owner_param(db, user, owner)
    if owner_id is None:
        return q
    return q.filter(model.created_by == owner_id)


def require_visible(db: Session, row, user: User, detail: str = "Not found") -> None:
    """404 unless the row is visible to the user (D1/D2). Used by
    every single-item getter / mutation on a run, scan or report.
    A missing row 404s with the same wording, so the two cases are
    indistinguishable — pass the endpoint's existing not-found
    wording as `detail`."""
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=detail)
    if is_superadmin(db, user):
        return
    if getattr(row, "created_by", None) is None or row.created_by != user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=detail)


def owner_usernames(db: Session, created_by_ids) -> dict:
    """Batch username lookup: {str(id): username} for the ids that
    still resolve. Deleted users are absent from the map (the
    caller renders them as "deleted user")."""
    ids = {i for i in created_by_ids if i is not None}
    if not ids:
        return {}
    rows = db.query(User).filter(User.id.in_(ids)).all()
    return {str(u.id): u.username for u in rows}


def owner_display(names: dict, created_by) -> str:
    """The owner name for one row (D4): the username, "—" for NULL
    (never logged in / no owner), "deleted user" where the id no
    longer resolves."""
    if created_by is None:
        return "—"
    return names.get(str(created_by), "deleted user")


def attach_owner_usernames(db: Session, rows) -> None:
    """Set `.owner_username` on ORM rows that carry `created_by`
    (scans, reports). Pydantic `from_attributes` models read it
    via getattr, so the response carries the name with no schema
    plumbing beyond the optional field."""
    if not rows:
        return
    names = owner_usernames(db, [getattr(r, "created_by", None) for r in rows])
    for r in rows:
        r.owner_username = owner_display(names, getattr(r, "created_by", None))


def finding_visible(db: Session, finding, user: User) -> bool:
    """D3: a finding is visible when its owning scan is visible to
    the user, or when it has no owning scan (unattributed — visible
    to all findings viewers, brief §9 default). A finding whose scan
    was deleted lands in the unattributed bucket (the delete unlinks
    scan_id to NULL), so it stays visible."""
    if finding is None:
        return False
    if is_superadmin(db, user):
        return True
    scan_id = getattr(finding, "scan_id", None)
    if scan_id is None:
        return True
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if scan is None:
        return True
    return scan.created_by is not None and scan.created_by == user.id


def require_finding_visible(db: Session, finding, user: User,
                            detail: str = "Finding not found") -> None:
    """404 unless the finding is visible to the user (D3). A missing
    finding 404s with the same wording."""
    if not finding_visible(db, finding, user):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=detail)


def apply_findings_scope(q, db: Session, user: User):
    """Scope a findings query by owning scan (D3): a superadmin
    sees everything; anyone else sees findings from their own
    scans plus unattributed findings (scan_id NULL)."""
    if is_superadmin(db, user):
        return q
    visible_scans = select(Scan.id).where(Scan.created_by == user.id)
    return q.filter(or_(
        VulnerabilityFinding.scan_id.is_(None),
        VulnerabilityFinding.scan_id.in_(visible_scans)))
