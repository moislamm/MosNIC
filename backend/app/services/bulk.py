"""Shared guards for bulk archive/delete (Round 2, workstream A1).

Bulk delete is the most dangerous action in the app — the 2026-11-28
database wipe was a bulk-delete sequence run by an agent
with an admin login. Every bulk-delete endpoint in the four list
resources (devices, scans, reports, findings) funnels through these
guards, so no single endpoint can drift:

- typed confirmation: the client must send confirmation="DELETE"
  (delete, either mode) or "ARCHIVE" (filter-mode archive). A missing
  or wrong token is a 400. The UI's type-to-confirm dialog is the first
  gate; this is the server-side one.
- scope: exactly one of `ids` or `filter` per call. An empty filter, or
  a filter that only says archived=false, is an unscoped delete-all and
  is rejected — a filter must name at least one selective key, or
  archived=true (archived-only is a genuinely selective scope).
- cap: at most BULK_MAX (1000) rows per operation, in either mode.
  Ids lists longer than that are rejected up front; filter mode counts
  first and rejects when the match exceeds the cap.
- role: bulk delete is superadmin-only, ON TOP of the endpoint's own
  delete permission. A manager holds inventory.delete / reports.delete
  but may NOT bulk-delete. Bulk archive keeps the endpoint's archive
  permission (manager+ already hold those keys).
"""
from __future__ import annotations

import json

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from ..models import Role, User
from ..permissions import canonical_role_name
from ..schemas import BulkActionIn

BULK_MAX = 1000
BULK_DELETE_CONFIRMATION = "DELETE"
BULK_ARCHIVE_CONFIRMATION = "ARCHIVE"


def require_superadmin(db: Session, user: User) -> None:
    """Bulk delete is superadmin-only. The Role row is re-read from the
    DB (never trusted from the JWT), so a role change applies to the
    very next request. Raises 403 otherwise."""
    role = None
    if getattr(user, "role_id", None):
        role = db.query(Role).filter(Role.id == user.role_id).first()
    name = canonical_role_name(getattr(role, "name", None) or getattr(getattr(user, "role", None), "name", None))
    if name != "superadmin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bulk delete requires the superadmin role")


def resolve_bulk_action(payload: BulkActionIn, *, delete: bool,
                        allowed_filter_keys: set[str]):
    """Validate a BulkActionIn body and return (mode, ids, filter).

    mode is "noop" (no ids, no filter — zero-count success, no token
    needed), "ids" or "filter". Raises 400 for: both scopes at once,
    an ids list over BULK_MAX, a missing/wrong confirmation token, an
    empty filter, an unknown filter key, or a filter too broad to be a
    scope (only archived=false). The caller applies the filter to its
    own list query and enforces the cap on the matched count.
    """
    ids = list(payload.ids or [])
    filt = payload.filter
    if ids and filt is not None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Provide either ids or filter, not both")
    if not ids and filt is None:
        return "noop", [], None
    if len(ids) > BULK_MAX:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                   f"({len(ids)} ids given) — refine the selection")
    if delete:
        if payload.confirmation != BULK_DELETE_CONFIRMATION:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail='Bulk delete requires confirmation="DELETE" — type DELETE to confirm')
    elif filt is not None:
        if payload.confirmation != BULK_ARCHIVE_CONFIRMATION:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail='Bulk archive by filter requires confirmation="ARCHIVE"')
    if filt is not None:
        if not isinstance(filt, dict) or not filt:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="filter must be a non-empty object naming list-endpoint "
                       "filter params — an unscoped bulk operation is not allowed")
        unknown = sorted(set(filt) - set(allowed_filter_keys))
        if unknown:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown filter key(s): {unknown} "
                       f"(allowed: {sorted(allowed_filter_keys)})")
        selective = [k for k in filt if k != "archived"]
        if not selective and filt.get("archived") is not True:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Filter is too broad: it must name at least one filter "
                       "besides archived, or archived=true — deleting or "
                       "archiving everything unscoped is not allowed")
        return "filter", [], dict(filt)
    return "ids", ids, None


def describe_ids(ids) -> str:
    """Audit-log rendering of an id list, truncated so a 1000-row bulk
    op does not write a megabyte-long audit description."""
    ids = [str(i) for i in ids]
    if len(ids) <= 10:
        return ", ".join(ids)
    return ", ".join(ids[:10]) + f", … and {len(ids) - 10} more"


def describe_filter(filt: dict) -> str:
    """Audit-log rendering of a bulk filter (sorted keys, stable)."""
    return json.dumps(filt, sort_keys=True, default=str)
