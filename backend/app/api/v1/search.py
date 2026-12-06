"""Global search endpoint (MosNIC 1.17.0, global-search-brief.md).

GET /api/v1/search?q=<query> — one request per debounced keystroke,
one response with all six groups. Any authenticated user may call
it; each kind is gated server-side by its existing view key inside
services/search.py run_search (no new RBAC key). The endpoint must
never 403: a user with no view keys at all gets {"groups": []}.

Rate limit 60/minute (brief §4.1) — deliberately higher than run
creation, because debounced typing fires several requests per
search. The function name is unique, so slowapi keys the limit
per-endpoint (the 1.14.1 lesson: ten factory engines sharing one
`create_run` name stacked into ~2/min).
"""
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import Role, User
from ...permissions import canonical_role_name, refresh_role_permissions
from ...ratelimit import limiter
from ...services.search import MAX_QUERY_LEN, run_search

router = APIRouter()


@router.get("/search")
@limiter.limit("60/minute")
def search_global(request: Request, q: str | None = Query(None),
                  db: Session = Depends(get_db),
                  user: User = Depends(get_current_user)):
    """Search pages, settings, devices, scans, findings and reports.

    `q` missing entirely -> 400. Shorter than 2 characters after
    stripping -> 200 with no groups (a short query is a valid search
    with no results, not a client error). Longer than 100 characters
    -> 400.
    """
    if q is None:
        raise HTTPException(status_code=400, detail="q is required")
    query = q.strip()
    if len(query) > MAX_QUERY_LEN:
        raise HTTPException(
            status_code=400,
            detail=f"q must be at most {MAX_QUERY_LEN} characters")
    if len(query) < 2:
        return {"query": query, "groups": []}
    perms = set(refresh_role_permissions(db, user))
    is_superadmin = False
    if getattr(user, "role_id", None):
        role = db.query(Role).filter(Role.id == user.role_id).first()
        is_superadmin = (canonical_role_name(role.name if role else None)
                         == "superadmin")
    return run_search(db, perms, is_superadmin, query, user=user)
