"""Scan-list upload + external watchlist (2026-11-28, SCAN-INPUT).

Endpoints (all under /api/v1):
- POST /scans/targets/upload — multipart file (.txt/.csv, 1 MB cap);
  parses one target per line (comma-separated also accepted, `#`
  comments ignored) and validates every line with the SAME scope
  rules as typed targets (services/scope.py via
  services/watchlist.py). Returns accepted + rejected lines with
  reasons + total host count. Creates nothing — the accepted targets
  feed the normal POST /scans flow client-side (no public
  confirmation gate any more — removed 2026-11-29).
- GET /watchlist — configured sources + last-fetch metadata + cached
  validated targets (no re-fetch on read).
- POST /watchlist/refresh — re-fetches the configured watchlist
  (URL and/or backend-local file), validates it, caches the accepted
  targets, audit-logs the fetch (counts only, never contents). A
  fetch failure returns 502 LOUDLY — the UI must show it, never a
  silent zero-target list.

Auth: any authenticated role may upload / read / refresh (like POST
/scans/validate, which is also a dry run). Changing the configured
URL / file path is superadmin-only via PUT /settings (see
settings.py scope_keys). Watchlist targets used in a scan are
audit-logged at scan / schedule creation (scans.py, schedules.py).
"""
import logging
from pathlib import Path

from fastapi import (APIRouter, Depends, File, Form, HTTPException, Query,
                     Request, UploadFile)
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import User
from ...schemas import (ScanListUploadOut, WatchlistRefreshIn,
                        WatchlistRefreshOut, WatchlistStatusOut)
from ...services.audit import write_audit
from ...services.watchlist import (
    MAX_WATCHLIST_BYTES, WatchlistError, cached_watchlist_targets,
    load_watchlist_config, parse_target_lines, record_fetch_failure,
    refresh_watchlist, validate_target_lines_for_engine,
    validate_target_text,
)

logger = logging.getLogger("mosnic.watchlist")

router = APIRouter()

_ALLOWED_EXTENSIONS = {".txt", ".csv"}


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.post("/scans/targets/upload", response_model=ScanListUploadOut)
async def upload_scan_list(
        request: Request, file: UploadFile = File(...),
        public_confirmed: bool = Form(False),
        engine: str | None = Query(None),
        mode: str | None = Query(None),
        db: Session = Depends(get_db),
        user: User = Depends(get_current_user)):
    """Upload a scan-list file. Dry run: validates, returns the verdict,
    creates nothing. With ?engine=slug the lines are validated with
    that engine's own rules (1.17.4; ?mode= for Gobuster dns/dir) —
    so a line accepted here is accepted by that engine's run form."""
    filename = file.filename or ""
    suffix = Path(filename).suffix.lower()
    if suffix not in _ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Upload a .txt or .csv scan list (got {filename!r})")
    raw = await file.read(MAX_WATCHLIST_BYTES + 1)
    if len(raw) > MAX_WATCHLIST_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Scan list is larger than the 1 MB limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Scan list must be UTF-8 text")
    if engine:
        try:
            result = validate_target_lines_for_engine(
                parse_target_lines(text), engine, user=user,
                public_confirmed=public_confirmed, db=db,
                mode=mode or "dir")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    else:
        result = validate_target_text(text, user=user,
                                      public_confirmed=public_confirmed, db=db)
    if not result["accepted"] and not result["rejected"]:
        raise HTTPException(
            status_code=400,
            detail="No targets found in the file — it is empty or only "
                   "contains blank lines / comments")
    return {**result, "filename": filename}


@router.get("/watchlist", response_model=WatchlistStatusOut)
def get_watchlist(db: Session = Depends(get_db),
                  user: User = Depends(get_current_user)):
    cfg = load_watchlist_config(db)
    return {**cfg, "targets": cached_watchlist_targets(db)}


@router.post("/watchlist/refresh", response_model=WatchlistRefreshOut)
def refresh_watchlist_endpoint(
        payload: WatchlistRefreshIn, request: Request,
        db: Session = Depends(get_db),
        user: User = Depends(get_current_user)):
    """Re-fetch the configured watchlist and validate it. Loud failure:
    a fetch problem is a 502 with the reason, and the last error is
    stored — the UI shows it and offers no targets from a failed
    fetch."""
    try:
        result = refresh_watchlist(
            db, user=user, public_confirmed=payload.public_confirmed,
            source=payload.source)
    except WatchlistError as e:
        record_fetch_failure(db, source=payload.source, error=str(e))
        write_audit(db, action="watchlist_fetch_failed",
                    component="watchlist",
                    description=f"Watchlist fetch failed "
                                f"(source={payload.source}): {e}",
                    user=user, ip_address=_ip(request))
        raise HTTPException(status_code=502, detail=str(e))
    # Counts only — the fetched contents are never logged.
    write_audit(db, action="watchlist_fetched", component="watchlist",
                description=f"Watchlist fetched (source={result['source']}): "
                            f"{len(result['accepted'])} accepted, "
                            f"{len(result['rejected'])} rejected, "
                            f"{result['total_hosts']} hosts",
                user=user, ip_address=_ip(request))
    return result
