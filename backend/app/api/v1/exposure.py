"""External exposure API — GET /exposure, POST /exposure/check.

SAFETY: only ever the user's OWN public IP (looked up live — see
backend/app/services/exposure.py). A request naming any other IP or
host is rejected 400 before anything is checked. No third-party
port-scanning service is used. The public IP is never written to log
lines or audit descriptions — only into exposure_checks rows, which
ARE the check itself.

GET is readable by every authenticated role; POST (which opens
outbound connections) is ADMIN + NETWORK_ADMIN.
"""
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ...database import get_db
from ...permissions import require_permission
from ...models import User
from ...schemas import ExposureCheckIn, ExposureCheckOut, ExposureLatestOut
from ...services.audit import write_audit
from ...services.exposure import (
    EXPOSURE_CAVEAT, latest_exposure, lookup_public_ip, run_exposure_check,
    validate_ports,
)

router = APIRouter()


@router.get("/exposure", response_model=ExposureLatestOut)
def get_exposure(db: Session = Depends(get_db), user: User = Depends(require_permission("findings.view"))):
    """Latest stored exposure check + the current public IP (looked up
    live, best-effort — a lookup failure leaves public_ip null rather
    than failing the read). has_check is False until a check has run."""
    latest = latest_exposure(db)
    public_ip = lookup_public_ip()
    if latest:
        return ExposureLatestOut(
            public_ip=public_ip or latest["public_ip"],
            checked_at=latest["checked_at"], results=latest["results"],
            warnings=latest["warnings"], caveat=latest["caveat"],
            has_check=True)
    return ExposureLatestOut(public_ip=public_ip, checked_at=None,
                             results=[], warnings=[], caveat=EXPOSURE_CAVEAT,
                             has_check=False)


@router.post("/exposure/check", response_model=ExposureCheckOut)
def run_check(payload: ExposureCheckIn, request: Request,
              db: Session = Depends(get_db),
              user: User = Depends(require_permission("vuln.run"))):
    """Run an exposure check against the user's OWN public IP.

    Ports come only from the explicit list in the request, or (when
    omitted) from the ports MosNIC already knows are open on LAN
    devices. Any ip/host in the request that is not the looked-up
    public IP is rejected 400. A failed public-IP lookup is a 503 —
    the check cannot run without knowing which address is yours."""
    public_ip = lookup_public_ip()
    if not public_ip:
        raise HTTPException(status_code=503,
                            detail="Could not determine your public IP address — "
                                   "the lookup services did not answer")
    for named in (payload.ip, payload.host):
        if named and named.strip() != public_ip:
            raise HTTPException(
                status_code=400,
                detail="Exposure checks only ever target your own public IP address — "
                       "a different IP/host cannot be checked")
    try:
        ports = validate_ports(payload.ports) if payload.ports is not None else None
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    try:
        result = run_exposure_check(db, ports=ports, public_ip=public_ip)
    except RuntimeError as e:
        raise HTTPException(status_code=503, detail=str(e))
    # Audit the check WITHOUT the public IP (see module docstring).
    write_audit(db, action="exposure_check_run", component="exposure",
                description=(f"Exposure check run: {len(result['results'])} port(s), "
                             f"{sum(1 for r in result['results'] if r['reachable'])} reachable"),
                user=user, ip_address=request.client.host if request.client else None)
    return ExposureCheckOut(**result)
