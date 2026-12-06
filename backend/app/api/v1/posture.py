"""Security posture API (WS-B).

GET /posture — network score (mean of device scores) + history +
    per-device scores. GET /devices/{id}/posture — one device's score,
    breakdown and history. Read-only for every authenticated role
    (readonly included); scores are computed live from real findings
    and ports, never invented. History rows are written by the scan
    pipeline (scanner/nmap_runner.py), not through this API.
"""
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ...database import get_db
from ...permissions import require_permission
from ...models import Device, Port, PostureHistory, User, VulnerabilityFinding
from ...services.posture import compute_device_score, score_band

router = APIRouter()


def _history_out(rows):
    return [{"score": r.score, "computed_at": r.computed_at.isoformat() if r.computed_at else None,
             "breakdown": r.breakdown or []} for r in rows]


def _patch_states(db: Session) -> dict:
    """Worst patch state per device for the live-read scores, when
    the patch-score setting is on. Cache-only (allow_fetch=False) —
    the page must never block on NVD; a failure degrades to no patch
    component. Callers pass the dict straight into
    compute_device_score."""
    try:
        from ...services import patch as _patch_svc
        if _patch_svc.patch_score_enabled(db):
            return _patch_svc.compute_patch_states(db) or {}
    except Exception:
        pass
    return {}


def _device_scores(db: Session):
    """Live per-device scores from current findings/ports."""
    devices = db.query(Device).filter(Device.archived == False).all()  # noqa: E712
    findings = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.archived == False).all()  # noqa: E712
    ports = db.query(Port).filter(Port.state == "open").all()
    patch_states = _patch_states(db)
    by_f: dict = {}
    for f in findings:
        if f.device_id:
            by_f.setdefault(f.device_id, []).append(f)
    by_p: dict = {}
    for p in ports:
        by_p.setdefault(p.device_id, []).append(p)
    out = []
    for d in devices:
        r = compute_device_score(d, by_f.get(d.id, []), by_p.get(d.id, []),
                                 patch_state=patch_states.get(str(d.id)))
        out.append({"device_id": str(d.id), "ip": d.ip, "hostname": d.hostname,
                    "os_name": d.os_name, "status": d.status,
                    "score": r["score"], "band": score_band(r["score"]),
                    "breakdown": r["breakdown"]})
    return out


@router.get("/posture")
def network_posture(limit: int = 30, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("inventory.view"))):
    """Network score = mean of device scores. History is the stored
    network rows (device_id NULL); if no scan has recorded history yet
    the live score is still returned, with an empty history list."""
    devices = _device_scores(db)
    network = round(sum(d["score"] for d in devices) / len(devices), 1) if devices else 100.0
    history = (db.query(PostureHistory).filter(PostureHistory.device_id.is_(None))
               .order_by(PostureHistory.computed_at.desc()).limit(max(1, min(limit, 200))).all())
    return {"score": network, "band": score_band(int(network)),
            "device_count": len(devices),
            "devices": sorted(devices, key=lambda d: d["score"]),
            "history": _history_out(history),
            "note": "Network score is the mean of device scores. A device with no "
                    "findings and no risky ports scores 100 (\"no issues found yet\")."}


@router.get("/devices/{device_id}/posture")
def device_posture(device_id: uuid.UUID, limit: int = 30,
                   db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    d = db.query(Device).filter(Device.id == device_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Device not found")
    findings = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.device_id == device_id,
        VulnerabilityFinding.archived == False).all()  # noqa: E712
    ports = db.query(Port).filter(Port.device_id == device_id, Port.state == "open").all()
    _ps = _patch_states(db).get(str(d.id))
    r = compute_device_score(d, findings, ports, patch_state=_ps)
    history = (db.query(PostureHistory).filter(PostureHistory.device_id == device_id)
               .order_by(PostureHistory.computed_at.desc()).limit(max(1, min(limit, 200))).all())
    return {"device_id": str(d.id), "ip": d.ip, "hostname": d.hostname,
            "score": r["score"], "band": score_band(r["score"]),
            "breakdown": r["breakdown"],
            "history": _history_out(history),
            "note": "Score starts at 100; findings, proven exploits, risky "
                    "open ports, default credentials, staleness and patch "
                    "status subtract. "
                    "See \"How is this scored?\" in the UI for the full formula."}
