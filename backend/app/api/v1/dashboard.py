from datetime import datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from ...database import get_db
from ...permissions import require_permission
from ...permissions import require_permission
from ...models import Device, Port, Scan, ScanStatus, User

router = APIRouter()


@router.get("/dashboard/stats")
def stats(db: Session = Depends(get_db), user: User = Depends(require_permission("dashboard.view"))):
    # Lifecycle (Alembic 0005): archived devices/scans are excluded from
    # EVERY count below. Port-based counts join back to Device so ports
    # belonging to archived devices are excluded too.
    live_devices = db.query(Device).filter(Device.archived == False)  # noqa: E712
    live_scans = db.query(Scan).filter(Scan.archived == False)  # noqa: E712
    total_devices = live_devices.count()
    active_hosts = live_devices.filter(Device.status == "active").count()
    total_open_ports = (db.query(Port).join(Device, Port.device_id == Device.id)
                        .filter(Port.state == "open", Device.archived == False).count())  # noqa: E712
    total_services = (db.query(Port.service_name).join(Device, Port.device_id == Device.id)
                      .filter(Port.service_name.isnot(None), Device.archived == False)  # noqa: E712
                      .distinct().count())
    completed = live_scans.filter(Scan.status == ScanStatus.COMPLETED).count()
    running = live_scans.filter(Scan.status == ScanStatus.RUNNING).count()
    failed = live_scans.filter(Scan.status == ScanStatus.FAILED).count()
    recent = live_scans.order_by(Scan.created_at.desc()).limit(10).all()
    top_ports = (db.query(Port.port, func.count(Port.id).label("count"))
                 .join(Device, Port.device_id == Device.id)
                 .filter(Port.state == "open", Device.archived == False)  # noqa: E712
                 .group_by(Port.port)
                 .order_by(func.count(Port.id).desc()).limit(10).all())
    os_rows = (db.query(Device.os_name, func.count(Device.id).label("count"))
               .filter(Device.os_name.isnot(None), Device.archived == False)  # noqa: E712
               .group_by(Device.os_name)
               .order_by(func.count(Device.id).desc()).limit(10).all())
    trend = []
    for i in range(6, -1, -1):
        day = (datetime.utcnow() - timedelta(days=i)).date()
        start = datetime(day.year, day.month, day.day)
        end = start + timedelta(days=1)
        c = live_scans.filter(Scan.created_at >= start, Scan.created_at < end).count()
        trend.append({"date": day.isoformat(), "count": c})
    latest = live_devices.order_by(Device.last_seen.desc()).limit(10).all()
    return {
        "total_devices": total_devices, "active_hosts": active_hosts,
        "total_open_ports": total_open_ports, "total_services": total_services,
        "completed_scans": completed, "running_scans": running, "failed_scans": failed,
        "recent_scans": [{"id": str(s.id), "scan_type": s.scan_type, "status": s.status.value,
                          "targets": s.targets, "hosts_discovered": s.hosts_discovered,
                          "ports_found": s.ports_found,
                          "created_at": s.created_at.isoformat() if s.created_at else None} for s in recent],
        "top_ports": [{"port": p, "count": c} for p, c in top_ports],
        "os_distribution": [{"os": o or "Unknown", "count": c} for o, c in os_rows],
        "discovery_trend": trend,
        "latest_devices": [{"id": str(d.id), "ip": d.ip, "hostname": d.hostname,
                            "os_name": d.os_name, "status": d.status,
                            "last_seen": d.last_seen.isoformat() if d.last_seen else None} for d in latest],
    }
