"""Discovery schedules (1.27.0, brief §2.9): the poll_discovery beat
task checks discovery_schedules every 60s and fires due rows.

One row = one discovery method (snmp, neighbours, wmi, sweep,
zeroconf, banner, firewall) + targets + interval. A due row creates
a run of that method and enqueues it on the scans queue, exactly as
the engine run endpoint does — then advances next_run_at by the
interval. If a run of the same method is already live (pending or
running) the row is skipped for this tick (its next_run_at still
advances, so it fires on the next tick instead of spinning every
minute). v1 has no allow_overlap flag — overlap is always skipped.

The flow listener is NOT scheduled here: it is started and stopped
explicitly (POST /flow/start, POST /flow/stop) and runs until the
user stops it.
"""

import logging
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from ..models import DiscoverySchedule, engine_run_model

logger = logging.getLogger("mosnic.discovery_schedules")

# Methods a schedule may fire. The flow listener is a session, not a
# run, so it is not schedulable; correlation runs automatically after
# every stage, so it is not schedulable either.
DISCOVERY_METHODS = ("snmp", "neighbours", "wmi", "sweep", "zeroconf",
                     "banner", "firewall")


def check_due_discovery_schedules(db: Session) -> dict:
    """Fire every due discovery schedule. Returns what was dispatched
    and what was skipped, with reasons — the beat task returns this
    dict, so the poll is auditable in the Celery logs."""
    now = datetime.utcnow()
    due = db.query(DiscoverySchedule).filter(
        DiscoverySchedule.enabled == True,  # noqa: E712
        DiscoverySchedule.next_run_at != None,  # noqa: E711
        DiscoverySchedule.next_run_at <= now).all()
    dispatched, skipped = [], []
    for sched in due:
        interval = sched.interval_minutes or 60
        sched.next_run_at = now + timedelta(minutes=interval)
        method = sched.method
        if method not in DISCOVERY_METHODS:
            logger.warning("Discovery schedule %s has unknown method %r",
                           sched.id, method)
            skipped.append({"schedule": str(sched.id),
                            "reason": f"unknown method {method!r}"})
            continue
        model = engine_run_model(method)
        live = db.query(model).filter(
            model.status.in_(("pending", "running"))).first()
        if live is not None:
            skipped.append({"schedule": str(sched.id),
                            "reason": "run already live"})
            continue
        targets = sched.targets or []
        target = ", ".join(str(t) for t in targets) if targets else ""
        run = model(target=target, options=sched.options or {},
                    status="pending", created_by=sched.created_by)
        db.add(run)
        db.commit()
        db.refresh(run)
        try:
            from worker.celery_app import celery_app
            result = celery_app.send_task(
                f"worker.celery_app.run_{method}",
                args=[str(run.id)], queue="scans")
            task_id = getattr(result, "id", None)
            if task_id:
                run.celery_task_id = task_id
                db.commit()
        except Exception:
            logger.exception("Failed to enqueue scheduled %s run %s",
                             method, run.id)
            skipped.append({"schedule": str(sched.id),
                            "reason": "enqueue failed"})
            continue
        dispatched.append({"schedule": str(sched.id), "method": method,
                           "run_id": str(run.id)})
    db.commit()
    return {"dispatched": dispatched, "skipped": skipped,
            "checked_at": now.isoformat()}
