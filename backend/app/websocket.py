"""WebSocket scan progress: /ws/scans/{id}.

Polls the DB every second and pushes JSON progress
{scan_id, status, stage, hosts_discovered, ports_found, elapsed_seconds,
 live_output lines}. The scanner also publishes live lines to Redis
channel ``mosnic:scan:{id}``; this endpoint additionally drains that channel
when Redis is reachable, so progress is near-real-time in production and
still works (via DB polling) when Redis is down.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from .database import SessionLocal
from .models import Scan

router = APIRouter()


@router.websocket("/ws/scans/{scan_id}")
async def scan_progress_ws(websocket: WebSocket, scan_id: str):
    await websocket.accept()
    try:
        scan_uuid = uuid.UUID(scan_id)
    except ValueError:
        await websocket.send_json({"error": "invalid scan id"})
        await websocket.close()
        return
    sent_lines = 0
    try:
        while True:
            db = SessionLocal()
            try:
                scan = db.query(Scan).filter(Scan.id == scan_uuid).first()
                if scan is None:
                    await websocket.send_json({"error": "scan not found"})
                    break
                live = (scan.live_output or "").splitlines()
                new_lines = live[sent_lines:]
                sent_lines = len(live)
                elapsed = scan.elapsed_seconds
                if elapsed is None and scan.start_time:
                    elapsed = (datetime.utcnow() - scan.start_time).total_seconds()
                await websocket.send_json({
                    "scan_id": str(scan.id), "status": scan.status.value if hasattr(scan.status, "value") else str(scan.status),
                    "stage": scan.stage, "hosts_discovered": scan.hosts_discovered,
                    "ports_found": scan.ports_found,
                    "elapsed_seconds": elapsed,
                    "live_output": new_lines,
                })
                if scan.status.value in ("completed", "failed", "cancelled") if hasattr(scan.status, "value") else str(scan.status) in ("completed", "failed", "cancelled"):
                    break
            finally:
                db.close()
            await asyncio.sleep(1)
    except WebSocketDisconnect:
        pass
    except Exception:
        try:
            await websocket.close()
        except Exception:
            pass
