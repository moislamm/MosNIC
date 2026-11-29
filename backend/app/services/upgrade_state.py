"""Upgrade state machine (safe upgrades, workstream 1).

States (GET /api/v1/upgrades/status): idle | snapshotting |
upgrading | health_checking | rolling_back | done | failed.

The state is held in Redis (key ``mosnic:upgrade:state``, 1h TTL) so
it is readable by the API process while the Celery worker runs the
upgrade — an in-process dict alone would be invisible across
processes. When Redis is unavailable the store falls back to an
in-process dict (single-process dev/test). The durable truth always
lives in upgrade_history rows; this store is the live progress view
(current step + log lines), not the audit record.

Transitions are enforced: an upgrade cannot start while another
operation is running (the API returns 409), and a terminal state
(done/failed) can only be left by starting a new operation.
"""
from __future__ import annotations

import json
import logging
import threading
import time

logger = logging.getLogger("mosnic.upgrade_state")

STATES = ("idle", "snapshotting", "upgrading", "health_checking",
          "rolling_back", "done", "failed")
RUNNING_STATES = ("snapshotting", "upgrading", "health_checking", "rolling_back")
TERMINAL_STATES = ("done", "failed")
REDIS_KEY = "mosnic:upgrade:state"
REDIS_TTL_SECONDS = 3600
MAX_LOG_LINES = 200

# Legal transitions. A new operation may only start from idle/done/
# failed; anything else is "already running" (409 in the API).
ALLOWED_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "idle": ("snapshotting", "upgrading", "rolling_back"),
    "snapshotting": ("upgrading", "rolling_back", "failed"),
    # upgrading -> snapshotting is the run_upgrade flow: the task
    # starts in "upgrading" (cancel_scans), then creates the
    # pre-upgrade snapshot, then returns to "upgrading" (handoff).
    "upgrading": ("snapshotting", "health_checking", "rolling_back", "failed", "done"),
    "health_checking": ("rolling_back", "failed", "done"),
    "rolling_back": ("failed", "done"),
    "done": ("snapshotting", "upgrading", "rolling_back"),
    "failed": ("snapshotting", "upgrading", "rolling_back"),
}

_fallback_state: dict = {"state": "idle", "step": None, "operation_id": None,
                         "target_version": None, "log_lines": [], "updated_at": None}
_fallback_lock = threading.Lock()


class InvalidTransition(Exception):
    """set_state() was asked for a transition the machine forbids."""


def _redis_client():
    try:
        import redis as redis_lib
        from ..config import get_settings
        return redis_lib.Redis.from_url(
            get_settings().REDIS_URL, socket_connect_timeout=2, decode_responses=True)
    except Exception:
        return None


def _default_state() -> dict:
    return {"state": "idle", "step": None, "operation_id": None,
            "target_version": None, "log_lines": [], "updated_at": None}


def get_state() -> dict:
    """Current upgrade state (live view). Never raises — a Redis
    failure degrades to the in-process fallback, never a 500."""
    client = _redis_client()
    if client is not None:
        try:
            raw = client.get(REDIS_KEY)
            if raw:
                data = json.loads(raw)
                data.setdefault("log_lines", [])
                return data
        except Exception as e:
            logger.warning("upgrade state: redis read failed, using fallback: %s", e)
    with _fallback_lock:
        return dict(_fallback_state, log_lines=list(_fallback_state["log_lines"]))


def set_state(state: str, *, step: str | None = None, operation_id: str | None = None,
              target_version: str | None = None, log: str | None = None,
              force: bool = False) -> dict:
    """Move the state machine. Raises InvalidTransition on a forbidden
    move unless force=True (used only to reset to idle after a crash).
    Appends `log` to the (bounded) log lines. Returns the new state."""
    if state not in STATES:
        raise ValueError(f"unknown upgrade state: {state!r}")
    current = get_state()
    cur = current.get("state") or "idle"
    if not force and state != cur and state not in ALLOWED_TRANSITIONS.get(cur, ()):
        raise InvalidTransition(f"cannot move upgrade state {cur!r} -> {state!r}")
    lines = list(current.get("log_lines") or [])
    if log:
        lines.append(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {log}")
        lines = lines[-MAX_LOG_LINES:]
    new = {
        "state": state,
        "step": step if step is not None else current.get("step"),
        "operation_id": operation_id if operation_id is not None else current.get("operation_id"),
        "target_version": target_version if target_version is not None else current.get("target_version"),
        "log_lines": lines,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    client = _redis_client()
    written = False
    if client is not None:
        try:
            client.set(REDIS_KEY, json.dumps(new), ex=REDIS_TTL_SECONDS)
            written = True
        except Exception as e:
            logger.warning("upgrade state: redis write failed: %s", e)
    if not written:
        with _fallback_lock:
            _fallback_state.clear()
            _fallback_state.update(new)
    return new


def reset_state() -> dict:
    """Force the machine back to idle (operator recovery after a crash;
    the durable history row still records what happened)."""
    return set_state("idle", step=None, operation_id=None, target_version=None,
                     log="state reset to idle by operator", force=True)


def is_running() -> bool:
    return get_state().get("state") in RUNNING_STATES
