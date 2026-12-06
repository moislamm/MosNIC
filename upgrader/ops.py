# MosNIC upgrader — ops.py
"""Operation registry + step runners for the upgrader sidecar.

One operation runs at a time (a second POST while one is running
gets 409). Each operation is a thread running scripts/upgrade.sh,
scripts/rollback.sh or scripts/msf_update.sh; the script appends timestamped lines to
snapshots/operations/<operation_id>.log, including:

    STEP: <step-name>          — step started
    RESULT: <state> <json>     — final line, terminal state

GET /status reads the log file (last 200 lines) plus the in-memory
state, so status survives a script that dies mid-step (state stays
"running" with the last step visible; a missing RESULT line after
the process exits is reported as "failed").

No secrets are ever written to the log: scripts pass credentials via
the environment / docker exec only, never on an echoed command line.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

TERMINAL_STATES = {"succeeded", "failed", "auto_rolled_back", "failed-rollback"}
STEP_RE = re.compile(r"^STEP: (\S+)")
RESULT_RE = re.compile(r"^RESULT: (\S+)\s+(\{.*\})\s*$")


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Operation:
    def __init__(self, operation_id: str, kind: str, params: dict,
                 log_path: Path):
        self.operation_id = operation_id
        self.kind = kind  # "upgrade" | "rollback" | "msf-update"
        self.params = params
        self.log_path = log_path
        self.state = "queued"
        self.step: str | None = None
        self.started_at = utcnow_iso()
        self.finished_at: str | None = None
        self.result: dict | None = None
        self.error: str | None = None


class OperationStore:
    def __init__(self, project_dir: Path, scripts_dir: Path):
        self.project_dir = project_dir
        self.scripts_dir = scripts_dir
        self.operations_dir = project_dir / "snapshots" / "operations"
        self.operations_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._ops: dict[str, Operation] = {}
        self._running: str | None = None

    # -- lifecycle ------------------------------------------------------
    def create(self, kind: str, params: dict,
               operation_id: str | None = None) -> Operation:
        with self._lock:
            if self._running is not None:
                raise RuntimeError(f"operation {self._running} already running")
            op_id = operation_id or str(uuid.uuid4())
            if op_id in self._ops:
                raise RuntimeError(f"operation_id {op_id} already exists")
            op = Operation(op_id, kind, params,
                           self.operations_dir / f"{op_id}.log")
            op.log_path.touch(exist_ok=True)
            self._ops[op_id] = op
            self._running = op_id
            return op

    def get(self, operation_id: str) -> Operation | None:
        return self._ops.get(operation_id)

    def is_running(self) -> bool:
        """True while an upgrade/rollback operation holds the lock
        (POST /snapshot refuses with 409 while one runs — its prune
        step must not race an upgrade's own snapshot)."""
        with self._lock:
            return self._running is not None

    def list_recent(self, limit: int = 20) -> list[Operation]:
        return list(self._ops.values())[-limit:]

    # -- execution ------------------------------------------------------
    def run_async(self, op: Operation, extra_env: dict | None = None) -> None:
        thread = threading.Thread(target=self._run, args=(op, extra_env or {}),
                                  daemon=True, name=f"upgrader-{op.operation_id}")
        thread.start()

    # Script selection by kind (msf-update added 2026-11-28,
    # syslog-reload added 1.18.0 — UPGRADER_CONTRACT.md §12). One
    # operation at a time is enforced by create(); the script itself
    # refuses while a scan runs.
    _SCRIPTS = {"upgrade": "upgrade.sh", "rollback": "rollback.sh",
                "msf-update": "msf_update.sh",
                "syslog-reload": "syslog_reload.sh"}

    def _run(self, op: Operation, extra_env: dict) -> None:
        op.state = "running"
        script = self.scripts_dir / self._SCRIPTS[op.kind]
        argv: list[str] = [str(script), "--operation-id", op.operation_id]
        if op.kind == "upgrade":
            argv += ["--bundle", str(op.params["bundle_path"]),
                     "--target-version", str(op.params["target_version"])]
            if op.params.get("snapshot_id"):
                argv += ["--snapshot-id", str(op.params["snapshot_id"])]
        elif op.kind == "msf-update":
            argv += ["--target-tag", str(op.params["target_tag"])]
        elif op.kind == "rollback":
            argv += ["--snapshot-id", str(op.params["snapshot_id"])]
        # syslog-reload takes no extra args (the backend regenerates
        # rsyslog.conf into the shared volume before calling).
        env = dict(os.environ)
        env["OPERATION_LOG"] = str(op.log_path)
        env["MOSNIC_PROJECT_DIR"] = str(self.project_dir)
        env.update(extra_env)
        try:
            proc = subprocess.run(argv, cwd=str(self.project_dir),
                                  env=env, capture_output=True, text=True,
                                  timeout=4 * 3600)
            # The script mirrors everything to OPERATION_LOG itself;
            # capture_output is a safety net if the log file is missing.
            if not op.log_path.exists() or op.log_path.stat().st_size == 0:
                op.log_path.write_text(proc.stdout + proc.stderr)
            elif proc.returncode != 0 and proc.stderr.strip():
                # Pass 2 (2026-11-28): a failing `docker compose up -d`
                # leaves its cause on the script's stderr, which the
                # script never mirrors to OPERATION_LOG — without this
                # the operation record showed an empty error and the
                # real cause (nginx "host not found in upstream") was
                # lost when the runner exited. The script's own log()
                # lines are already in the file via stdout, so only
                # the stderr tail is appended here.
                tail = "\n".join(proc.stderr.strip().splitlines()[-40:])
                with open(op.log_path, "a") as fh:
                    fh.write("\n--- script stderr (tail, runner-added) ---\n")
                    fh.write(tail + "\n")
        except Exception as exc:  # noqa: BLE001 - report, don't crash
            op.state = "failed"
            op.error = f"operation runner failed: {exc}"
            op.finished_at = utcnow_iso()
            self._fix_log_owner(op)
            with self._lock:
                if self._running == op.operation_id:
                    self._running = None
            return
        self._finalise(op, proc.returncode)

    def _fix_log_owner(self, op: Operation) -> None:
        """Chown the operation log to the project directory's owner.

        Found live 2026-11-28: the upgrader runs as root, so everything
        it writes (operation logs, snapshot archives, restored files)
        landed root-owned, and root-owned .env (640) made `docker
        compose` as mosnic fail with "permission denied". The scripts
        fix the ownership of the files they write themselves; this
        covers the log file the upgrader creates/touches.
        """
        try:
            st = self.project_dir.stat()
            os.chown(op.log_path, st.st_uid, st.st_gid)
        except OSError:
            pass

    def _finalise(self, op: Operation, returncode: int) -> None:
        """Read the script's RESULT line; fall back to exit code."""
        state, result = None, None
        try:
            for line in op.log_path.read_text(errors="replace").splitlines():
                # Log lines are "[<ts>] STEP: ..."; strip the prefix.
                body = line.split("] ", 1)[-1] if "] " in line else line
                m = RESULT_RE.match(body.strip())
                if m:
                    state, result = m.group(1), json.loads(m.group(2))
        except Exception:
            state, result = None, None
        if state in TERMINAL_STATES:
            op.state = state
            op.result = result or {}
        elif returncode == 0:
            op.state = "succeeded"
            op.result = result or {}
        else:
            op.state = "failed"
            op.error = (result or {}).get("error") or \
                f"script exited {returncode} without a RESULT line"
            op.result = result or {}
        op.finished_at = utcnow_iso()
        self._fix_log_owner(op)
        with self._lock:
            if self._running == op.operation_id:
                self._running = None

    # -- status ---------------------------------------------------------
    def status(self, op: Operation) -> dict:
        step = op.step
        lines: list[str] = []
        try:
            lines = op.log_path.read_text(errors="replace").splitlines()
        except OSError:
            lines = []
        for line in reversed(lines):
            body = line.split("] ", 1)[-1] if "] " in line else line
            m = STEP_RE.match(body.strip())
            if m:
                step = m.group(1)
                break
        out: dict = {
            "operation_id": op.operation_id,
            "kind": op.kind,
            "state": op.state,
            "step": step,
            "started_at": op.started_at,
            "finished_at": op.finished_at,
            "log_lines": lines[-200:],
        }
        if op.result is not None:
            out["result"] = op.result
        if op.error is not None:
            out["error"] = op.error
        return out
