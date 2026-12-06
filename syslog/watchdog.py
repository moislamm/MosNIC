#!/usr/bin/env python3
"""Syslog receiver watchdog (1.18.0).

Stdlib-only Python + the psql CLI (stdlib has no Postgres driver).
Every 60 s it:
  (a) tails the rsyslog impstats file (/var/log/rsyslog/impstats.json),
  (b) upserts a heartbeat row into syslog_ingest_meta (receiver alive,
      listeners up, messages received, messages dropped, queue depth,
      rsyslog version).

The heartbeat is what the aggregator checks (§3.2 step 1: stale > 5
min while enabled -> receiver_down) and what the Updates row shows
(§12). If the watchdog dies, rsyslog keeps running — the heartbeat
simply goes stale and the aggregator raises the alert. Never raises
out of the loop: a failed tick is logged and retried next minute.
"""
import json
import os
import subprocess
import sys
import time

IMPSTATS_PATH = "/var/log/rsyslog/impstats.json"
HEARTBEAT_INTERVAL_SECONDS = 60
# 1.18.6: the accumulator row in syslog_ingest_meta that makes the
# heartbeat `received` counter monotonic across receiver restarts.
# rsyslog's `submitted` is cumulative since rsyslog started, so it
# resets to 0 on every restart — the last-wins reader (1.18.5) only
# ever reported the current epoch (live proof read 3, want >= 25).
# The stored state is {"last_submitted": <int>, "total": <int>}.
ACCUM_KEY = "receiver_received_accum"


def accumulate_received(current: int, stored: dict | None) -> tuple[int, dict]:
    """Delta-accumulate a cumulative `submitted` counter across
    receiver restarts (1.18.6). Returns (total, new_state) where
    total is the monotonic `received` value for the heartbeat and
    new_state is what to persist for the next tick.

    - First sighting (no stored state): `submitted` is cumulative
      since rsyslog started, so the first observation already IS
      the total so far.
    - Normal tick: add only the delta (current - last).
    - Restart (current < last): a new epoch — the new epoch's
      count so far adds on top; the total NEVER decreases.
    - current <= 0 (impstats file missing, receiver just started):
      no new information — report the stored total unchanged and
      do NOT move `last`. Setting last to 0 here would make the
      next real value look like a whole new epoch and double-count.
    Non-numeric input is the caller's problem: read_impstats only
    ever passes ints (the 1.18.5 isinstance guard)."""
    if current <= 0:
        if stored is None:
            return 0, {"last_submitted": 0, "total": 0}
        return max(0, int(stored.get("total") or 0)), dict(stored)
    if stored is None:
        return current, {"last_submitted": current, "total": current}
    last = max(0, int(stored.get("last_submitted") or 0))
    total = max(0, int(stored.get("total") or 0))
    if current >= last:
        total += current - last
    else:
        total += current
    return total, {"last_submitted": current, "total": total}


def host_listeners() -> list[str]:
    """The ports the receiver is published on, as seen from the LAN
    — NOT the in-container ports (514). The compose file publishes
    ${HOST_LAN_IP}:5514:514/udp, :5514:514 and :6514:6514, and sets
    these three variables on the receiver service to the same
    values (a regression test pins them to the compose mapping and
    to services.syslog_ingest.HOST_PORT_*). Showing the container
    ports here sent Mo to OPNsense with port 514, where nothing
    listens (2026-12-02) — the displayed value must be the host
    port. Defaults match the compose mapping when the env is
    absent (e.g. a hand-started container)."""
    def _port(name: str, default: int) -> int:
        try:
            return int(os.environ.get(name, str(default)))
        except (TypeError, ValueError):
            return default
    return [f"udp:{_port('SYSLOG_HOST_UDP_PORT', 5514)}",
            f"tcp:{_port('SYSLOG_HOST_TCP_PORT', 5514)}",
            f"tls:{_port('SYSLOG_HOST_TLS_PORT', 6514)}"]


def rsyslog_version() -> str | None:
    """The rsyslog version from `rsyslogd -v` (e.g. 8.2302.0)."""
    try:
        out = subprocess.run(
            ["rsyslogd", "-v"], capture_output=True, text=True,
            timeout=10).stdout
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("rsyslogd"):
                parts = line.split()
                for part in parts:
                    if part and part[0].isdigit():
                        return part
        return None
    except Exception:
        return None


def read_impstats() -> dict:
    """Parse the impstats JSON file (one JSON object per line).
    Returns {received, dropped_unknown_sender, dropped_disk_guard,
    queue_depth}. Defensive: any unparsable line is skipped, and a
    missing file means all zeros (the receiver just started).

    1.18.5: two bugs made these counters ALWAYS zero. (1) Every
    impstats line carries an rsyslog timestamp prefix
    ("Wed Dec  2 12:42:46 2026: {...}"), so json.loads on the whole
    line failed on every line — the counters never moved (proven
    live: the file showed imudp IPv4 submitted 6547 while the
    heartbeat said received 0). Strip everything before the first
    "{". (2) The counters are CUMULATIVE since rsyslog started and
    the file appends a full snapshot every 60 s, so summing across
    lines over-counts by the number of snapshots — take the LAST
    value per (origin, name) instead. The imudp(w0) worker line
    carries msgs.received (the same total as the listener's
    submitted) and is excluded by only summing "submitted"."""
    stats = {"received": 0, "dropped_unknown_sender": 0,
             "dropped_disk_guard": 0, "queue_depth": 0}
    try:
        with open(IMPSTATS_PATH, "r") as f:
            lines = f.readlines()
    except OSError:
        return stats
    last: dict = {}
    for line in lines[-500:]:
        stripped = line.strip()
        brace = stripped.find("{")
        if brace < 0:
            continue
        try:
            obj = json.loads(stripped[brace:])
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        last[(str(obj.get("origin") or ""), str(obj.get("name") or ""))] = obj
    for (origin, name), obj in last.items():
        if origin in ("imudp", "imtcp"):
            # Messages accepted by the inputs (listener lines only —
            # the imudp(w0) worker line has no "submitted" key).
            # 1.18.5 (review hardening): a non-numeric `submitted`
            # would raise ValueError and kill the tick's heartbeat
            # update — only numbers count.
            submitted = obj.get("submitted")
            if isinstance(submitted, (int, float)):
                stats["received"] += int(submitted)
        if origin == "dyn_stats":
            metrics = obj.get("metrics") or {}
            if isinstance(metrics, dict):
                if name == "dropped_unknown_sender":
                    stats["dropped_unknown_sender"] += sum(
                        int(v) for v in metrics.values()
                        if isinstance(v, (int, float)))
                elif name == "dropped_disk_guard":
                    stats["dropped_disk_guard"] += sum(
                        int(v) for v in metrics.values()
                        if isinstance(v, (int, float)))
        if origin == "ompgsql" or "queue" in name:
            # Queue depth on the Postgres action (disk-assisted queue).
            depth = obj.get("size")
            if isinstance(depth, (int, float)):
                stats["queue_depth"] = max(stats["queue_depth"], int(depth))
    return stats


def _psql_env() -> dict:
    env = dict(os.environ)
    env.setdefault("PGHOST", "postgres")
    env.setdefault("PGDATABASE", os.environ.get("POSTGRES_DB", "nnic"))
    env.setdefault("PGUSER", os.environ.get("POSTGRES_USER", "nnic"))
    return env


def read_accum_state() -> dict | None:
    """Read the 1.18.6 accumulator row from syslog_ingest_meta.
    Returns the stored {"last_submitted", "total"} dict, or None
    when the row is missing, unparsable, or psql fails. Never
    raises: a failed read degrades to first-sighting behaviour
    (the next tick recomputes from the old state — no loss, since
    the delta is measured against the last PERSISTED value)."""
    sql = ("SELECT value FROM syslog_ingest_meta "
           f"WHERE key = '{ACCUM_KEY}';")
    try:
        result = subprocess.run(
            ["psql", "-tAc", sql],
            capture_output=True, text=True, timeout=15, env=_psql_env())
        if result.returncode != 0:
            return None
        raw = (result.stdout or "").strip()
        if not raw:
            return None
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return None
        return parsed
    except Exception:
        return None


def upsert_heartbeat(stats: dict, version: str | None,
                     accum_state: dict | None = None) -> bool:
    """Upsert the heartbeat into syslog_ingest_meta via psql. The
    value column is JSON; the row is keyed 'receiver_heartbeat'.
    When accum_state is given (1.18.6), the accumulator row is
    written in the SAME psql call, so the heartbeat and the
    persisted delta state cannot drift apart: if the call fails,
    both stay at their previous values and the next tick
    recomputes the delta from the old persisted state (no loss,
    no double-count)."""
    import datetime
    heartbeat = {
        "alive": True,
        "listeners": host_listeners(),
        "received": stats["received"],
        "dropped": (stats["dropped_unknown_sender"]
                    + stats["dropped_disk_guard"]),
        "dropped_unknown_sender": stats["dropped_unknown_sender"],
        "dropped_disk_guard": stats["dropped_disk_guard"],
        "queue_depth": stats["queue_depth"],
        "rsyslog_version": version,
        "at": datetime.datetime.utcnow().isoformat(),
    }
    payload = json.dumps(heartbeat).replace("'", "''")
    sql = (
        "INSERT INTO syslog_ingest_meta (key, value) "
        f"VALUES ('receiver_heartbeat', '{payload}'::json) "
        "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;"
    )
    if accum_state is not None:
        accum_payload = json.dumps(accum_state).replace("'", "''")
        sql += (
            " INSERT INTO syslog_ingest_meta (key, value) "
            f"VALUES ('{ACCUM_KEY}', '{accum_payload}'::json) "
            "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;"
        )
    env = _psql_env()
    try:
        result = subprocess.run(
            ["psql", "-v", "ON_ERROR_STOP=1", "-c", sql],
            capture_output=True, text=True, timeout=15, env=env)
        if result.returncode != 0:
            print(f"watchdog: psql failed: {result.stderr.strip()[:300]}",
                  file=sys.stderr, flush=True)
            return False
        return True
    except Exception as e:
        print(f"watchdog: heartbeat upsert failed: {e}",
              file=sys.stderr, flush=True)
        return False


def main() -> None:
    version = rsyslog_version()
    print(f"watchdog: rsyslog version {version or 'unknown'}; "
          f"heartbeat every {HEARTBEAT_INTERVAL_SECONDS}s", flush=True)
    while True:
        try:
            stats = read_impstats()
            # 1.18.6: accumulate `submitted` across restarts so the
            # heartbeat `received` is monotonic instead of resetting
            # to 0 with every receiver restart.
            total, new_state = accumulate_received(
                stats["received"], read_accum_state())
            stats["received"] = total
            upsert_heartbeat(stats, version, accum_state=new_state)
        except Exception as e:  # never die on a bad tick
            print(f"watchdog: tick failed: {e}", file=sys.stderr, flush=True)
        time.sleep(HEARTBEAT_INTERVAL_SECONDS)


if __name__ == "__main__":
    main()
