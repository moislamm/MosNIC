#!/usr/bin/env bash
# MosNIC — syslog receiver config reload (run by the upgrader sidecar,
# or by hand). 1.18.0.
#
# The backend regenerates rsyslog.conf (+ the sender lookup table)
# into the shared config volume BEFORE calling POST /syslog/reload.
# This script only:
#   1. validates the new config with `rsyslogd -N1` inside the
#      mosnic-syslog container (a bad config must never reach the
#      running receiver);
#   2. restarts ONLY mosnic-syslog (never the backend, never nginx);
#   3. verifies the receiver is up and the config file it loaded is
#      the new one (config_version in the file matches the version the
#      backend wrote).
#
# On ANY failure after step 1: restore rsyslog.conf.prev + the
# sender_to_source.lkp.prev backup (the backend wrote both before
# regenerating), restart mosnic-syslog again, and report failed
# (the audit entry `syslog_config_reload_failed` is written by the
# backend's reload route when the upgrader reports failure — the
# script itself never touches the DB).
#
# 1.18.5: the verify step does NOT revert on a version change. A
# second source change regenerating the file while this script runs
# is a legitimate move forward, not a failure — the script
# re-validates the NEWEST file and restarts again (up to 3 rounds).
# It reverts only when the newest file FAILS validation. If the
# file keeps moving past 3 rounds it exits failed WITHOUT
# reverting, so it never restores a config older than the newest
# valid one (the 1.18.4 verify reverted on ANY change, which lost
# the second of two creates ~10 s apart).
#
# Usage:
#   ./scripts/syslog_reload.sh [--operation-id <id>]
#   MOSNIC_PROJECT_DIR — project dir (default: parent of scripts/)
#
# Safety:
#   * NEVER touches the DB schema or any service other than
#     mosnic-syslog: the only compose command is
#     `docker compose restart mosnic-syslog` (explicit service list —
#     never a bare `docker compose restart`, never the upgrader).
#     1.18.4: `docker compose up -d` does NOT restart an
#     already-running container whose definition is unchanged, so
#     the 1.18.3 reload "restart" was a no-op (CreatedAt never
#     moved) and the receiver never loaded the new config.
#   * The config file lives on the host-local named volume
#     nnic_syslog_config; the backend mounts it at /srv/syslog-config,
#     the receiver at /etc/rsyslog.d. The script reads the volume
#     through `docker run --rm -v nnic_syslog_config:/cfg ...` so it
#     never depends on the receiver container being up.
#   * Secrets are never echoed: the config contains the Postgres
#     password (mode 0600). The script greps only the
#     `config_version=` line and the file size — never the contents.
#
# Exit 0: receiver reloaded + verified. Exit 1: failed (RESULT line
# says whether the revert succeeded). Progress goes to stdout and,
# when OPERATION_LOG is set (upgrader), to
# snapshots/operations/<id>.log.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="${MOSNIC_PROJECT_DIR:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
cd "${PROJECT_DIR}"

PROJECT_OWNER="$(stat -c '%u:%g' "${PROJECT_DIR}" 2>/dev/null || echo "")"
fix_owner() { [[ -n "${PROJECT_OWNER}" ]] && chown "${PROJECT_OWNER}" "$@" 2>/dev/null || true; }

OPERATION_ID="manual-$(date -u +%Y%m%d-%H%M%S)"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --operation-id) OPERATION_ID="${2:-}"; shift 2 ;;
        --operation-id=*) OPERATION_ID="${1#--operation-id=}"; shift ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

log()  { local line="[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"; echo "${line}"; if [[ -n "${OPERATION_LOG:-}" ]]; then echo "${line}" >> "${OPERATION_LOG}"; fi; return 0; }
step() { log "STEP: $1"; FAILED_STEP="$1"; }
result() { log "RESULT: $1 $2"; }
FAILED_STEP=""

# The config version the backend wrote (first line of the file is
# "# config_version=N"). Read through a throwaway container so the
# script works even while the receiver is stopped.
# 1.18.5: digits only. The header line carries a trailing comment
# ("# config_version=15  # regenerated ..."), and the old
# `cut -d= -f2` returned "15  # regenerated ..." — the RESULT
# JSON then had an unquoted string where a number belongs and was
# invalid (the 1.18.4 failure). The sed keeps only the digits.
config_version() {
    docker run --rm -v nnic_syslog_config:/cfg:ro debian:bookworm-slim \
        sh -c 'grep "^# config_version=" /cfg/rsyslog.conf | head -1 | sed -n "s/^# config_version=\([0-9][0-9]*\).*/\1/p"' 2>/dev/null || echo ""
}

fail() {
    local msg="$1"
    log "ERROR: ${msg}"
    # Best-effort revert: restore the previous config AND the
    # previous lookup table and restart the receiver so it keeps
    # running on the last good config. 1.18.5: the lookup must be
    # restored together with the config — in 1.18.4 the revert
    # restored rsyslog.conf only, so the gate still passed for a
    # source whose ruleset was gone and its messages fell to the
    # trailing discard. Revert only when at least one .prev file
    # exists; otherwise report reverted:false.
    if docker run --rm -v nnic_syslog_config:/cfg debian:bookworm-slim \
        sh -c 'test -f /cfg/rsyslog.conf.prev || test -f /cfg/sender_to_source.lkp.prev' 2>/dev/null; then
        docker run --rm -v nnic_syslog_config:/cfg debian:bookworm-slim \
            sh -c 'for f in rsyslog.conf.prev sender_to_source.lkp.prev; do test -f /cfg/$f && { cp /cfg/$f /cfg/${f%.prev}; echo "restored $f"; }; done' 2>/dev/null || true
        log "restored previous config + lookup from .prev files"
        # 1.18.4: restart, don't up -d (see the Safety note above).
        docker compose restart mosnic-syslog >/dev/null 2>&1 || true
        sleep 5
        if docker ps --format '{{.Names}}' | grep -qx mosnic-syslog; then
            result failed "{\"operation_id\": \"${OPERATION_ID}\", \"error\": \"${msg}\", \"reverted\": true}"
            exit 1
        fi
    fi
    result failed "{\"operation_id\": \"${OPERATION_ID}\", \"error\": \"${msg}\", \"reverted\": false}"
    exit 1
}

step "validate_config"
NEW_VERSION="$(config_version)"
if [[ -z "${NEW_VERSION}" ]]; then
    fail "rsyslog.conf missing or has no config_version (was the backend's regenerate step skipped?)"
fi
log "new config_version=${NEW_VERSION}"
# rsyslogd -N1 inside the receiver image validates the config AND
# loads imudp/imtcp/ompgsql/gtls — a config that only parses is not
# enough. The volume is mounted read-only for the check.
# 1.18.3: `--entrypoint rsyslogd` is REQUIRED — the image's
# ENTRYPOINT is entrypoint.sh, which ignores its arguments and
# starts the receiver as a daemon. Without it the "validation"
# starts a second receiver (which never exits) instead of
# validating (proven live in the 1.18.2 verification).
if ! docker run --rm --entrypoint rsyslogd -v nnic_syslog_config:/etc/rsyslog.d:ro \
        mosnic-syslog:1.0 -N1 -f /etc/rsyslog.d/rsyslog.conf; then
    fail "rsyslogd -N1 rejected the new config"
fi
log "config validates (rsyslogd -N1)"

step "restart_receiver"
# 1.18.4: `docker compose restart` — `up -d` is a no-op on a
# running container and the receiver never loaded the new config
# (proven live in the 1.18.3 verification: CreatedAt never moved).
# 1.18.5 (review hardening): `set -e` would exit the script
# immediately on a restart failure — before fail() runs, so no
# .prev revert and no RESULT line. Guard the restart so a failure
# goes through fail() instead.
docker compose restart mosnic-syslog || fail "restart of mosnic-syslog failed"
sleep 5
if ! docker ps --format '{{.Names}}' | grep -qx mosnic-syslog; then
    fail "mosnic-syslog is not running after restart"
fi

step "verify_loaded_config"
# The receiver writes its config_version into the heartbeat meta row
# via the watchdog; the cheap check here is that the container is
# up and its rsyslogd process is alive. A second check: the config
# file on the volume still carries the new version (the restart
# must not have overwritten it).
#
# 1.18.5: a version CHANGE here is a legitimate move forward, not
# a failure — a second source change regenerating the file while
# this script runs (the 1.18.4 race). Re-validate the NEWEST file
# and restart again so the receiver loads it (up to 3 rounds).
# Revert only when the newest file FAILS validation. If the file
# keeps moving past 3 rounds, exit failed WITHOUT reverting — the
# newest valid config is on disk and reverting would restore an
# older one and lose the later change.
sleep 5
ROUND=1
while true; do
    LOADED_VERSION="$(config_version)"
    if [[ -z "${LOADED_VERSION}" ]]; then
        fail "rsyslog.conf missing or has no config_version after restart"
    fi
    if [[ "${LOADED_VERSION}" == "${NEW_VERSION}" ]]; then
        break
    fi
    log "config_version moved forward (${NEW_VERSION} -> ${LOADED_VERSION}); loading the newest config"
    # 1.18.5 (review hardening): ROUND starts at 1 and is
    # incremented AFTER each re-validation restart, so the bound
    # is -ge 4 for 3 rounds (a -ge 3 bound allowed only 2).
    if [[ "${ROUND}" -ge 4 ]]; then
        result failed "{\"operation_id\": \"${OPERATION_ID}\", \"error\": \"config_version kept moving after 3 reload rounds (last ${LOADED_VERSION}); not reverting — the newest valid config is on disk\", \"reverted\": false}"
        exit 1
    fi
    NEW_VERSION="${LOADED_VERSION}"
    ROUND=$((ROUND + 1))
    if ! docker run --rm --entrypoint rsyslogd -v nnic_syslog_config:/etc/rsyslog.d:ro \
            mosnic-syslog:1.0 -N1 -f /etc/rsyslog.d/rsyslog.conf; then
        fail "rsyslogd -N1 rejected the newest config (version ${NEW_VERSION})"
    fi
    log "newest config validates (rsyslogd -N1); restarting receiver (round ${ROUND})"
    # 1.18.5 (review hardening): guard the restart — an unguarded
    # failure under `set -e` exits before fail() runs (no revert,
    # no RESULT line).
    docker compose restart mosnic-syslog || fail "restart of mosnic-syslog failed (round ${ROUND})"
    sleep 5
    if ! docker ps --format '{{.Names}}' | grep -qx mosnic-syslog; then
        fail "mosnic-syslog is not running after restart (round ${ROUND})"
    fi
done
if ! docker exec mosnic-syslog sh -c 'test "$(cat /proc/1/comm)" = "rsyslogd"'; then
    fail "rsyslogd is not running inside mosnic-syslog"
fi
# 1.18.4: the liveness check reads /proc/1/comm — the old check
# used a process lookup that is not installed in the receiver
# image (exit 127, misread as "not running", so every 1.18.3 reload
# reverted the config). PID 1 in the receiver container IS rsyslogd
# (the entrypoint starts it in the foreground).
log "receiver up, config_version=${LOADED_VERSION} loaded"

result succeeded "{\"operation_id\": \"${OPERATION_ID}\", \"config_version\": ${NEW_VERSION}}"
