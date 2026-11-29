#!/usr/bin/env bash
# MosNIC — Metasploit image update script (run by the upgrader sidecar,
# or by hand). UPGRADER_CONTRACT.md section 12.
#
# Flow:
#   check_running_scans -> disk_guard -> snapshot -> record_current
#   -> update_pin -> pull -> recreate_metasploit -> verify_msfrpc
# On ANY failure after the pin change: revert the pin in .env, pull +
# recreate metasploit from the local cache, re-verify msfrpc, and
# report failed (or failed-rollback when even the revert fails, with
# the snapshot id as the restore path).
#
# Usage:
#   ./scripts/msf_update.sh --target-tag <x.y.z> [--operation-id <id>]
#       [--dry-run]
#   MOSNIC_PROJECT_DIR — project dir (default: parent of scripts/)
#
# Safety:
#   * NEVER touches the DB schema or any service other than
#     metasploit: the only compose command is
#     `docker compose up -d metasploit` (explicit service list —
#     never a bare `docker compose up -d`, never the upgrader).
#   * Refuses (clean failure, no changes) while any scan is
#     PENDING/RUNNING — read-only DB check, same as upgrade.sh.
#     The upgrader operation lock is enforced by the upgrader
#     itself (POST /msf-update 409s while another operation runs),
#     so by the time this script runs no other operation holds it.
#   * The pin lives in the live .env as MSF_IMAGE_TAG (bundle
#     extract never overwrites .env, so the pin survives upgrades).
#     The previous value is recorded in the operation log (never
#     secret values) and restored on rollback.
#
# Exit 0: msf updated + verified. Exit 1: failed (RESULT line says
# whether the revert succeeded). Progress goes to stdout and, when
# OPERATION_LOG is set (upgrader), to snapshots/operations/<id>.log.
# Secrets are never echoed: RPC credentials are passed only via the
# environment to the python verifier, never on a command line.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="${MOSNIC_PROJECT_DIR:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
cd "${PROJECT_DIR}"

# Ownership (found live 2026-11-28): this script runs as root (via the
# upgrader sidecar), but every file it writes into the project tree must
# stay owned by the project directory's owner (the project owner).
# Root-owned .env (640) makes `docker compose` as the project owner fail with
# "permission denied".
PROJECT_OWNER="$(stat -c '%u:%g' "${PROJECT_DIR}" 2>/dev/null || echo "")"
fix_owner() { [[ -n "${PROJECT_OWNER}" ]] && chown "${PROJECT_OWNER}" "$@" 2>/dev/null || true; }

TARGET_TAG=""
OPERATION_ID="manual-$(date -u +%Y%m%d-%H%M%S)"
DRY_RUN=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target-tag) TARGET_TAG="${2:-}"; shift 2 ;;
        --target-tag=*) TARGET_TAG="${1#--target-tag=}"; shift ;;
        --operation-id) OPERATION_ID="${2:-}"; shift 2 ;;
        --operation-id=*) OPERATION_ID="${1#--operation-id=}"; shift ;;
        --dry-run) DRY_RUN=true; shift ;;
        *) echo "ERROR: unknown argument: $1" >&2; exit 1 ;;
    esac
done
[[ -n "${TARGET_TAG}" ]] || { echo "ERROR: --target-tag is required" >&2; exit 1; }
if ! [[ "${TARGET_TAG}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "ERROR: bad target tag (want x.y.z): ${TARGET_TAG}" >&2; exit 1
fi

SNAPSHOTS_DIR="${PROJECT_DIR}/snapshots"
DISK_MIN_FREE_KB=3145728   # 3 GiB — the pulled image is ~847 MB
                            # compressed, ~2.5 GB unpacked, and the old
                            # image stays until pruned.
OPERATION_LOG="${OPERATION_LOG:-}"
ROLLBACK_SNAPSHOT=""       # set once a snapshot exists
PREVIOUS_TAG=""            # MSF_IMAGE_TAG before this run
PREVIOUS_IMAGE=""          # docker inspect of the running container
PIN_CHANGED=false
FAILED_STEP=""

log()  { local line="[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"; echo "${line}"; if [[ -n "${OPERATION_LOG}" ]]; then echo "${line}" >> "${OPERATION_LOG}"; fi; return 0; }
step() { log "STEP: $1"; FAILED_STEP="$1"; }
result() { log "RESULT: $1 $2"; }

# --- .env pin edit (mirrors backend/app/services/vuln_updates.py::
# update_env_msf_tag — same replace-or-append rule, tested there) ----
set_env_tag() {  # set_env_tag <file> <tag>
    python3 - "$1" "$2" <<'PYEOF'
import re, sys
path, tag = sys.argv[1], sys.argv[2]
text = open(path).read() if __import__("os").path.exists(path) else ""
new, n = re.subn(r"(?m)^MSF_IMAGE_TAG=.*$", f"MSF_IMAGE_TAG={tag}", text, count=1)
if n == 0:
    if new and not new.endswith("\n"):
        new += "\n"
    new += f"MSF_IMAGE_TAG={tag}\n"
open(path, "w").write(new)
PYEOF
}

current_env_tag() {  # prints the MSF_IMAGE_TAG value in .env, or ""
    grep -E '^MSF_IMAGE_TAG=' .env 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '[:space:]' || true
}

# --- msfrpc verification (login + core.version) -----------------------
# stdlib-only scanner client, run from the project tree the upgrader
# mounts at /project. Prints the framework version on stdout; exits
# non-zero when msfrpc does not answer. Credentials come from the
# environment (sourced from .env below) — never on a command line,
# never logged.
msf_version() {
    PYTHONPATH="${PROJECT_DIR}" python3 - <<'PYEOF'
import os, sys
from scanner.metasploit_rpc import MsfRpcClient
url = os.environ.get("METASPLOIT_RPC_URL", "http://metasploit:55553")
client = MsfRpcClient(url, os.environ.get("METASPLOIT_RPC_USER", "msf"),
                      os.environ.get("METASPLOIT_RPC_PASSWORD", ""), timeout=30)
ver = (client._call("core.version") or {}).get("version")
if not ver:
    sys.exit("msfrpc answered but core.version returned no version")
print(str(ver).strip())
PYEOF
}

verify_msf_version() {  # verify_msf_version <expected-tag>
    local got got_base
    got="$(msf_version)" || return 1
    # msfrpc reports the framework as e.g. 6.5.13-dev for the
    # 6.5.13 image — compare the numeric base version, not the
    # raw string (exact equality would fail every verify and
    # send a good update into the revert path).
    got_base="${got%%-*}"
    [[ "${got_base}" == "$1" ]] || {
        log "    msfrpc reports framework version ${got}, expected ${1}"
        return 1
    }
    log "    msfrpc login + core.version OK: ${got}"
    return 0
}

# --- failure path: revert the pin + recreate, then report -------------
fail() {  # fail <message>
    local msg
    msg="$(echo "$1" | tr '\n' ' ' | sed 's/  */ /g' | head -c 500)"
    log "ERROR in step '${FAILED_STEP}': ${msg}"
    if [[ "${PIN_CHANGED}" == true ]]; then
        log "==> Reverting MSF_IMAGE_TAG to ${PREVIOUS_TAG} and recreating metasploit..."
        local revert_ok=true
        set_env_tag .env "${PREVIOUS_TAG}" || revert_ok=false
        fix_owner .env || true
        if [[ "${revert_ok}" == true ]]; then
            docker compose pull metasploit >/dev/null 2>&1 || revert_ok=false
            docker compose up -d metasploit >/dev/null 2>&1 || revert_ok=false
            if [[ "${revert_ok}" == true ]]; then
                verify_msf_version "${PREVIOUS_TAG}" || revert_ok=false
            fi
        fi
        if [[ "${revert_ok}" == true ]]; then
            result "failed" "{\"target_tag\": \"${TARGET_TAG}\", \"previous_tag\": \"${PREVIOUS_TAG}\", \"snapshot_id\": \"${ROLLBACK_SNAPSHOT}\", \"error\": \"${msg}\", \"failed_step\": \"${FAILED_STEP}\", \"reverted\": true}"
        else
            result "failed-rollback" "{\"target_tag\": \"${TARGET_TAG}\", \"previous_tag\": \"${PREVIOUS_TAG}\", \"snapshot_id\": \"${ROLLBACK_SNAPSHOT}\", \"error\": \"msf update failed (${msg}) AND reverting to ${PREVIOUS_TAG} failed — restore from snapshot ${ROLLBACK_SNAPSHOT} (scripts/restore.sh)\", \"failed_step\": \"${FAILED_STEP}\"}"
        fi
    else
        result "failed" "{\"target_tag\": \"${TARGET_TAG}\", \"snapshot_id\": \"${ROLLBACK_SNAPSHOT}\", \"error\": \"${msg}\", \"failed_step\": \"${FAILED_STEP}\", \"reverted\": false}"
    fi
    if [[ -f "${SNAPSHOTS_DIR}/.protected" && -n "${ROLLBACK_SNAPSHOT}" ]]; then
        grep -vx "${ROLLBACK_SNAPSHOT}" "${SNAPSHOTS_DIR}/.protected" > "${SNAPSHOTS_DIR}/.protected.tmp" || true
        mv "${SNAPSHOTS_DIR}/.protected.tmp" "${SNAPSHOTS_DIR}/.protected"
    fi
    [[ -n "${OPERATION_LOG}" ]] && fix_owner "${OPERATION_LOG}"
    exit 1
}

running_scan_count_db() {
    # Read-only, same as upgrade.sh (uppercase enum literals).
    # shellcheck disable=SC1091
    set -a; [[ -f .env ]] && source .env; set +a
    docker compose exec -T postgres psql -U "${POSTGRES_USER:-nnic}" -d "${POSTGRES_DB:-nnic}" \
        -tA -c "SELECT count(*) FROM scans WHERE status IN ('PENDING','RUNNING');" 2>/dev/null | tr -d '[:space:]' || echo "?"
}

# --- dry run: print the steps, execute nothing ---------------------------
if [[ "${DRY_RUN}" == true ]]; then
    log "DRY-RUN msf update to ${TARGET_TAG} (operation ${OPERATION_ID}) — no docker command will run"
    for s in check_running_scans disk_guard snapshot record_current update_pin pull recreate_metasploit verify_msfrpc; do
        log "STEP: ${s}"
    done
    log "On any failure after the pin change: revert MSF_IMAGE_TAG and recreate metasploit from the local cache"
    result "succeeded" "{\"dry_run\": true, \"target_tag\": \"${TARGET_TAG}\"}"
    exit 0
fi

log "==> Metasploit image update to ${TARGET_TAG} (operation ${OPERATION_ID})"

# 1. Refuse while a scan is running -----------------------------------------
step "check_running_scans"
COUNT="$(running_scan_count_db)"
if [[ "${COUNT}" == "?" ]]; then
    fail "cannot reach Postgres to check for running scans — refusing to update blind"
elif [[ "${COUNT}" != "0" ]]; then
    fail "${COUNT} scan(s) still pending/running — refusing to recreate the metasploit container mid-scan"
else
    log "    no scans pending/running (read-only DB check) — proceeding"
fi

# 2. Disk guard ---------------------------------------------------------------
step "disk_guard"
FREE_KB="$(df -P -k "${SNAPSHOTS_DIR}" 2>/dev/null | tail -n1 | awk '{print $4}' || true)"
if ! [[ "${FREE_KB}" =~ ^[0-9]+$ ]]; then
    # snapshots/ may not exist yet on a fresh tree — fall back to the
    # project dir itself rather than refusing on a missing path.
    FREE_KB="$(df -P -k "${PROJECT_DIR}" | tail -n1 | awk '{print $4}')"
fi
if ! [[ "${FREE_KB}" =~ ^[0-9]+$ ]]; then
    fail "could not read free disk space (df returned '${FREE_KB}')"
fi
log "    free disk: ${FREE_KB} KiB (minimum ${DISK_MIN_FREE_KB} KiB = 3 GiB)"
if [[ "${FREE_KB}" -lt "${DISK_MIN_FREE_KB}" ]]; then
    fail "free disk ${FREE_KB} KiB is below the 3 GiB minimum for an image pull — free space first"
fi

# 3. Snapshot (restore path if everything else fails) -------------------------
step "snapshot"
snap_out="$("${SCRIPT_DIR}/snapshot.sh" 2>&1)" || fail "snapshot.sh failed: ${snap_out}"
ROLLBACK_SNAPSHOT="$(echo "${snap_out}" | grep '^SNAPSHOT_ID=' | cut -d= -f2)"
[[ -n "${ROLLBACK_SNAPSHOT}" ]] || fail "snapshot.sh printed no SNAPSHOT_ID"
mkdir -p "${SNAPSHOTS_DIR}"
echo "${ROLLBACK_SNAPSHOT}" >> "${SNAPSHOTS_DIR}/.protected"
log "    snapshot ${ROLLBACK_SNAPSHOT}"

# 4. Record the currently running image ---------------------------------------
step "record_current"
PREVIOUS_TAG="$(current_env_tag)"
[[ -n "${PREVIOUS_TAG}" ]] || PREVIOUS_TAG="6.5.13"
PREVIOUS_IMAGE="$(docker inspect mosnic-metasploit --format '{{.Config.Image}} {{.Image}}' 2>/dev/null || echo "unknown")"
log "    running: tag ${PREVIOUS_TAG}, image ${PREVIOUS_IMAGE}"
# NOTE: a target equal to the running tag is ALLOWED (unlike
# upgrade.sh's same-version refusal): re-pulling + recreating the
# same image is the documented way to prove the operation mechanics
# on first deploy (deploy plan: same-tag recreate run + msfrpc
# verification + one quick scan). The automatic path never takes
# this branch — maybe_update_msf_image only calls the upgrader
# when a NEWER tag exists.
# Credentials for the msfrpc verifier (sourced once, never echoed).
# shellcheck disable=SC1091
set -a; [[ -f .env ]] && source .env; set +a

# 5. Update the pin in .env ----------------------------------------------------
step "update_pin"
set_env_tag .env "${TARGET_TAG}" || fail "could not update MSF_IMAGE_TAG in .env"
fix_owner .env
PIN_CHANGED=true
log "    MSF_IMAGE_TAG: ${PREVIOUS_TAG} -> ${TARGET_TAG} (previous value kept in the operation log for revert)"

# 6. Pull the new image ---------------------------------------------------------
step "pull"
docker compose pull metasploit || fail "docker compose pull metasploit failed"

# 7. Recreate ONLY the metasploit service ---------------------------------------
step "recreate_metasploit"
docker compose up -d metasploit || fail "docker compose up -d metasploit failed"

# 8. Verify msfrpc answers with the new version ----------------------------------
step "verify_msfrpc"
VERIFIED=false
for _ in $(seq 1 30); do
    if verify_msf_version "${TARGET_TAG}" 2>/dev/null; then
        VERIFIED=true
        break
    fi
    sleep 10
done
[[ "${VERIFIED}" == true ]] || fail "msfrpc did not report version ${TARGET_TAG} within ~5 minutes of the recreate"

if [[ -f "${SNAPSHOTS_DIR}/.protected" ]]; then
    grep -vx "${ROLLBACK_SNAPSHOT}" "${SNAPSHOTS_DIR}/.protected" > "${SNAPSHOTS_DIR}/.protected.tmp" || true
    mv "${SNAPSHOTS_DIR}/.protected.tmp" "${SNAPSHOTS_DIR}/.protected"
fi
result "succeeded" "{\"target_tag\": \"${TARGET_TAG}\", \"previous_tag\": \"${PREVIOUS_TAG}\", \"previous_image\": \"${PREVIOUS_IMAGE}\", \"snapshot_id\": \"${ROLLBACK_SNAPSHOT}\"}"
log "==> Metasploit image update to ${TARGET_TAG} complete (snapshot ${ROLLBACK_SNAPSHOT})"
[[ -n "${OPERATION_LOG}" ]] && fix_owner "${OPERATION_LOG}"
