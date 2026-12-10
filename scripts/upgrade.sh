#!/usr/bin/env bash
# MosNIC — upgrade script (run by the upgrader sidecar, or by hand)
#
# Flow (UPGRADER_CONTRACT.md section 3):
#   snapshot -> disk guard -> cancel scans -> extract bundle ->
#   rebuild ALL Python images -> alembic upgrade head -> restart
#   nginx -> health checks. On ANY failure after the snapshot:
#   AUTOMATIC rollback (scripts/rollback.sh) against the pre-upgrade
#   snapshot, then report auto_rolled_back.
#
# Usage:
#   ./scripts/upgrade.sh --bundle <release.tar.gz> --target-version <v>
#       [--snapshot-id <id>] [--operation-id <id>] [--dry-run]
#   MOSNIC_TOKEN=<jwt>  — forwarded to the backend scan-cancel API
#                       (superadmin token; same token the upgrader
#                       authenticated with). If unset / backend
#                       unreachable, running scans are checked
#                       READ-ONLY in Postgres and the upgrade REFUSES
#                       while any scan is pending/running.
#   MOSNIC_BACKEND_URL — backend base URL (default: http://backend:8000
#                       inside the Docker network, else
#                       http://127.0.0.1:${BACKEND_PORT:-8001} on the host)
#
# Exit 0: upgrade succeeded. Exit 1: failed (RESULT line says whether
# an automatic rollback happened). Progress goes to stdout and, when
# OPERATION_LOG is set (upgrader), to snapshots/operations/<id>.log.
# Secrets are never echoed: the token is passed only in a curl header.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="${MOSNIC_PROJECT_DIR:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
cd "${PROJECT_DIR}"

# Ownership (found live 2026-11-28): this script runs as root (via the
# upgrader sidecar), but every file it writes into the project tree must
# stay owned by the project directory's owner (mosnic on the server).
# Root-owned .env (640) makes `docker compose` as mosnic fail with
# "permission denied" — exactly what the 05:02 auto-rollback did when
# restore_tree copied root-owned files back into the tree.
# fix_owner chowns to the project owner when it can be determined;
# failures are swallowed (when run as mosnic the files are already
# mosnic-owned, so the chown is a no-op).
PROJECT_OWNER="$(stat -c '%u:%g' "${PROJECT_DIR}" 2>/dev/null || echo "")"
fix_owner() { [[ -n "${PROJECT_OWNER}" ]] && chown "${PROJECT_OWNER}" "$@" 2>/dev/null || true; }

BUNDLE=""
TARGET_VERSION=""
SNAPSHOT_ID=""
OPERATION_ID="manual-$(date -u +%Y%m%d-%H%M%S)"
DRY_RUN=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --bundle) BUNDLE="${2:-}"; shift 2 ;;
        --bundle=*) BUNDLE="${1#--bundle=}"; shift ;;
        --target-version) TARGET_VERSION="${2:-}"; shift 2 ;;
        --target-version=*) TARGET_VERSION="${1#--target-version=}"; shift ;;
        --snapshot-id) SNAPSHOT_ID="${2:-}"; shift 2 ;;
        --snapshot-id=*) SNAPSHOT_ID="${1#--snapshot-id=}"; shift ;;
        --operation-id) OPERATION_ID="${2:-}"; shift 2 ;;
        --operation-id=*) OPERATION_ID="${1#--operation-id=}"; shift ;;
        --dry-run) DRY_RUN=true; shift ;;
        *) echo "ERROR: unknown argument: $1" >&2; exit 1 ;;
    esac
done
[[ -n "${BUNDLE}" ]] || { echo "ERROR: --bundle is required" >&2; exit 1; }
[[ -n "${TARGET_VERSION}" ]] || { echo "ERROR: --target-version is required" >&2; exit 1; }

SNAPSHOTS_DIR="${PROJECT_DIR}/snapshots"
DISK_MIN_FREE_KB=1048576   # 1 GiB — refuse the upgrade below this
OPERATION_LOG="${OPERATION_LOG:-}"
ROLLBACK_SNAPSHOT=""       # set once a snapshot exists: auto-rollback target
FAILED_STEP=""

log()  { local line="[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"; echo "${line}"; if [[ -n "${OPERATION_LOG}" ]]; then echo "${line}" >> "${OPERATION_LOG}"; fi; return 0; }
step() { log "STEP: $1"; FAILED_STEP="$1"; }
result() { log "RESULT: $1 $2"; }

# --- failure path: automatic rollback, then report -----------------------
fail() {  # fail <message>
    # Sanitise: the message goes into a single-line JSON RESULT line,
    # so newlines (e.g. captured multi-line script output) are folded
    # to spaces and the message is capped — otherwise the RESULT line
    # breaks across lines and ops.py cannot parse it.
    local msg
    msg="$(echo "$1" | tr '\n' ' ' | sed 's/  */ /g' | head -c 500)"
    log "ERROR in step '${FAILED_STEP}': ${msg}"
    if [[ -n "${ROLLBACK_SNAPSHOT}" && "${FAILED_STEP}" != "disk_guard" && "${FAILED_STEP}" != "cancel_scans" ]]; then
        log "==> Automatic rollback to ${ROLLBACK_SNAPSHOT}..."
        # rollback.sh inherits OPERATION_LOG, so its lines land in the
        # same operation log; this function prints the final RESULT
        # line afterwards, so the last RESULT in the log is ours.
        if "${SCRIPT_DIR}/rollback.sh" --snapshot-id "${ROLLBACK_SNAPSHOT}" \
                --operation-id "${OPERATION_ID}-rollback"; then
            result "auto_rolled_back" "{\"snapshot_id\": \"${ROLLBACK_SNAPSHOT}\", \"error\": \"${msg}\", \"failed_step\": \"${FAILED_STEP}\"}"
        else
            result "failed-rollback" "{\"snapshot_id\": \"${ROLLBACK_SNAPSHOT}\", \"error\": \"upgrade failed (${msg}) AND automatic rollback failed — human intervention required\", \"failed_step\": \"${FAILED_STEP}\"}"
        fi
    else
        result "failed" "{\"error\": \"${msg}\", \"failed_step\": \"${FAILED_STEP}\", \"auto_rolled_back\": false}"
    fi
    # Remove only OUR id from .protected (another operation's id, if
    # any, must stay protected).
    if [[ -f "${SNAPSHOTS_DIR}/.protected" ]]; then
        grep -vx "${ROLLBACK_SNAPSHOT}" "${SNAPSHOTS_DIR}/.protected" > "${SNAPSHOTS_DIR}/.protected.tmp" || true
        mv "${SNAPSHOTS_DIR}/.protected.tmp" "${SNAPSHOTS_DIR}/.protected"
    fi
    [[ -n "${OPERATION_LOG}" ]] && fix_owner "${OPERATION_LOG}"
    exit 1
}

backend_url() {
    if [[ -n "${MOSNIC_BACKEND_URL:-}" ]]; then echo "${MOSNIC_BACKEND_URL}"; return; fi
    if getent hosts backend >/dev/null 2>&1; then echo "http://backend:8000"; else echo "http://127.0.0.1:${BACKEND_PORT:-8001}"; fi
}

backend_healthy() {
    curl -fsS -m 10 "$(backend_url)/health" >/dev/null 2>&1
}

running_scan_count_db() {
    # Read-only. Returns the count, or "?" if Postgres is unreachable.
    # NOTE (deploy fix 2026-11-28): the enum values are UPPERCASE
    # (PENDING/RUNNING) — lowercase literals made psql error out
    # ("invalid input value for enum scanstatus"), the count came back
    # empty, and every upgrade then refused at cancel_scans even with
    # zero scans running.
    # shellcheck disable=SC1091
    set -a; [[ -f .env ]] && source .env; set +a
    docker compose exec -T postgres psql -U "${POSTGRES_USER:-nnic}" -d "${POSTGRES_DB:-nnic}" \
        -tA -c "SELECT count(*) FROM scans WHERE status IN ('PENDING','RUNNING');" 2>/dev/null | tr -d '[:space:]' || echo "?"
}

# --- dry run: print the steps, execute nothing ---------------------------
if [[ "${DRY_RUN}" == true ]]; then
    log "DRY-RUN upgrade to ${TARGET_VERSION} (bundle ${BUNDLE}) — no docker command will run"
    for s in snapshot disk_guard cancel_scans extract_bundle rebuild migrate restart_nginx health_checks; do
        log "STEP: ${s}"
    done
    log "On any failure after the snapshot: automatic rollback to the pre-upgrade snapshot"
    result "succeeded" "{\"dry_run\": true, \"target_version\": \"${TARGET_VERSION}\"}"
    exit 0
fi

log "==> Upgrade to ${TARGET_VERSION} (operation ${OPERATION_ID})"

# 1. Snapshot ---------------------------------------------------------------
step "snapshot"
if [[ -n "${SNAPSHOT_ID}" ]]; then
    if [[ -f "${SNAPSHOTS_DIR}/${SNAPSHOT_ID}.tar.gz" ]]; then
        log "    reusing supplied snapshot ${SNAPSHOT_ID} (verified by the upgrader before queueing)"
        ROLLBACK_SNAPSHOT="${SNAPSHOT_ID}"
    else
        fail "supplied snapshot_id ${SNAPSHOT_ID} not found"
    fi
else
    snap_out="$("${SCRIPT_DIR}/snapshot.sh" 2>&1)" || fail "snapshot.sh failed: ${snap_out}"
    SNAPSHOT_ID="$(echo "${snap_out}" | grep '^SNAPSHOT_ID=' | cut -d= -f2)"
    [[ -n "${SNAPSHOT_ID}" ]] || fail "snapshot.sh printed no SNAPSHOT_ID"
    ROLLBACK_SNAPSHOT="${SNAPSHOT_ID}"
    log "    snapshot ${SNAPSHOT_ID}"
fi
# Protect the rollback target from retention pruning for the whole upgrade.
mkdir -p "${SNAPSHOTS_DIR}"
echo "${ROLLBACK_SNAPSHOT}" >> "${SNAPSHOTS_DIR}/.protected"

# 2. Disk guard ---------------------------------------------------------------
step "disk_guard"
# Portable df (deploy fix 2026-11-28): `df -k --output=avail` is
# GNU-only — the upgrader runs on Alpine/busybox, where df rejects
# --output, the substitution came back empty, and `set -e` killed
# the script mid-step with no RESULT line (first live upgrade died
# here with 4.7 GiB free). Plain `df -k` is not enough either:
# busybox wraps the long device name onto its own line, so `tail
# -n1 | awk '{print $4}'` reads the Use% column ("69%") instead of
# Available. `df -P -k` (POSIX, one line per filesystem) puts
# Available in $4 on both busybox and GNU df.
FREE_KB="$(df -P -k "${SNAPSHOTS_DIR}" | tail -n1 | awk '{print $4}')"
if ! [[ "${FREE_KB}" =~ ^[0-9]+$ ]]; then
    fail "could not read free disk space for ${SNAPSHOTS_DIR} (df returned '${FREE_KB}')"
fi
log "    free disk on snapshots volume: ${FREE_KB} KiB (minimum ${DISK_MIN_FREE_KB} KiB = 1 GiB)"
if [[ "${FREE_KB}" -lt "${DISK_MIN_FREE_KB}" ]]; then
    # Nothing has changed yet (snapshot is additive) — clean failure, no rollback.
    ROLLBACK_SNAPSHOT=""
    fail "free disk ${FREE_KB} KiB is below the 1 GiB minimum — free space or prune snapshots first"
fi

# 3. Cancel / pause running scans ----------------------------------------------
step "cancel_scans"
CANCELLED_VIA=""
if [[ -n "${MOSNIC_TOKEN:-}" ]] && curl -fsS -m 10 -H "Authorization: Bearer ${MOSNIC_TOKEN}" \
        "$(backend_url)/api/v1/scans?status=running&limit=100" -o /tmp/mosnic-upgrade-scans.json 2>/dev/null; then
    # Backend reachable: cancel every pending/running scan via its own API.
    for st in running pending; do
        curl -fsS -m 10 -H "Authorization: Bearer ${MOSNIC_TOKEN}" \
            "$(backend_url)/api/v1/scans?status=${st}&limit=100" -o /tmp/mosnic-upgrade-scans.json 2>/dev/null || continue
        ids="$(python3 -c "import json; print(' '.join(str(s.get('id','')) for s in json.load(open('/tmp/mosnic-upgrade-scans.json'))))" 2>/dev/null || true)"
        for sid in ${ids}; do
            [[ -z "${sid}" ]] && continue
            if curl -fsS -m 10 -X POST -H "Authorization: Bearer ${MOSNIC_TOKEN}" \
                    "$(backend_url)/api/v1/scans/${sid}/cancel" >/dev/null 2>&1; then
                log "    cancelled scan ${sid} via backend API"
            else
                log "    WARNING: could not cancel scan ${sid} via API" >&2
            fi
        done
    done
    rm -f /tmp/mosnic-upgrade-scans.json
    CANCELLED_VIA="backend-api"
else
    # Backend unreachable: read-only DB check. Refuse if scans are running.
    # The upgrader NEVER writes to the DB directly (no UPDATE scans ...).
    log "    WARNING: backend unreachable or no token — checking scans read-only in Postgres"
    COUNT="$(running_scan_count_db)"
    if [[ "${COUNT}" == "?" ]]; then
        ROLLBACK_SNAPSHOT=""
        fail "cannot reach backend or Postgres to check for running scans — refusing to upgrade blind"
    elif [[ "${COUNT}" != "0" ]]; then
        ROLLBACK_SNAPSHOT=""
        fail "${COUNT} scan(s) still pending/running and the backend is unreachable, so they cannot be cancelled safely — cancel them first and retry"
    else
        log "    no scans pending/running (read-only DB check) — proceeding"
        CANCELLED_VIA="db-readonly-check-none-running"
    fi
fi
log "    scans handled via: ${CANCELLED_VIA:-unknown}"

# 4. Extract the release bundle -------------------------------------------------
step "extract_bundle"
[[ -f "${BUNDLE}" ]] || fail "bundle not found: ${BUNDLE}"
if ! tar tzf "${BUNDLE}" >/dev/null 2>&1; then fail "bundle is not a valid tar.gz: ${BUNDLE}"; fi
BUNDLE_DIR="$(mktemp -d)"
trap 'rm -rf "${BUNDLE_DIR}"' EXIT
tar xzf "${BUNDLE}" -C "${BUNDLE_DIR}"
[[ -f "${BUNDLE_DIR}/VERSION" && -f "${BUNDLE_DIR}/manifest.json" ]] \
    || fail "bundle is missing VERSION and/or manifest.json"
BUNDLE_VERSION="$(grep -vE '^\s*#' "${BUNDLE_DIR}/VERSION" | grep -vE '^\s*$' | head -n1 | tr -d '[:space:]' || true)"
ALEMBIC_HEAD="$(python3 -c "import json; print(json.load(open('${BUNDLE_DIR}/manifest.json')).get('alembic_head',''))" 2>/dev/null || true)"
log "    bundle version ${BUNDLE_VERSION} (target ${TARGET_VERSION}), alembic_head ${ALEMBIC_HEAD:-unknown}"
# Same-version refusal (VERSION-file rule, workstream 1): upgrading
# to the version already running is a no-op that would still
# rebuild, migrate and risk the stack — refuse it outright. The
# release process bumps VERSION for every release; `update.sh
# --target-version X` builds an X bundle. (If the coordinator
# disagrees with this rule, delete this block — it is the only place
# the refusal lives.)
if [[ -f VERSION ]]; then
    RUNNING_VERSION="$(grep -vE '^\s*#' VERSION | grep -vE '^\s*$' | head -n1 | tr -d '[:space:]' || true)"
    if [[ -n "${RUNNING_VERSION}" && "${BUNDLE_VERSION}" == "${RUNNING_VERSION}" ]]; then
        fail "bundle version ${BUNDLE_VERSION} equals the running version ${RUNNING_VERSION} — refusing a no-op upgrade (bump VERSION for a real release, or pass --target-version)"
    fi
fi
# Keep the previous tree's config outside the extracted tree first.
PREV_TREE="${SNAPSHOTS_DIR}/previous-tree-${OPERATION_ID}"
mkdir -p "${PREV_TREE}"
cp docker-compose.yml "${PREV_TREE}/docker-compose.yml" || fail "could not back up docker-compose.yml"
cp .env "${PREV_TREE}/.env" 2>/dev/null || true
cp -r nginx "${PREV_TREE}/nginx" 2>/dev/null || true
log "    previous tree config saved to ${PREV_TREE}"
# Extract over the project tree. Never overwrite the live .env (secrets),
# snapshots/, backups/ or releases/.
tar xzf "${BUNDLE}" -C "${PROJECT_DIR}" \
    --exclude='.env' --exclude='./.env' \
    --exclude='snapshots' --exclude='./snapshots' \
    --exclude='backups' --exclude='./backups' \
    --exclude='releases' --exclude='./releases' \
    || fail "failed to extract bundle over the project tree"
# Ownership (found live 2026-11-28): the bundle is extracted as root
# (upgrader), so extracted files would land root-owned and `docker
# compose` as mosnic would fail on the project files. Chown the whole
# tree back to the project owner — snapshots/, backups/ and releases/
# are mosnic-owned too, so nothing is exempted.
fix_owner -R "${PROJECT_DIR}"

# 5. Rebuild ALL Python images ---------------------------------------------------
step "rebuild"
# The PDF lesson: code under backend/ is baked into backend, worker,
# scanner AND scheduler images — rebuilding only the backend leaves
# stale code live. The frontend is rebuilt too (its code changes
# ship in the same bundle).
# The upgrader itself is DELIBERATELY NOT rebuilt here (Pass 2,
# 2026-11-28 — found live): `docker compose up -d --build` rebuilds
# every image with a build section, including the upgrader's own, and
# recreating the upgrader container mid-operation SIGKILLs this very
# script — the first 1.6.1 upgrade died exactly there (old upgrader
# Exited (137), new containers left Created-but-not-started, the
# operation never reported). The upgrader's app.py is baked into its
# image (upgrader/Dockerfile COPYs it), so a release that changes
# ONLY the upgrader still needs a manual
# `docker compose up -d --build upgrader` AFTER the operation
# finishes. Build the app images explicitly, then start the stack
# without rebuilding anything else.
# 1.19.1: capture the build output. The 1.19.0 deploy failed at this
# step with the bare "docker compose build failed" and the upgrader
# discards the build output, so the exact failing step was unknowable.
# The full output goes to snapshots/operations/build-<op>.log (kept on
# the server for diagnosis) and the last 30 lines are logged into the
# operation log via log() so they survive in the op record too.
BUILD_LOG="${SNAPSHOTS_DIR}/operations/build-${OPERATION_ID}.log"
# 2026-12-05 (1.29.0 attempt): build the shared mosnic-worker image
# FIRST, alone. worker and scheduler share the image tag
# mosnic-worker:1.0; building them in one parallel `docker compose
# build` races on the tag — the 1.29.0 attempt died at the very end
# with 'failed to create an image docker.io/library/mosnic-worker:1.0
# ... after deleting the existing one: AlreadyExists' even though
# both builds had succeeded. Serializing the worker build removes
# the race; scheduler then reuses the just-built image from cache.
if ! docker compose build worker >"${BUILD_LOG}" 2>&1; then
    fix_owner "${BUILD_LOG}"
    log "    worker build failed — last 30 lines of ${BUILD_LOG}:"
    tail -30 "${BUILD_LOG}" | while IFS= read -r _line; do log "    ${_line}"; done
    fail "docker compose build worker failed (full output: ${BUILD_LOG})"
fi
if ! docker compose build backend nmap-scanner scheduler frontend mosnic-syslog >>"${BUILD_LOG}" 2>&1; then
    fix_owner "${BUILD_LOG}"
    log "    build failed — last 30 lines of ${BUILD_LOG}:"
    tail -30 "${BUILD_LOG}" | while IFS= read -r _line; do log "    ${_line}"; done
    fail "docker compose build failed (full output: ${BUILD_LOG})"
fi
fix_owner "${BUILD_LOG}"
# Start the stack WITHOUT managing the upgrader service (Pass 2,
# 2026-11-28 — found live, the deeper half of the self-recreate
# flaw): a plain `docker compose up -d` compares every service's
# resolved config, and the upgrader's bind mount `./:/project`
# resolves to `/project` from inside its own container but to
# `$HOME/Downloads/nnic` from the host — the two views
# always disagree, so `up` recreates the upgrader container even
# when its image is unchanged (proven by differing
# com.docker.compose.config-hash labels on the old/new containers,
# same image id). Naming the services explicitly keeps `up` away
# from the upgrader entirely; nothing depends on it, and the
# backend/worker/scanner/scheduler only need postgres+redis (both
# listed). A release that changes only the upgrader still needs a
# manual `docker compose up -d --build upgrader` afterwards.
# nginx is NOT in this list (Pass 2, 2026-11-28 — found live in the
# rollback): nginx's config references `backend:8000`, so if compose
# starts nginx while the backend container is still being recreated,
# nginx exits with "host not found in upstream" and the whole
# `up -d` fails. The restart_nginx step below runs after the backend
# is up and brings nginx up — `docker compose restart` starts a
# stopped container, so this also covers a stopped nginx.
docker compose pull mosnic-bloodhound mosnic-bloodhound-graph mosnic-bloodhound-db >>"${BUILD_LOG}" 2>&1 || fail "docker compose pull BloodHound services failed (full output: ${BUILD_LOG})"
docker compose up -d postgres redis backend worker nmap-scanner scheduler frontend zap metasploit mosnic-syslog mosnic-bloodhound-db mosnic-bloodhound-graph mosnic-bloodhound \
    || fail "docker compose up -d failed"

# 6. Database migrations -----------------------------------------------------------
step "migrate"
# alembic.ini lives at /app/backend/alembic.ini in the image — run from
# there; plain `alembic upgrade head` in /app fails with "No config
# file found" (found live 2026-11-28).
docker compose exec -T backend sh -c "cd /app/backend && alembic upgrade head" \
    || fail "alembic upgrade head failed"

# 7. Restart nginx ------------------------------------------------------------------
step "restart_nginx"
# nginx caches the backend/frontend upstream IPs at startup; after an
# app-container recreate it dials STALE addresses and 502s until
# restarted (found live 2026-11-27, and again 2026-11-30 ~23:59: the
# 1.17.0 restore recreated backend/frontend with new IPs while nginx
# kept dialling 172.20.0.7 — health through nginx failed until nginx
# was restarted; parent-verified, Mo: "go with the fix for now").
# `docker compose up -d nginx` is NOT enough — it did NOT recreate the
# container in the 1.18.1 attempt (update-20261130-231548): the
# container stayed the 2026-11-28 one, so a release that adds a volume
# (1.18.0 adds ./nginx/certs for HTTPS :8443) left it without the
# mount and nginx died with "cannot load certificate" (emerg in the
# log 23:31:17/20/23). Use --force-recreate: it always stops, removes
# and creates a fresh container with the CURRENT mounts, and the fresh
# nginx resolves the upstreams at startup (the backend is already up
# — migrate just exec'd into it — so the "host not found in upstream"
# failure that kept nginx out of the step-5 `up -d` list does not
# apply here). `restart` alone would also re-resolve upstreams, but
# it keeps the old container's mounts, so it cannot fix the missing-
# mount failure.
# Cert pre-flight (only when the live config actually requires the
# cert — an uncommented ssl_certificate line): a missing cert must
# fail HERE with a named message, never again as a mysterious nginx
# death at health-check time. The installer generates the
# self-signed cert before triggering the upgrade.
if grep -q "^[^#]*ssl_certificate" nginx/default.conf 2>/dev/null; then
    [[ -f "nginx/certs/fullchain.pem" ]] || fail "nginx cert missing: nginx/certs/fullchain.pem not found but default.conf requires it (expected the installer to generate it)"
    [[ -f "nginx/certs/privkey.pem" ]] || fail "nginx cert missing: nginx/certs/privkey.pem not found but default.conf requires it (expected the installer to generate it)"
fi
docker compose up -d --force-recreate nginx || fail "nginx up failed"

# 8. Health checks --------------------------------------------------------------------
step "health_checks"
for _ in $(seq 1 24); do
    backend_healthy && break
    sleep 5
done
backend_healthy || fail "backend /health did not return 200 after the upgrade"
# Through-nginx check: backend_healthy hits the backend DIRECTLY
# (http://backend:8000), so it cannot see a stale-upstream nginx.
# A stale nginx (Up but dialling old upstream IPs) passes every check
# above — and the compose-ps check below cannot see it either, because
# "(unhealthy)" contains the substring "healthy" (the grep -viE
# "healthy|Up" filters it out). Ask nginx itself for /api/v1/health
# through its proxy; this is the check the parent runs live
# (curl :8080/api/v1/health) and the one that caught the 2026-11-30
# ~23:59 outage (stale 172.20.0.7, nginx (unhealthy), backend fine).
NGINX_OK=0
for _ in $(seq 1 12); do
    if docker compose exec -T nginx wget -q -O- http://127.0.0.1:80/api/v1/health 2>/dev/null | grep -q '"status":"ok"'; then NGINX_OK=1; break; fi
    sleep 5
done
[[ "${NGINX_OK}" == "1" ]] || fail "health through nginx did not return {\"status\":\"ok\"} — nginx may be dialling stale upstream addresses (restart/recreate it)"
log "    health through nginx: ok"
if [[ -n "${ALEMBIC_HEAD}" ]]; then
    CURRENT="$(docker compose exec -T backend sh -c "cd /app/backend && alembic current" 2>/dev/null | grep -oE '^[0-9a-zA-Z_]+' | head -n1 || true)"
    [[ "${CURRENT}" == "${ALEMBIC_HEAD}" ]] || fail "alembic current (${CURRENT}) != target head (${ALEMBIC_HEAD})"
    log "    alembic current: ${CURRENT}"
fi
if docker compose ps --format '{{.Name}} {{.Status}}' | grep -qi "unhealthy"; then
    docker compose ps || true
    fail "a service is unhealthy after the upgrade (see docker compose ps above)"
fi
if ! docker compose ps --format '{{.Name}} {{.Status}}' | grep -viE "healthy|Up" | grep -q .; then
    log "    all services up"
else
    docker compose ps || true
    fail "not all services are up after the upgrade (see docker compose ps above)"
fi

# Prune builder cache — the server disk is tight (~4.7 GiB free on 15 GiB).
docker builder prune -f || true

if [[ -f "${SNAPSHOTS_DIR}/.protected" ]]; then
    grep -vx "${ROLLBACK_SNAPSHOT}" "${SNAPSHOTS_DIR}/.protected" > "${SNAPSHOTS_DIR}/.protected.tmp" || true
    mv "${SNAPSHOTS_DIR}/.protected.tmp" "${SNAPSHOTS_DIR}/.protected"
fi
result "succeeded" "{\"snapshot_id\": \"${ROLLBACK_SNAPSHOT}\", \"target_version\": \"${TARGET_VERSION}\", \"scans_cancelled_via\": \"${CANCELLED_VIA}\"}"
log "==> Upgrade to ${TARGET_VERSION} complete (snapshot ${ROLLBACK_SNAPSHOT})"
[[ -n "${OPERATION_LOG}" ]] && fix_owner "${OPERATION_LOG}"
