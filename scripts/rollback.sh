#!/usr/bin/env bash
# MosNIC — rollback script (run by the upgrader sidecar, or by hand)
#
# Flow (UPGRADER_CONTRACT.md section 4):
#   restore tree (.env, docker-compose.yml, nginx/, VERSION) from the
#   snapshot -> restore DB from the snapshot's db.sql (SAFE method, same as
#   restore.sh: stop app services, KEEP postgres up, drop + recreate
#   the DB, psql < db.sql) -> restore previous image tags (pull if
#   available, else rebuild from the restored tree) -> alembic
#   downgrade EXACTLY to the snapshot's revision (never `downgrade
#   base`) -> up -d + restart nginx -> health checks.
#
# If the health checks fail, the operation reports failed-rollback,
# logs loudly, and does NOT loop (no second automatic attempt — a
# human must intervene with scripts/restore.sh / the snapshot archive).
#
# Usage:
#   ./scripts/rollback.sh --snapshot-id <id> [--operation-id <id>] [--dry-run]
#
# Exit 0: rollback succeeded. Exit 1: failed (see RESULT line).
# Progress goes to stdout and, when OPERATION_LOG is set (upgrader),
# to snapshots/operations/<id>.log. Secrets are never echoed.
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

SNAPSHOT_ID=""
OPERATION_ID="manual-$(date -u +%Y%m%d-%H%M%S)"
DRY_RUN=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --snapshot-id) SNAPSHOT_ID="${2:-}"; shift 2 ;;
        --snapshot-id=*) SNAPSHOT_ID="${1#--snapshot-id=}"; shift ;;
        --operation-id) OPERATION_ID="${2:-}"; shift 2 ;;
        --operation-id=*) OPERATION_ID="${1#--operation-id=}"; shift ;;
        --dry-run) DRY_RUN=true; shift ;;
        *) echo "ERROR: unknown argument: $1" >&2; exit 1 ;;
    esac
done
[[ -n "${SNAPSHOT_ID}" ]] || { echo "ERROR: --snapshot-id is required" >&2; exit 1; }

SNAPSHOTS_DIR="${PROJECT_DIR}/snapshots"
ARCHIVE="${SNAPSHOTS_DIR}/${SNAPSHOT_ID}.tar.gz"
OPERATION_LOG="${OPERATION_LOG:-}"
FAILED_STEP=""

log()  { local line="[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"; echo "${line}"; if [[ -n "${OPERATION_LOG}" ]]; then echo "${line}" >> "${OPERATION_LOG}"; fi; return 0; }
step() { log "STEP: $1"; FAILED_STEP="$1"; }
result() { log "RESULT: $1 $2"; }

fail() {  # fail <message> — terminal, no retry loop, ever.
    # Sanitise: the message goes into a single-line JSON RESULT line,
    # so newlines are folded to spaces (see upgrade.sh fail()).
    local msg
    msg="$(echo "$1" | tr '\n' ' ' | sed 's/  */ /g' | head -c 500)"
    log "ERROR in step '${FAILED_STEP}': ${msg}"
    log "ROLLBACK FAILED — human intervention required. The snapshot archive is intact at ${ARCHIVE}; restore by hand with ./scripts/restore.sh or by re-running this script after fixing the cause."
    result "failed-rollback" "{\"snapshot_id\": \"${SNAPSHOT_ID}\", \"error\": \"${msg}\", \"failed_step\": \"${FAILED_STEP}\"}"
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

if [[ "${DRY_RUN}" == true ]]; then
    log "DRY-RUN rollback to ${SNAPSHOT_ID} — no docker command will run"
    for s in restore_tree restore_db restore_images downgrade restart_stack health_checks; do
        log "STEP: ${s}"
    done
    log "On health-check failure: report failed-rollback loudly, do NOT loop"
    result "succeeded" "{\"dry_run\": true, \"snapshot_id\": \"${SNAPSHOT_ID}\"}"
    exit 0
fi

log "==> Rollback to snapshot ${SNAPSHOT_ID} (operation ${OPERATION_ID})"

[[ -f "${ARCHIVE}" ]] || fail "snapshot archive not found: ${ARCHIVE}"
if ! tar tzf "${ARCHIVE}" >/dev/null 2>&1; then fail "snapshot archive does not list cleanly: ${ARCHIVE}"; fi

RESTORE_DIR="$(mktemp -d)"
trap 'rm -rf "${RESTORE_DIR}"' EXIT
tar xzf "${ARCHIVE}" -C "${RESTORE_DIR}"
[[ -s "${RESTORE_DIR}/db.sql" ]] || fail "db.sql in snapshot ${SNAPSHOT_ID} is empty"
ALEMBIC_REVISION="$(python3 -c "import json; print(json.load(open('${RESTORE_DIR}/manifest.json')).get('alembic_revision','unknown'))" 2>/dev/null || echo unknown)"
SNAPSHOT_VERSION="$(python3 -c "import json; print(json.load(open('${RESTORE_DIR}/manifest.json')).get('version','unknown'))" 2>/dev/null || echo unknown)"
log "    snapshot alembic_revision: ${ALEMBIC_REVISION}"
log "    snapshot version: ${SNAPSHOT_VERSION}"

# shellcheck disable=SC1091
set -a; [[ -f .env ]] && source .env; set +a
POSTGRES_USER="${POSTGRES_USER:-nnic}"
POSTGRES_DB="${POSTGRES_DB:-nnic}"

# 1. Restore the tree ------------------------------------------------------------
step "restore_tree"
cp "${RESTORE_DIR}/docker-compose.yml" docker-compose.yml
cp "${RESTORE_DIR}/.env" .env 2>/dev/null || log "    WARNING: snapshot has no .env — keeping the live one"
rm -rf nginx && cp -r "${RESTORE_DIR}/nginx" nginx 2>/dev/null || log "    WARNING: snapshot has no nginx/ — keeping the live one"
# VERSION (deploy fix 2026-11-28): the version endpoint reads the
# VERSION file, so a rollback that restores code+DB but not VERSION
# would keep reporting the NEW version. Restore the file itself when
# the snapshot carries it; for pre-fix snapshots without the file,
# recreate it from the manifest's recorded version.
if [[ -f "${RESTORE_DIR}/VERSION" ]]; then
    cp "${RESTORE_DIR}/VERSION" VERSION
    log "    restored VERSION from ${SNAPSHOT_ID} (version ${SNAPSHOT_VERSION})"
elif [[ -n "${SNAPSHOT_VERSION}" && "${SNAPSHOT_VERSION}" != "unknown" ]]; then
    printf '%s\n' "${SNAPSHOT_VERSION}" > VERSION
    log "    snapshot has no VERSION file (pre-fix snapshot) — recreated VERSION from manifest version ${SNAPSHOT_VERSION}"
else
    log "    WARNING: snapshot has no VERSION file and no manifest version — keeping the live VERSION"
fi
# Ownership (found live 2026-11-28): the files restored above were
# root-owned (the snapshot archive recorded root ownership), which made
# `docker compose` as mosnic fail with "permission denied". Restore the
# project owner's ownership on everything this step writes — this also
# repairs pre-fix snapshots whose archives record root ownership.
fix_owner .env docker-compose.yml VERSION
fix_owner -R nginx
log "    restored .env, docker-compose.yml, nginx/, VERSION from ${SNAPSHOT_ID}"

# 2. Restore the DB (SAFE method — same as restore.sh) ------------------------------
step "restore_db"
# Stop app services, KEEP postgres up. Never `docker compose down -v`
# on real data (that deletes the pgdata volume — the otherapp lesson).
# 1.18.0: stop mosnic-syslog too — a receiver started before a failed
# upgrade would otherwise orphan-hold ports 5514/6514 while the
# restored tree has no receiver service.
docker compose stop backend nmap-scanner worker scheduler frontend nginx mosnic-syslog mosnic-bloodhound mosnic-bloodhound-graph mosnic-bloodhound-db 2>/dev/null || true
docker compose up -d postgres || fail "could not start postgres for the restore"
for _ in $(seq 1 30); do
    if docker compose exec -T postgres pg_isready -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" >/dev/null 2>&1; then
        break
    fi
    sleep 2
done
docker compose exec -T postgres psql -U "${POSTGRES_USER}" -d postgres \
    -c "DROP DATABASE IF EXISTS \"${POSTGRES_DB}\";" \
    || fail "could not drop database ${POSTGRES_DB}"
docker compose exec -T postgres psql -U "${POSTGRES_USER}" -d postgres \
    -c "CREATE DATABASE \"${POSTGRES_DB}\";" \
    || fail "could not recreate database ${POSTGRES_DB}"
docker compose exec -T postgres psql -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" \
    < "${RESTORE_DIR}/db.sql" \
    || fail "psql restore of db.sql failed"
log "    database ${POSTGRES_DB} restored from snapshot db.sql"

# 3. Restore previous image tags ------------------------------------------------------
step "restore_images"
RESTORED_VIA="rebuild"
# The stack's images are built locally, not pushed to a registry, so
# `docker compose pull` normally fails here — that is expected, and
# rebuild from the restored tree is the normal path. Pull is tried
# first because a future release may publish tagged images.
if docker compose pull 2>/dev/null; then
    RESTORED_VIA="pull"
    log "    images pulled from the recorded tags"
else
    log "    recorded tags not pullable (expected for locally-built images) — rebuilding from the restored tree"
    # The upgrader itself is DELIBERATELY NOT rebuilt here (Pass 2,
    # 2026-11-28 — found live, same as scripts/upgrade.sh step 5):
    # rebuilding it recreates its container mid-operation and
    # SIGKILLs this very script (the first 1.6.1 upgrade's
    # auto-rollback died exactly there). Build the app images
    # explicitly, then start the stack WITHOUT managing the upgrader
    # service: even without a rebuild, a plain `docker compose up -d`
    # recreates the upgrader because its bind mount `./:/project`
    # resolves to `/project` from inside its own container but to
    # the host path from outside, so the resolved configs never
    # agree (proven live by differing config-hash labels, same image
    # id). Naming the services explicitly keeps `up` away from it;
    # a release that changes only the upgrader needs a manual
    # `docker compose up -d --build upgrader` afterwards.
    docker compose build backend worker nmap-scanner scheduler frontend \
        || fail "docker compose build failed during rollback"
    # Pass 2 (2026-11-28, found live): nginx is NOT in this list.
    # nginx's config references `backend:8000`, so if compose starts
    # nginx while the backend container is still being recreated,
    # nginx exits with "host not found in upstream" and the whole
    # `up -d` fails — the rollback that proved this died in this
    # step. The restart_stack step below runs after the backend is up
    # and brings nginx up (`docker compose restart` starts a
    # stopped container).
    docker compose up -d postgres redis backend worker nmap-scanner scheduler frontend zap metasploit \
        || fail "docker compose up -d failed during rollback"
fi
log "    images restored via: ${RESTORED_VIA}"

# 4. Alembic downgrade — EXACTLY to the snapshot's revision ----------------------------
step "downgrade"
if [[ "${ALEMBIC_REVISION}" == "unknown" || -z "${ALEMBIC_REVISION}" ]]; then
    log "    WARNING: snapshot alembic_revision is unknown (backend was down when it was taken) — SKIPPING downgrade; the restored DB schema stands as dumped"
else
    # Never `downgrade base`: that would drop every migration, not
    # return to the snapshot's schema.
    docker compose exec -T backend sh -c "cd /app/backend && alembic downgrade ${ALEMBIC_REVISION}" \
        || fail "alembic downgrade ${ALEMBIC_REVISION} failed"
    log "    alembic downgraded to ${ALEMBIC_REVISION}"
fi

# 5. Restart the stack + nginx ----------------------------------------------------------
step "restart_stack"
if [[ "${RESTORED_VIA}" == "pull" ]]; then
    # Explicit service list (same reason as restore_images above):
    # a bare `docker compose up -d` would recreate the upgrader
    # mid-operation, and nginx is left to the restart step below.
    docker compose up -d postgres redis backend worker nmap-scanner scheduler frontend zap metasploit \
        || fail "docker compose up -d failed during rollback"
fi
# nginx caches the backend upstream IP at startup; restart after any
# backend recreate or it 502s (found live 2026-11-27).
docker compose restart nginx || fail "nginx restart failed"

# 6. Health checks ------------------------------------------------------------------------
step "health_checks"
for _ in $(seq 1 24); do
    backend_healthy && break
    sleep 5
done
backend_healthy || fail "backend /health did not return 200 after rollback"
# Through-nginx check: backend_healthy hits the backend DIRECTLY, so
# it cannot see a stale-upstream nginx, and the compose-ps check below
# cannot see it either ("(unhealthy)" contains the substring
# "healthy"). Ask nginx itself for /api/v1/health through its proxy —
# the check that caught the 2026-11-30 ~23:59 outage. A rollback must
# never report success while nginx is dialling stale addresses.
NGINX_OK=0
for _ in $(seq 1 12); do
    if docker compose exec -T nginx wget -q -O- http://127.0.0.1:80/api/v1/health 2>/dev/null | grep -q '"status":"ok"'; then NGINX_OK=1; break; fi
    sleep 5
done
[[ "${NGINX_OK}" == "1" ]] || fail "health through nginx did not return {\"status\":\"ok\"} after rollback — nginx may be dialling stale upstream addresses (restart/recreate it)"
log "    health through nginx: ok"
if [[ "${ALEMBIC_REVISION}" != "unknown" && -n "${ALEMBIC_REVISION}" ]]; then
    CURRENT="$(docker compose exec -T backend sh -c "cd /app/backend && alembic current" 2>/dev/null | grep -oE '^[0-9a-zA-Z_]+' | head -n1 || true)"
    [[ "${CURRENT}" == "${ALEMBIC_REVISION}" ]] || fail "alembic current (${CURRENT}) != snapshot revision (${ALEMBIC_REVISION})"
    log "    alembic current: ${CURRENT}"
fi
if docker compose ps --format '{{.Name}} {{.Status}}' | grep -qi "unhealthy"; then
    docker compose ps || true
    fail "a service is unhealthy after rollback (see docker compose ps above)"
fi
if ! docker compose ps --format '{{.Name}} {{.Status}}' | grep -viE "healthy|Up" | grep -q .; then
    log "    all services up"
else
    docker compose ps || true
    fail "not all services are up after rollback (see docker compose ps above)"
fi

result "succeeded" "{\"snapshot_id\": \"${SNAPSHOT_ID}\", \"restored_via\": \"${RESTORED_VIA}\", \"alembic_revision\": \"${ALEMBIC_REVISION}\"}"
log "==> Rollback to ${SNAPSHOT_ID} complete"
[[ -n "${OPERATION_LOG}" ]] && fix_owner "${OPERATION_LOG}"
