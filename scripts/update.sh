#!/usr/bin/env bash
# MosNIC — update script (thin wrapper around the upgrader flow)
#
# Default path (new): build a release bundle from the current tree,
# then upgrade through the upgrader sidecar — snapshot -> disk guard
# -> cancel scans -> extract bundle -> rebuild ALL Python images ->
# alembic upgrade head -> restart nginx -> health checks, with
# AUTOMATIC rollback on any failure (see scripts/upgrade.sh and
# UPGRADER_CONTRACT.md). If the upgrader is reachable via nginx and
# MOSNIC_TOKEN (a superadmin JWT) is set, the upgrade is triggered
# over HTTP and polled; otherwise the same scripts run locally
# (identical code path — the upgrader is only a front-end over them).
#
# Usage:
#   ./scripts/update.sh                          # update to latest checked-out code
#   ./scripts/update.sh v1.2.0                   # checkout a tag/branch first, then update
#   ./scripts/update.sh --bundle releases/mosnic-1.1.0.tar.gz --target-version 1.1.0
#   ./scripts/update.sh --legacy [target]        # old manual path (backup -> pull -> rebuild -> alembic)
#   MOSNIC_TOKEN=<superadmin JWT> ./scripts/update.sh
#
# Rollback: the upgrade takes a verified snapshot first; on failure it
# rolls back automatically. To roll back by hand afterwards:
#   ./scripts/rollback.sh --snapshot-id <snapshot id>
#   (or: ./scripts/restore.sh <backup archive>)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

TARGET=""
BUNDLE=""
TARGET_VERSION=""
LEGACY=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --bundle) BUNDLE="${2:-}"; shift 2 ;;
        --bundle=*) BUNDLE="${1#--bundle=}"; shift ;;
        --target-version) TARGET_VERSION="${2:-}"; shift 2 ;;
        --target-version=*) TARGET_VERSION="${1#--target-version=}"; shift ;;
        --legacy) LEGACY=true; shift ;;
        *) TARGET="$1"; shift ;;
    esac
done

# --- Legacy path: the old manual steps, unchanged --------------------------
# Kept so a human on the server can still update by hand without the
# upgrader (e.g. upgrader container itself is down). Same steps as
# the pre-2026-11-28 update.sh, including the alembic-from-/app/backend
# fix and the builder prune.
if [[ "${LEGACY}" == true ]]; then
    echo "==> MosNIC update (legacy path)"
    if [[ -n "${TARGET}" ]]; then
        if [[ -d .git ]]; then
            echo "    Checking out ${TARGET}..."
            git fetch --tags
            git checkout "${TARGET}"
        else
            echo "ERROR: no .git directory — cannot check out ${TARGET}" >&2
            exit 1
        fi
    fi
    echo "==> Taking a pre-update backup..."
    "${SCRIPT_DIR}/backup.sh"
    if [[ -d .git ]]; then
        echo "==> Pulling latest code..."
        git pull --ff-only || echo "    (git pull skipped — not on a tracking branch)"
    fi
    echo "==> Rebuilding and restarting the stack..."
    docker compose up -d --build
    echo "==> Waiting for backend to become healthy..."
    for _ in $(seq 1 24); do
        if docker compose ps backend --format '{{.Health}}' 2>/dev/null | grep -qi healthy; then
            break
        fi
        sleep 5
    done
    echo "==> Running database migrations (alembic upgrade head)..."
    # alembic.ini lives at /app/backend/alembic.ini inside the image.
    docker compose exec -T backend sh -c "cd /app/backend && alembic upgrade head" \
        || echo "    WARNING: alembic failed or not applicable — check backend logs." >&2
    docker compose ps
    echo "==> Checking backend health endpoint..."
    sleep 3
    docker compose exec -T backend python3 -c \
        "import urllib.request; print(urllib.request.urlopen('http://localhost:8000/health', timeout=10).status)"
    echo "==> Pruning builder cache to reclaim disk..."
    docker builder prune -f || true
    echo
    echo "==> Legacy update complete."
    echo "    If anything looks wrong, roll back:"
    echo "      ./scripts/restore.sh <the backup this script just made>"
    exit 0
fi

# --- New path: bundle + upgrader flow ---------------------------------------
echo "==> MosNIC update (upgrader flow)"

if [[ -n "${TARGET}" ]]; then
    if [[ -d .git ]]; then
        echo "    Checking out ${TARGET}..."
        git fetch --tags
        git checkout "${TARGET}"
    else
        echo "ERROR: no .git directory — cannot check out ${TARGET}" >&2
        exit 1
    fi
fi
if [[ -d .git ]]; then
    echo "==> Pulling latest code..."
    git pull --ff-only || echo "    (git pull skipped — not on a tracking branch)"
fi

if [[ -z "${BUNDLE}" ]]; then
    # Build the bundle from the current tree. Version defaults to
    # APP_VERSION in backend/app/config.py (see make-bundle.sh).
    BUNDLE="$("${SCRIPT_DIR}/make-bundle.sh" "${TARGET_VERSION}" | tail -n1 | sed 's/^Bundle written: //; s/ (.*$//')"
    if [[ -z "${TARGET_VERSION}" ]]; then
        TARGET_VERSION="$(grep -oE 'APP_VERSION: str = "[^"]+"' backend/app/config.py | grep -oE '"[^"]+"$' | tr -d '"' || echo 1.0.0)"
    fi
    echo "==> Bundle: ${BUNDLE} (version ${TARGET_VERSION})"
fi
[[ -f "${BUNDLE}" ]] || { echo "ERROR: bundle not found: ${BUNDLE}" >&2; exit 1; }
[[ -n "${TARGET_VERSION}" ]] || TARGET_VERSION="unknown"

# Prefer the upgrader HTTP path when a token is available and the
# sidecar answers (via nginx, so this works even if the backend is
# already unhealthy — that is the point of the direct /upgrader/
# route). Otherwise run the same scripts locally.
UPGRADER_URL="http://127.0.0.1:${HTTP_PORT:-8080}/upgrader"
OPERATION_ID="update-$(date -u +%Y%m%d-%H%M%S)"
if [[ -n "${MOSNIC_TOKEN:-}" ]] && curl -fsS -m 5 "${UPGRADER_URL}/health" >/dev/null 2>&1; then
    echo "==> Triggering upgrade via the upgrader sidecar (${UPGRADER_URL})..."
    # The bundle path must be visible inside the upgrader container:
    # it mounts the project dir at /project, so pass the /project path.
    BUNDLE_IN_CONTAINER="/project/${BUNDLE#./}"
    resp="$(curl -fsS -m 15 -X POST -H "Authorization: Bearer ${MOSNIC_TOKEN}" \
        -H "Content-Type: application/json" \
        -d "{\"bundle_path\": \"${BUNDLE_IN_CONTAINER}\", \"target_version\": \"${TARGET_VERSION}\", \"operation_id\": \"${OPERATION_ID}\"}" \
        "${UPGRADER_URL}/upgrade")" || { echo "ERROR: upgrader rejected the upgrade request" >&2; exit 1; }
    echo "    ${resp}"
    echo "==> Polling ${UPGRADER_URL}/status/${OPERATION_ID} ..."
    while true; do
        status_json="$(curl -fsS -m 10 -H "Authorization: Bearer ${MOSNIC_TOKEN}" \
            "${UPGRADER_URL}/status/${OPERATION_ID}" 2>/dev/null || echo '{}')"
        state="$(echo "${status_json}" | python3 -c "import json,sys; print(json.load(sys.stdin).get('state','unknown'))" 2>/dev/null || echo unknown)"
        step="$(echo "${status_json}" | python3 -c "import json,sys; print(json.load(sys.stdin).get('step',''))" 2>/dev/null || echo '')"
        echo "    state=${state} step=${step}"
        case "${state}" in
            succeeded) echo "==> Update complete."; exit 0 ;;
            failed|auto_rolled_back|failed-rollback)
                echo "ERROR: upgrade ended in state ${state}" >&2
                echo "${status_json}" | python3 -m json.tool 2>/dev/null || echo "${status_json}"
                exit 1 ;;
        esac
        sleep 10
    done
else
    if [[ -n "${MOSNIC_TOKEN:-}" ]]; then
        echo "    (upgrader not reachable via nginx — running the same upgrade scripts locally)"
    else
        echo "    (no MOSNIC_TOKEN set — running the upgrade scripts locally; set MOSNIC_TOKEN=<superadmin JWT> to drive the upgrader over HTTP)"
    fi
    echo "==> Running upgrade locally (snapshot -> upgrade, auto-rollback on failure)..."
    MOSNIC_TOKEN="${MOSNIC_TOKEN:-}" "${SCRIPT_DIR}/upgrade.sh" \
        --bundle "${BUNDLE}" --target-version "${TARGET_VERSION}" \
        --operation-id "${OPERATION_ID}"
fi

echo
echo "==> Update complete."
echo "    If anything looks wrong, roll back:"
echo "      ./scripts/rollback.sh --snapshot-id <snapshot id from the upgrade log>"
