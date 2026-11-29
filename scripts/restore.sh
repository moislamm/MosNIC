#!/usr/bin/env bash
# MosNIC — restore script
# Restores a backup produced by scripts/backup.sh (a
# mosnic-backup-<timestamp>.tar.gz archive) or a bare
# mosnic-db-<timestamp>.sql dump.
#
# Usage:
#   ./scripts/restore.sh backups/mosnic-backup-20261127-120000.tar.gz
#   ./scripts/restore.sh backups/mosnic-db-20261127-120000.sql
#   ./scripts/restore.sh --force backups/mosnic-backup-....tar.gz
#   ./scripts/restore.sh --scratch --force <backup>   # scratch project only
#       (--scratch requires the compose project name to be anything
#       other than "mosnic"; without it, the project must BE "mosnic".
#       See the SAFETY GUARD below.)
#
# WARNING: restore REPLACES the current database and volume data.
# You will be asked to confirm unless --force is given.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

FORCE=false
SCRATCH=false
BACKUP_FILE=""
for arg in "$@"; do
    case "${arg}" in
        --force) FORCE=true ;;
        # --scratch: this copy is a scratch/test project, NOT the live
        # stack. The guard below then requires the compose project name
        # to be something OTHER than "mosnic". Never pass --scratch
        # against the live project directory.
        --scratch) SCRATCH=true ;;
        *) BACKUP_FILE="${arg}" ;;
    esac
done

if [[ -z "${BACKUP_FILE}" ]]; then
    echo "Usage: $0 [--force] <backup-file>" >&2
    echo "  backup-file: backups/mosnic-backup-<ts>.tar.gz or backups/mosnic-db-<ts>.sql" >&2
    exit 1
fi

if [[ ! -f "${BACKUP_FILE}" ]]; then
    echo "ERROR: backup file not found: ${BACKUP_FILE}" >&2
    exit 1
fi

# The script derives PROJECT_DIR as the parent of scripts/, so it only
# works from <project>/scripts/restore.sh. A copy placed anywhere else
# used to die later with the cryptic compose error "no configuration
# file provided: not found" — fail here with the real cause instead.
if [[ ! -f docker-compose.yml ]]; then
    echo "ERROR: no docker-compose.yml in ${PROJECT_DIR} — restore.sh must" >&2
    echo "       live in <project>/scripts/ (PROJECT_DIR is the parent of scripts/)." >&2
    exit 1
fi

# shellcheck disable=SC1091
set -a; [[ -f .env ]] && source .env; set +a
POSTGRES_USER="${POSTGRES_USER:-nnic}"
POSTGRES_DB="${POSTGRES_DB:-nnic}"

# SAFETY GUARD (2026-11-28, restore verification): this script is
# destructive — `docker compose down` + DROP DATABASE. Two traps made a
# wrong-directory run catastrophic:
#   * docker-compose.yml pins `name: mosnic`, so COMPOSE_PROJECT_NAME /
#     `-p` CANNOT isolate a full-tree scratch copy — `docker compose
#     down` in such a copy would tear down the LIVE stack.
#   * the volumes branch hardcoded the live volume names
#     (nnic_reports / nnic_backups), so it would wipe live volume
#     data even from a scratch directory.
# Fail closed: a normal run requires the compose project to BE "mosnic";
# a --scratch run requires it to be anything ELSE. The guard runs
# before the confirmation prompt, so a mis-run aborts before the
# operator types RESTORE.
compose_project_name() {
    local n=""
    n="$(docker compose config --format json 2>/dev/null \
        | python3 -c 'import json,sys; print(json.load(sys.stdin).get("name",""))' 2>/dev/null || true)"
    if [[ -z "${n}" ]]; then
        n="$(sed -n 's/^name:[[:space:]]*//p' docker-compose.yml 2>/dev/null | head -n1 | tr -d '[:space:]')"
    fi
    if [[ -z "${n}" ]]; then
        n="$(basename "${PROJECT_DIR}")"
    fi
    printf '%s' "${n}"
}
PROJECT_NAME="$(compose_project_name)"
if [[ "${SCRATCH}" == true ]]; then
    if [[ "${PROJECT_NAME}" == "mosnic" ]]; then
        echo "ERROR: --scratch given but this compose project is still 'mosnic'." >&2
        echo "       A scratch copy must use a different project name (top-level" >&2
        echo "       'name:' in docker-compose.yml) — otherwise 'docker compose" >&2
        echo "       down' below would tear down the LIVE stack. Refusing." >&2
        exit 1
    fi
else
    if [[ "${PROJECT_NAME}" != "mosnic" ]]; then
        echo "ERROR: refusing to restore: this copy's compose project is" >&2
        echo "       '${PROJECT_NAME}', not 'mosnic'. Run it from the live project" >&2
        echo "       directory, or pass --scratch for a scratch project." >&2
        exit 1
    fi
fi

if [[ "${FORCE}" != true ]]; then
    echo "WARNING: This will REPLACE the current MosNIC database"
    echo "         (and reports/backups volume data, for a full archive backup)."
    echo "         Current data will be lost. Take a backup first:"
    echo "           ./scripts/backup.sh"
    read -r -p "Type RESTORE to continue: " answer
    if [[ "${answer}" != "RESTORE" ]]; then
        echo "Aborted."
        exit 1
    fi
fi

RESTORE_DIR="$(mktemp -d)"
trap 'rm -rf "${RESTORE_DIR}"' EXIT

case "${BACKUP_FILE}" in
    *.tar.gz)
        echo "==> Extracting ${BACKUP_FILE}..."
        tar xzf "${BACKUP_FILE}" -C "${RESTORE_DIR}"
        ;;
    *.sql)
        echo "==> Using bare SQL dump ${BACKUP_FILE}..."
        cp "${BACKUP_FILE}" "${RESTORE_DIR}/db.sql"
        ;;
    *)
        echo "ERROR: unsupported backup file (expected .tar.gz or .sql)" >&2
        exit 1
        ;;
esac

if [[ ! -s "${RESTORE_DIR}/db.sql" ]]; then
    echo "ERROR: no usable db.sql found in backup" >&2
    exit 1
fi

# 1. Restore volumes (full archive only) --------------------------------------
# Volume names are resolved from THIS project's compose config, never
# hardcoded: the old script always used nnic_reports / nnic_backups,
# which would wipe LIVE volume data if ever run from a scratch copy.
# `docker compose config --volumes` prints the resolved names; match
# by suffix. If they cannot be resolved, abort rather than guess.
resolve_volume() {
    docker compose config --volumes 2>/dev/null | grep -E "$1\$" | head -n1 || true
}
if [[ -f "${RESTORE_DIR}/volumes.tar.gz" ]]; then
    REPORTS_VOL="$(resolve_volume _reports)"
    BACKUPS_VOL="$(resolve_volume _backups)"
    if [[ -z "${REPORTS_VOL}" || -z "${BACKUPS_VOL}" ]]; then
        echo "ERROR: could not resolve reports/backups volumes from this" >&2
        echo "       project's compose config — refusing to guess volume names." >&2
        exit 1
    fi
    echo "==> Stopping stack to restore volumes..."
    docker compose down
    echo "==> Restoring volumes (${REPORTS_VOL}, ${BACKUPS_VOL})..."
    docker run --rm \
        -v "${REPORTS_VOL}:/reports" \
        -v "${BACKUPS_VOL}:/backups-vol" \
        -v "${RESTORE_DIR}:/backup" \
        alpine sh -c 'rm -rf /reports/* /backups-vol/* && tar xzf /backup/volumes.tar.gz -C /'
    echo "==> Starting postgres..."
    docker compose up -d postgres
else
    echo "==> DB-only restore: stopping app services, keeping postgres up..."
    docker compose stop backend nmap-scanner worker scheduler frontend nginx 2>/dev/null || true
    docker compose up -d postgres
fi

# 2. Wait for postgres -----------------------------------------------------------
# Fail closed: the old loop silently fell through after 60s and the
# script then ran DROP DATABASE against a postgres that was not ready.
echo "==> Waiting for postgres..."
READY=false
for _ in $(seq 1 30); do
    if docker compose exec -T postgres pg_isready -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" >/dev/null 2>&1; then
        READY=true
        break
    fi
    sleep 2
done
if [[ "${READY}" != true ]]; then
    echo "ERROR: postgres did not become ready within 60s — aborting before DROP DATABASE." >&2
    exit 1
fi

# 3. Restore the database ---------------------------------------------------------
echo "==> Restoring database ${POSTGRES_DB}..."
# Drop and recreate so a stale schema cannot conflict with the dump.
docker compose exec -T postgres psql -U "${POSTGRES_USER}" -d postgres \
    -c "DROP DATABASE IF EXISTS \"${POSTGRES_DB}\";"
docker compose exec -T postgres psql -U "${POSTGRES_USER}" -d postgres \
    -c "CREATE DATABASE \"${POSTGRES_DB}\";"
# NOTE (verified 2026-11-28, scratch restore): the `< db.sql` redirect
# feeds the dump to `docker compose exec`'s stdin, which forwards it to
# `psql` inside the container — no psql binary is needed on the host
# (the host has none). Do NOT "fix" this into a host `psql` call.
docker compose exec -T postgres psql -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" \
    < "${RESTORE_DIR}/db.sql"

# 4. Config files (non-destructive) -------------------------------------------
# The archive also carries .env, docker-compose.yml and nginx/, but
# restore.sh used to extract them to a temp dir and throw them away —
# a restore after losing .env left the operator with no config. Copy
# them back as *.restored (never overwrite the live files, so live
# secrets are never silently clobbered); the operator renames them
# into place if that is what they want.
if [[ -f "${RESTORE_DIR}/.env" ]]; then
    cp "${RESTORE_DIR}/.env" .env.restored
    echo "    Archived .env saved as .env.restored (not activated)."
fi
if [[ -f "${RESTORE_DIR}/docker-compose.yml" ]]; then
    cp "${RESTORE_DIR}/docker-compose.yml" docker-compose.yml.restored
    echo "    Archived docker-compose.yml saved as docker-compose.yml.restored."
fi
if [[ -d "${RESTORE_DIR}/nginx" ]]; then
    rm -rf nginx.restored
    cp -r "${RESTORE_DIR}/nginx" nginx.restored
    echo "    Archived nginx/ saved as nginx.restored/."
fi

# 5. Restart the stack --------------------------------------------------------------
echo "==> Restarting the full stack..."
docker compose up -d
docker compose ps

echo "==> Restore complete. Verify at the dashboard URL and"
echo "    check logs: docker compose logs -f backend"
