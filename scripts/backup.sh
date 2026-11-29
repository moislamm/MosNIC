#!/usr/bin/env bash
# MosNIC — backup script
# Dumps the PostgreSQL database and archives scan reports + config
# into backups/mosnic-backup-<timestamp>.tar.gz
#
# Usage:
#   ./scripts/backup.sh            # full backup (db + reports + config)
#   ./scripts/backup.sh --db-only  # database dump only
#
# Retention: keeps the most recent ${RETENTION:-7} backup archives and
# deletes older ones. Override with RETENTION=14 ./scripts/backup.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

RETENTION="${RETENTION:-7}"
BACKUP_DIR="${PROJECT_DIR}/backups"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
STAMP_DIR="$(mktemp -d)"
trap 'rm -rf "${STAMP_DIR}"' EXIT

DB_ONLY=false
if [[ "${1:-}" == "--db-only" ]]; then
    DB_ONLY=true
fi

mkdir -p "${BACKUP_DIR}"

echo "==> MosNIC backup (${TIMESTAMP})"

# 1. Database dump ------------------------------------------------------------
# shellcheck disable=SC1091
set -a; [[ -f .env ]] && source .env; set +a
POSTGRES_USER="${POSTGRES_USER:-nnic}"
POSTGRES_DB="${POSTGRES_DB:-nnic}"

echo "    Dumping database ${POSTGRES_DB}..."
docker compose exec -T postgres pg_dump -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" \
    > "${STAMP_DIR}/db.sql"
if [[ ! -s "${STAMP_DIR}/db.sql" ]]; then
    echo "ERROR: pg_dump produced an empty file — is postgres running?" >&2
    exit 1
fi
echo "    db.sql: $(du -h "${STAMP_DIR}/db.sql" | cut -f1)"

if [[ "${DB_ONLY}" == true ]]; then
    cp "${STAMP_DIR}/db.sql" "${BACKUP_DIR}/mosnic-db-${TIMESTAMP}.sql"
    echo "==> Database backup written: backups/mosnic-db-${TIMESTAMP}.sql"
    exit 0
fi

# 2. Config snapshot -----------------------------------------------------------
cp .env "${STAMP_DIR}/.env" 2>/dev/null || echo "    WARNING: no .env found to back up" >&2
cp docker-compose.yml "${STAMP_DIR}/docker-compose.yml"
cp -r nginx "${STAMP_DIR}/nginx" 2>/dev/null || true

# 3. Named-volume data ---------------------------------------------------------
# Reports + backups volumes are archived from a throwaway alpine
# container so the data is captured consistently without stopping
# the stack. (pgdata itself is covered by the pg_dump above; do NOT
# restore a raw pgdata copy across PostgreSQL major versions.)
echo "    Archiving volumes (nnic_reports, nnic_backups)..."
docker run --rm \
    -v nnic_reports:/reports:ro \
    -v nnic_backups:/backups-vol:ro \
    -v "${STAMP_DIR}:/backup" \
    alpine tar czf /backup/volumes.tar.gz -C / reports backups-vol

# 4. Assemble the archive -------------------------------------------------------
ARCHIVE="${BACKUP_DIR}/mosnic-backup-${TIMESTAMP}.tar.gz"
tar czf "${ARCHIVE}" -C "${STAMP_DIR}" db.sql .env docker-compose.yml nginx volumes.tar.gz
echo "==> Backup written: ${ARCHIVE} ($(du -h "${ARCHIVE}" | cut -f1))"

# 5. Retention -------------------------------------------------------------------
echo "    Pruning backups older than the newest ${RETENTION}..."
# shellcheck disable=SC2012
ls -1t "${BACKUP_DIR}"/mosnic-backup-*.tar.gz 2>/dev/null \
    | tail -n +"$((RETENTION + 1))" | xargs -r rm -f || true
# NB: the `|| true` matters — with `set -o pipefail`, `ls` exits 2 when a
# glob matches nothing (e.g. no mosnic-db-*.sql files yet), which used to
# kill the whole backup (and update.sh) with rc=2 right after the
# "Pruning..." line. A no-match prune is not an error.
ls -1t "${BACKUP_DIR}"/mosnic-db-*.sql 2>/dev/null \
    | tail -n +"$((RETENTION + 1))" | xargs -r rm -f || true

echo "==> Done. Keep a copy of ${ARCHIVE} off this host."
