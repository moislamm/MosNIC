#!/usr/bin/env bash
# MosNIC — snapshot script (pre-upgrade snapshot)
#
# THE single snapshot implementation (see UPGRADER_CONTRACT.md section 5).
# The backend's snapshot service (workstream 1) must call THIS script —
#   scripts/snapshot.sh [--id <id>]
# — and parse its output. Do NOT write a second snapshotting
# implementation; a second one will drift and rollback will read a
# manifest it does not understand.
#
# Usage:
#   ./scripts/snapshot.sh               # new snapshot, id snap-YYYYMMDD-HHMMSS (UTC)
#   ./scripts/snapshot.sh --id snap-... # explicit id (must match ^snap-[A-Za-z0-9._-]+$)
#   ./scripts/snapshot.sh --no-prune    # skip retention pruning afterwards
#   ./scripts/snapshot.sh --dry-run     # print each step, run no docker command
#
# Output (stdout, on success):  SNAPSHOT_ID=<id>
#                               SNAPSHOT_PATH=<absolute path to .tar.gz>
# Exit 0 only if the snapshot VERIFIED (archive lists, db.sql
# non-empty, manifest.json parses with all required fields).
#
# Safety: pg_dump of the RUNNING postgres + file copies only. Nothing
# is stopped, no volume is removed — safe to run while the app is live.
# Never `docker compose down -v` on real data.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

# Ownership (found live 2026-11-28): this script may run as root (via the
# upgrader sidecar), but every file it writes into the project tree must
# stay owned by the project directory's owner (the project owner).
# Root-owned .env (640) makes `docker compose` as the project owner fail with
# "permission denied" — exactly what the 05:02 auto-rollback did when
# restore_tree copied root-owned files back into the tree.
# fix_owner chowns to the project owner when it can be determined;
# failures are swallowed (when run as the project owner the files are already
# owned by the project owner, so the chown is a no-op).
PROJECT_OWNER="$(stat -c '%u:%g' "${PROJECT_DIR}" 2>/dev/null || echo "")"
fix_owner() { [[ -n "${PROJECT_OWNER}" ]] && chown "${PROJECT_OWNER}" "$@" 2>/dev/null || true; }

SNAPSHOT_ID=""
NO_PRUNE=false
DRY_RUN=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --id) SNAPSHOT_ID="${2:-}"; shift 2 ;;
        --id=*) SNAPSHOT_ID="${1#--id=}" ; shift ;;
        --no-prune) NO_PRUNE=true; shift ;;
        --dry-run) DRY_RUN=true; shift ;;
        --help|-h) sed -n '2,20p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "ERROR: unknown argument: $1" >&2; exit 1 ;;
    esac
done

if [[ -z "${SNAPSHOT_ID}" ]]; then
    SNAPSHOT_ID="snap-$(date -u +%Y%m%d-%H%M%S)"
fi
if ! [[ "${SNAPSHOT_ID}" =~ ^snap-[A-Za-z0-9._-]+$ ]]; then
    echo "ERROR: bad snapshot id: ${SNAPSHOT_ID}" >&2
    exit 1
fi

SNAPSHOTS_DIR="${PROJECT_DIR}/snapshots"
ARCHIVE="${SNAPSHOTS_DIR}/${SNAPSHOT_ID}.tar.gz"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"; }

if [[ "${DRY_RUN}" == true ]]; then
    log "DRY-RUN snapshot ${SNAPSHOT_ID} — no docker command will run"
    log "STEP: check_postgres_running (docker compose exec postgres pg_isready)"
    log "STEP: pg_dump (running postgres -> db.sql, never a stopped DB)"
    log "STEP: copy_config (.env, docker-compose.yml, nginx/, VERSION)"
    log "STEP: record_images (docker compose images — tags + digests)"
    log "STEP: record_alembic (alembic current from /app/backend)"
    log "STEP: record_row_counts (read-only SELECT count(*) — best effort)"
    log "STEP: write_manifest (manifest.json)"
    log "STEP: archive (tar.gz -> ${ARCHIVE})"
    log "STEP: verify (archive lists, db.sql non-empty, manifest parses)"
    log "STEP: prune (keep last 3 verified snapshots, never protected ones)"
    echo "SNAPSHOT_ID=${SNAPSHOT_ID}"
    echo "SNAPSHOT_PATH=${ARCHIVE}"
    exit 0
fi

mkdir -p "${SNAPSHOTS_DIR}"
if [[ -f "${ARCHIVE}" ]]; then
    echo "ERROR: snapshot already exists: ${ARCHIVE}" >&2
    exit 1
fi

# shellcheck disable=SC1091
set -a; [[ -f .env ]] && source .env; set +a
POSTGRES_USER="${POSTGRES_USER:-nnic}"
POSTGRES_DB="${POSTGRES_DB:-nnic}"

log "==> Snapshot ${SNAPSHOT_ID}"

# 1. Postgres must be running — pg_dump a RUNNING database only. -------
log "STEP: check_postgres_running"
if ! docker compose exec -T postgres pg_isready -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" >/dev/null 2>&1; then
    echo "ERROR: postgres is not running — refusing to snapshot a stopped DB" >&2
    exit 1
fi

# 2. Database dump ---------------------------------------------------------
log "STEP: pg_dump"
docker compose exec -T postgres pg_dump -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" \
    > "${WORK_DIR}/db.sql"
if [[ ! -s "${WORK_DIR}/db.sql" ]]; then
    echo "ERROR: pg_dump produced an empty file" >&2
    exit 1
fi
DB_BYTES="$(stat -c%s "${WORK_DIR}/db.sql")"
log "    db.sql: ${DB_BYTES} bytes"

# 3. Config snapshot ---------------------------------------------------------
# VERSION is captured as a FILE (not just the version string in the
# manifest): rollback must restore the file itself, otherwise the
# version endpoint keeps reporting the NEW version after a rollback
# (found at deploy verification 2026-11-28 — the manifest recorded
# the version but nothing restored VERSION).
log "STEP: copy_config"
cp .env "${WORK_DIR}/.env" 2>/dev/null || echo "    WARNING: no .env found to snapshot" >&2
cp docker-compose.yml "${WORK_DIR}/docker-compose.yml"
cp -r nginx "${WORK_DIR}/nginx" 2>/dev/null || true
cp VERSION "${WORK_DIR}/VERSION" 2>/dev/null || echo "    WARNING: no VERSION file found to snapshot" >&2

# 4. Image tags + digests ----------------------------------------------------
log "STEP: record_images"
if ! docker compose images --format json > "${WORK_DIR}/images.json" 2>/dev/null; then
    docker compose images > "${WORK_DIR}/images.json" 2>/dev/null || echo "[]" > "${WORK_DIR}/images.json"
fi

# 5. Alembic revision (best effort — backend may be down) -------------------
log "STEP: record_alembic"
ALEMBIC_REVISION="unknown"
if docker compose exec -T backend sh -c "cd /app/backend && alembic current" \
        > "${WORK_DIR}/alembic-current.txt" 2>/dev/null; then
    # `alembic current` prints e.g. "0002_schedules_interval_cron (head)".
    ALEMBIC_REVISION="$(grep -oE '^[0-9a-zA-Z_]+' "${WORK_DIR}/alembic-current.txt" | head -n1 || true)"
    [[ -z "${ALEMBIC_REVISION}" ]] && ALEMBIC_REVISION="unknown"
fi
rm -f "${WORK_DIR}/alembic-current.txt"
if [[ "${ALEMBIC_REVISION}" == "unknown" ]]; then
    echo "    WARNING: could not read alembic revision (backend down?) — recorded as unknown; rollback will skip the downgrade step" >&2
fi
log "    alembic_revision: ${ALEMBIC_REVISION}"

# 6. Row counts (read-only, best effort — a missing table is null) ---------
log "STEP: record_row_counts"
ROW_COUNTS="{}"
counts_json="{"
first=true
for table in devices scans users ports; do
    count="$(docker compose exec -T postgres psql -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" \
        -tA -c "SELECT count(*) FROM ${table};" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "${count}" =~ ^[0-9]+$ ]]; then
        val="${count}"
    else
        val="null"
    fi
    if [[ "${first}" == true ]]; then first=false; else counts_json+=","; fi
    counts_json+="\"${table}\": ${val}"
done
counts_json+="}"
ROW_COUNTS="${counts_json}"
log "    row_counts: ${ROW_COUNTS}"

# 7. Manifest -----------------------------------------------------------------
log "STEP: write_manifest"
VERSION="unknown"
# VERSION file: first non-comment, non-empty line (the file has a
# header comment; `head -n1` would read the comment — WS1's VERSION).
if [[ -f VERSION ]]; then
    VERSION="$(grep -vE '^\s*#' VERSION | grep -vE '^\s*$' | head -n1 | tr -d '[:space:]')"
    [[ -n "${VERSION}" ]] || VERSION="unknown"
fi
python3 - "${WORK_DIR}/manifest.json" <<EOF
import json, sys
manifest = {
    "snapshot_id": "${SNAPSHOT_ID}",
    "created_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
    "version": "${VERSION}",
    "alembic_revision": "${ALEMBIC_REVISION}",
    "images": open("${WORK_DIR}/images.json").read(),
    "row_counts": json.loads('''${ROW_COUNTS}'''),
    "db_bytes": ${DB_BYTES},
}
with open(sys.argv[1], "w") as f:
    json.dump(manifest, f, indent=2)
EOF

# 8. Archive -------------------------------------------------------------------
log "STEP: archive"
# Ownership (found live 2026-11-28): the staging files were copied as
# root, so tar would record uid/gid 0 and a later restore would hand
# the tree root-owned files back. Chown the staging dir to the project
# owner BEFORE archiving (busybox tar has no --owner flag, so this is
# the portable way to record the right ownership in the archive).
fix_owner -R "${WORK_DIR}"
# VERSION is included only when it was captured (step 3) — tar would
# fail on a missing member, and the verify step below enforces its
# presence whenever the manifest recorded a version.
ARCHIVE_MEMBERS=(db.sql .env docker-compose.yml nginx manifest.json)
[[ -f "${WORK_DIR}/VERSION" ]] && ARCHIVE_MEMBERS+=(VERSION)
tar czf "${ARCHIVE}" -C "${WORK_DIR}" "${ARCHIVE_MEMBERS[@]}"
# The archive is the durable artifact; the working dir is removed by the trap.
fix_owner "${ARCHIVE}"
ARCHIVE_SHA="$(sha256sum "${ARCHIVE}" | cut -d' ' -f1)"
python3 - "${ARCHIVE}" "${ARCHIVE_SHA}" <<'EOF'
import json, sys, tarfile
archive, sha = sys.argv[1], sys.argv[2]
# Re-open the manifest inside the archive and stamp the sha256 in a
# sidecar file (manifest itself is already sealed inside the archive).
with open(archive + ".sha256", "w") as f:
    f.write(sha + "  " + archive.rsplit("/", 1)[-1] + "\n")
EOF
fix_owner "${ARCHIVE}.sha256"
log "    archive: ${ARCHIVE} ($(du -h "${ARCHIVE}" | cut -f1))"

# 9. Verify ----------------------------------------------------------------------
log "STEP: verify"
if ! tar tzf "${ARCHIVE}" >/dev/null 2>&1; then
    echo "ERROR: snapshot archive does not list cleanly — deleting it" >&2
    rm -f "${ARCHIVE}" "${ARCHIVE}.sha256"
    exit 1
fi
DB_IN_ARCHIVE="$(tar xzOf "${ARCHIVE}" db.sql | wc -c)"
if [[ "${DB_IN_ARCHIVE}" -eq 0 ]]; then
    echo "ERROR: db.sql inside the archive is empty — deleting snapshot" >&2
    rm -f "${ARCHIVE}" "${ARCHIVE}.sha256"
    exit 1
fi
if ! tar xzOf "${ARCHIVE}" manifest.json | python3 -c \
    "import json,sys; m=json.load(sys.stdin); assert m['snapshot_id']=='${SNAPSHOT_ID}'; assert m['alembic_revision']; assert 'row_counts' in m" 2>/dev/null; then
    echo "ERROR: manifest.json inside the archive is invalid — deleting snapshot" >&2
    rm -f "${ARCHIVE}" "${ARCHIVE}.sha256"
    exit 1
fi
# VERSION file must be in the archive whenever the manifest recorded a
# version — rollback restores the file from here (deploy fix 2026-11-28).
if [[ "${VERSION}" != "unknown" ]]; then
    if ! tar xzOf "${ARCHIVE}" VERSION 2>/dev/null | grep -q .; then
        echo "ERROR: VERSION file missing from the snapshot archive — deleting snapshot" >&2
        rm -f "${ARCHIVE}" "${ARCHIVE}.sha256"
        exit 1
    fi
fi
log "    verified: archive lists, db.sql ${DB_IN_ARCHIVE} bytes, manifest OK"

# 10. Retention pruning ------------------------------------------------------------
if [[ "${NO_PRUNE}" == false ]]; then
    log "STEP: prune"
    "${SCRIPT_DIR}/prune-snapshots.sh" || echo "    WARNING: prune-snapshots.sh failed — snapshot itself is fine" >&2
fi

echo "SNAPSHOT_ID=${SNAPSHOT_ID}"
echo "SNAPSHOT_PATH=${ARCHIVE}"
log "==> Snapshot ${SNAPSHOT_ID} complete"
