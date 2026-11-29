#!/usr/bin/env bash
# MosNIC — prune old snapshots (retention)
#
# Rule (UPGRADER_CONTRACT.md section 5/7):
#   * Keep at least the LAST 3 VERIFIED snapshots.
#   * Older archives are pruned ONLY after a newer snapshot has
#     verified good (this script is called by snapshot.sh AFTER
#     verification, and by upgrade.sh after a successful upgrade).
#   * NEVER prune an id listed in snapshots/.protected (written when
#     an upgrade starts, removed when it finishes or rolls back), nor
#     any snapshot an in-progress operation references (any id that
#     appears in snapshots/operations/*.log for an operation whose
#     RESULT line is not yet terminal — checked here by scanning the
#     logs for the id).
#   * An archive counts as verified only if it lists cleanly and its
#     manifest.json parses with the required fields.
#
# Usage:
#   ./scripts/prune-snapshots.sh [--keep N] [--dry-run]
#   KEEP env var overrides the default of 3.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

KEEP="${KEEP:-3}"
DRY_RUN=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --keep) KEEP="${2:-3}"; shift 2 ;;
        --keep=*) KEEP="${1#--keep=}"; shift ;;
        --dry-run) DRY_RUN=true; shift ;;
        *) echo "ERROR: unknown argument: $1" >&2; exit 1 ;;
    esac
done

SNAPSHOTS_DIR="${PROJECT_DIR}/snapshots"
PROTECTED_FILE="${SNAPSHOTS_DIR}/.protected"
mkdir -p "${SNAPSHOTS_DIR}"

log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"; }

if [[ "${DRY_RUN}" == true ]]; then
    log "DRY-RUN prune-snapshots — keep last ${KEEP} verified, never protected/in-progress"
    log "STEP: list_archives (snapshots/snap-*.tar.gz, newest first)"
    log "STEP: verify_each (tar tzf + manifest.json parses)"
    log "STEP: skip_protected (snapshots/.protected + ids in unfinished operation logs)"
    log "STEP: delete_older (only archives beyond the newest ${KEEP} verified)"
    exit 0
fi

# Protected ids: explicit file + ids referenced by unfinished operations.
declare -A PROTECTED=()
if [[ -f "${PROTECTED_FILE}" ]]; then
    while IFS= read -r line || [[ -n "${line}" ]]; do
        [[ -n "${line}" ]] && PROTECTED["${line}"]=1
    done < "${PROTECTED_FILE}"
fi
# An operation log that has no terminal RESULT line is in progress;
# any snapshot id it mentions must not be pruned.
if [[ -d "${SNAPSHOTS_DIR}/operations" ]]; then
    for op_log in "${SNAPSHOTS_DIR}"/operations/*.log; do
        [[ -f "${op_log}" ]] || continue
        if ! grep -qE "RESULT: (succeeded|failed|auto_rolled_back|failed-rollback)" "${op_log}" 2>/dev/null; then
            while IFS= read -r sid; do
                [[ -n "${sid}" ]] && PROTECTED["${sid}"]=1
            done < <(grep -oE "snap-[A-Za-z0-9._-]+" "${op_log}" 2>/dev/null || true)
        fi
    done
fi

verified=()
# Newest first (ls -t); a glob with no match must not error (pipefail lesson).
shopt -s nullglob
archives=( "${SNAPSHOTS_DIR}"/snap-*.tar.gz )
shopt -u nullglob
if [[ "${#archives[@]}" -eq 0 ]]; then
    log "No snapshots to prune."
    exit 0
fi
# Sort newest-first by mtime.
mapfile -t sorted < <(ls -1t "${archives[@]}")
for archive in "${sorted[@]}"; do
    base="$(basename "${archive}" .tar.gz)"
    if tar tzf "${archive}" >/dev/null 2>&1 \
        && tar xzOf "${archive}" manifest.json 2>/dev/null | python3 -c \
            "import json,sys; m=json.load(sys.stdin); assert m['snapshot_id']; assert m['alembic_revision']" 2>/dev/null; then
        verified+=("${archive}")
    else
        log "    WARNING: ${archive} fails verification — leaving it in place (never prune an unverified snapshot blindly)" >&2
    fi
done

log "Verified snapshots: ${#verified[@]} (keeping newest ${KEEP})"
kept=0
for archive in "${verified[@]}"; do
    kept=$((kept + 1))
    base="$(basename "${archive}" .tar.gz)"
    if [[ "${kept}" -le "${KEEP}" ]]; then
        log "    keep ${base}"
        continue
    fi
    if [[ -n "${PROTECTED[${base}]:-}" ]]; then
        log "    keep ${base} (protected — upgrade/operation in progress)"
        continue
    fi
    log "    prune ${base}"
    rm -f "${archive}" "${archive}.sha256"
done
log "Prune complete."
