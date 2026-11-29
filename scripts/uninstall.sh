#!/usr/bin/env bash
# MosNIC — uninstall script
# Stops the stack and (with confirmation) removes containers, networks
# and named volumes. Backups are KEPT by default.
#
# Usage:
#   ./scripts/uninstall.sh                 # keep ./backups (asks to confirm)
#   ./scripts/uninstall.sh --delete-backups  # also delete ./backups (asks twice)
#   ./scripts/uninstall.sh --force         # skip the first confirmation
#
# WARNING: removing volumes deletes the database and scan history.
# Take a backup first: ./scripts/backup.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

FORCE=false
DELETE_BACKUPS=false
for arg in "$@"; do
    case "${arg}" in
        --force) FORCE=true ;;
        --delete-backups) DELETE_BACKUPS=true ;;
        *)
            echo "Usage: $0 [--force] [--delete-backups]" >&2
            exit 1
            ;;
    esac
done

if [[ "${FORCE}" != true ]]; then
    echo "WARNING: This will stop MosNIC and DELETE its containers,"
    echo "         networks and named volumes (database + scan history)."
    echo "         ./backups/ is kept unless --delete-backups is given."
    read -r -p "Type UNINSTALL to continue: " answer
    if [[ "${answer}" != "UNINSTALL" ]]; then
        echo "Aborted."
        exit 1
    fi
fi

echo "==> Stopping stack and removing containers/networks/volumes..."
docker compose down -v

if [[ "${DELETE_BACKUPS}" == true ]]; then
    echo "WARNING: --delete-backups was given. This deletes ./backups/ permanently."
    read -r -p "Type DELETE-BACKUPS to confirm: " answer2
    if [[ "${answer2}" != "DELETE-BACKUPS" ]]; then
        echo "Backups kept. Aborting backup deletion (stack is already down)."
        exit 0
    fi
    echo "==> Deleting ./backups/..."
    rm -rf "${PROJECT_DIR}/backups"
else
    echo "    ./backups/ kept at ${PROJECT_DIR}/backups"
fi

echo "==> MosNIC uninstalled. Images were left in place; remove with:"
echo "    docker image rm mosnic-backend:1.0 mosnic-scanner:1.0 mosnic-worker:1.0 mosnic-frontend:1.0"
echo "    docker builder prune -af   # reclaim disk if needed"
