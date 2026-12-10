#!/usr/bin/env bash
# MosNIC — build a release bundle from the current tree
#
# A bundle is what the upgrader upgrades TO (UPGRADER_CONTRACT.md
# section 3, step 4): a tar.gz containing VERSION, manifest.json
# ({version, alembic_head, created_at}) and the source tree. The
# bundle never contains .env, snapshots/, backups/, releases/,
# .git, node_modules, dist or __pycache__.
#
# Usage:
#   ./scripts/make-bundle.sh [version]    # default: VERSION file (the
#                                           # single source of truth),
#                                           # fallback APP_VERSION from
#                                           # backend/app/config.py
# Output: releases/mosnic-<version>.tar.gz (path printed on stdout)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

# Ownership (found live 2026-11-28): this script may run as root (via the
# upgrader sidecar), but the bundle file it writes must stay owned by the
# project directory's owner (mosnic on the server) so mosnic can manage
# and delete it. See the same block in snapshot.sh / rollback.sh /
# upgrade.sh for the full story.
PROJECT_OWNER="$(stat -c '%u:%g' "${PROJECT_DIR}" 2>/dev/null || echo "")"
fix_owner() { [[ -n "${PROJECT_OWNER}" ]] && chown "${PROJECT_OWNER}" "$@" 2>/dev/null || true; }

VERSION="${1:-}"
if [[ -z "${VERSION}" ]]; then
    # VERSION file first (single source of truth; first non-comment,
    # non-empty line — the file has a header comment), then config.
    if [[ -f VERSION ]]; then
        VERSION="$(grep -vE '^\s*#' VERSION | grep -vE '^\s*$' | head -n1 | tr -d '[:space:]' || true)"
    fi
    if [[ -z "${VERSION}" ]]; then
        VERSION="$(grep -oE 'APP_VERSION: str = "[^"]+"' backend/app/config.py | grep -oE '"[^"]+"$' | tr -d '"' || true)"
    fi
    [[ -n "${VERSION}" ]] || VERSION="1.0.0"
fi

RELEASES_DIR="${PROJECT_DIR}/releases"
mkdir -p "${RELEASES_DIR}"
BUNDLE="${RELEASES_DIR}/mosnic-${VERSION}.tar.gz"
STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

# alembic_head: live revision if the backend is up, else the newest
# migration file in the tree (deploy-time `alembic current` is the
# authority; the upgrade health check only enforces a non-empty head).
ALEMBIC_HEAD=""
if docker compose exec -T backend sh -c "cd /app/backend && alembic current" 2>/dev/null \
    | grep -oE '^[0-9a-zA-Z_]+' | head -n1 > "${STAGE}/head.txt" 2>/dev/null; then
    ALEMBIC_HEAD="$(head -n1 "${STAGE}/head.txt" || true)"
fi
if [[ -z "${ALEMBIC_HEAD}" ]]; then
    ALEMBIC_HEAD="$(ls backend/alembic/versions/*.py 2>/dev/null | sort | tail -n1 | xargs -n1 basename 2>/dev/null | cut -d_ -f1 || echo unknown)"
    echo "    (backend not reachable — alembic_head ${ALEMBIC_HEAD} taken from the newest migration file)" >&2
fi

echo "${VERSION}" > "${STAGE}/VERSION"
python3 - "${STAGE}/manifest.json" "${VERSION}" "${ALEMBIC_HEAD}" <<'EOF'
import json, sys
from datetime import datetime, timezone
with open(sys.argv[1], "w") as f:
    json.dump({"version": sys.argv[2], "alembic_head": sys.argv[3],
               "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds")},
              f, indent=2)
EOF

# FRONTEND BUILD GATE (2026-12-02, 1.18.1 lesson): the 1.18.1 bundle
# failed on the server because `npm run build` (tsc -b && vite build)
# died with TS2367 in exportSyslogIngestRollups — a bug the backend
# pytest suite never typechecks, and both 1.18.0 attempts died at the
# syslog probe first, so the frontend failure was masked until the
# probe was fixed. The bundle must never be built from a tree whose
# frontend does not typecheck. When the local toolchain is present
# (frontend/node_modules), run the build here and REFUSE to bundle
# on failure. When it is absent (e.g. the upgrader sidecar on the
# server, where node_modules is never deployed and the Docker image
# build is the check), warn and continue.
if [[ -x frontend/node_modules/.bin/tsc && -f frontend/package.json ]]; then
    echo "Frontend gate: running npm run build (tsc + vite)..."
    (cd frontend && npm run build) || {
        echo "ERROR: frontend build failed — refusing to bundle (see above)" >&2
        exit 1
    }
    echo "Frontend gate: build green."
else
    echo "Frontend gate: node_modules toolchain absent — SKIPPED (Docker image build is the check here)" >&2
fi

# Stage the tree (excluding secrets, state and build artifacts), then
# archive it with VERSION + manifest.json at the top level.
# The staged tree's own VERSION file is OVERWRITTEN with the target
# version (deploy fix 2026-11-28): the tree copy carries the tree's
# VERSION, and tar lists the top-level VERSION first — on extract the
# later ./VERSION entry would otherwise win and install the OLD
# version while the manifest claims the new one, so a
# `make-bundle.sh 1.5.1` bundle used to deploy as 1.5.0.
mkdir -p "${STAGE}/tree"
# NOTE (Pass 2, 2026-11-28): exclude the tree-root manifest.json —
# the bundle's own top-level manifest.json extracts into the tree
# root on upgrade, so without this exclusion the NEXT bundle would
# stage it as ./manifest.json and it would SHADOW the real manifest
# on extract (the first 1.6.1 upgrade read alembic_head 0016 from a
# stale 1.5.1 tree-root manifest that had been bundled this way).
tar --exclude='.git' --exclude='snapshots' --exclude='backups' \
    --exclude='releases' --exclude='.env' --exclude='node_modules' \
    --exclude='dist' --exclude='__pycache__' --exclude='*.pyc' \
    --exclude='.venv' --exclude='data/geo' --exclude='./data/geo' \
    --exclude='./manifest.json' --exclude='manifest.json' \
    -cf - . | tar -xf - -C "${STAGE}/tree"
printf '%s\n' "${VERSION}" > "${STAGE}/tree/VERSION"
tar czf "${BUNDLE}" -C "${STAGE}" VERSION manifest.json -C "${STAGE}/tree" .
fix_owner "${BUNDLE}"
echo "Bundle written: ${BUNDLE} ($(du -h "${BUNDLE}" | cut -f1), alembic_head ${ALEMBIC_HEAD})"
