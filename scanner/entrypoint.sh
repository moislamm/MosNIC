#!/bin/sh
# MosNIC scanner entrypoint: update Nuclei templates ONCE at container
# start, then hand over to the Celery scan worker.
#
# The templates live in the nnic_nuclei_templates volume (mounted at
# $NUCLEI_TEMPLATES_DIR, default /nuclei-templates) so scans never
# re-download them. The update is best-effort: if it fails (no
# internet, GitHub down) the container still starts and scans use
# whatever templates are already on the volume; a scan with NO
# templates at all fails loudly at scan time (see
# scanner/nuclei_runner.py ensure_templates) instead of silently
# running with an empty template set. Set NUCLEI_UPDATE_TEMPLATES=false
# to skip the update entirely (e.g. fully offline operation).
set -e

if [ "${NUCLEI_UPDATE_TEMPLATES:-true}" = "true" ]; then
    echo "[entrypoint] Updating Nuclei templates in ${NUCLEI_TEMPLATES_DIR:-/nuclei-templates} ..."
    # NOTE: `nuclei -update-templates` exits 0 even when the update
    # FAILS (e.g. GitHub API rate limit — seen 2026-11-28 on a shared
    # egress IP: "403 API rate limit exceeded ... [rate reset in
    # 17m41s]"). The exit code alone proves nothing, so success is
    # judged by templates actually being on disk afterwards.
    if timeout 600 nuclei -update-templates \
            -ud "${NUCLEI_TEMPLATES_DIR:-/nuclei-templates}" -silent 2>&1 \
        && find "${NUCLEI_TEMPLATES_DIR:-/nuclei-templates}" -name '*.yaml' -print -quit 2>/dev/null | grep -q .; then
        echo "[entrypoint] Nuclei templates up to date."
    else
        echo "[entrypoint] WARNING: nuclei template update failed or left no templates — scans will use existing templates (if any); a scan with no templates fails loudly at scan time. If this is a GitHub rate limit, retry later or set GITHUB_TOKEN (see .env.example)."
    fi
else
    echo "[entrypoint] NUCLEI_UPDATE_TEMPLATES=false — skipping template update."
fi

exec "$@"
