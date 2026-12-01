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

# 1.10.0 engine version probes (best-effort, never fatal — the
# container must still start if a probe is noisy; a missing binary
# fails loudly at run time instead, naming the Dockerfile).
# masscan --version exits 1 (upstream quirk) and onesixtyone -h
# exits non-zero, so both are probed tolerantly.
for _bin in theHarvester amass whatweb nikto gobuster ffuf snmpwalk zmap; do
    if command -v "$_bin" >/dev/null 2>&1; then
        echo "[entrypoint] engine present: $_bin"
    else
        echo "[entrypoint] WARNING: engine binary missing: $_bin (rebuild the scanner image)"
    fi
done
command -v masscan >/dev/null 2>&1 && echo "[entrypoint] engine present: masscan" || echo "[entrypoint] WARNING: engine binary missing: masscan (rebuild the scanner image)"
command -v onesixtyone >/dev/null 2>&1 && echo "[entrypoint] engine present: onesixtyone" || echo "[entrypoint] WARNING: engine binary missing: onesixtyone (rebuild the scanner image)"

exec "$@"
