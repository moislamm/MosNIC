#!/usr/bin/env bash
# MosNIC — healthcheck script
# Quick end-to-end health report: container states, nginx on :8080,
# backend /health on :8001, and postgres readiness on :5433.
#
# Usage:
#   ./scripts/healthcheck.sh
# Exit code 0 = everything healthy; non-zero = something is wrong
# (details printed; see docs/TROUBLESHOOTING.md).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

# shellcheck disable=SC1091
set -a; [[ -f .env ]] && source .env; set +a
HTTP_PORT="${HTTP_PORT:-8080}"
BACKEND_PORT="${BACKEND_PORT:-8001}"
POSTGRES_PORT="${POSTGRES_PORT:-5433}"
POSTGRES_USER="${POSTGRES_USER:-nnic}"
POSTGRES_DB="${POSTGRES_DB:-nnic}"

FAILURES=0
ok()   { echo "  [OK]   $1"; }
bad()  { echo "  [FAIL] $1"; FAILURES=$((FAILURES + 1)); }

echo "==> MosNIC healthcheck"
echo
echo "-- containers --"
docker compose ps || bad "docker compose ps failed"
echo
echo "-- nginx (http://localhost:${HTTP_PORT}/) --"
if curl -fsS -o /dev/null -m 10 "http://127.0.0.1:${HTTP_PORT}/"; then
    ok "nginx answers on :${HTTP_PORT}"
else
    bad "nginx does not answer on :${HTTP_PORT}"
fi
echo
echo "-- backend (http://localhost:${BACKEND_PORT}/health) --"
if curl -fsS -m 10 "http://127.0.0.1:${BACKEND_PORT}/health"; then
    echo
    ok "backend /health answers on :${BACKEND_PORT}"
else
    echo
    bad "backend /health does not answer on :${BACKEND_PORT}"
fi
echo
echo "-- postgres (pg_isready via container) --"
if docker compose exec -T postgres pg_isready -U "${POSTGRES_USER}" -d "${POSTGRES_DB}"; then
    ok "postgres is ready"
else
    bad "postgres is not ready"
fi
echo
echo "-- redis --"
if docker compose exec -T redis redis-cli ping | grep -q PONG; then
    ok "redis PONG"
else
    bad "redis did not PONG"
fi
echo
echo "-- celery workers --"
docker compose logs --tail=5 worker 2>/dev/null | grep -i "ready" >/dev/null \
    && ok "worker log shows ready" || echo "  [INFO] worker 'ready' not in last 5 log lines — check: docker compose logs worker"
docker compose logs --tail=5 nmap-scanner 2>/dev/null | grep -i "ready" >/dev/null \
    && ok "scanner log shows ready" || echo "  [INFO] scanner 'ready' not in last 5 log lines — check: docker compose logs nmap-scanner"

echo
if [[ "${FAILURES}" -eq 0 ]]; then
    echo "==> All checks passed."
else
    echo "==> ${FAILURES} check(s) FAILED — see docs/TROUBLESHOOTING.md"
    exit 1
fi
