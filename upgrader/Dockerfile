# MosNIC upgrader image — python:3.12-alpine + docker CLI only.
# Stdlib-only service (http.server + hmac JWT verify), so there are no
# Python dependencies to install and the image stays small (target
# < 150 MB). The docker CLI is needed because the upgrade/rollback
# scripts drive the stack through `docker compose` / `docker exec`.
# Runs as root inside the container: it must talk to the Docker
# socket and run scripts that stop/start containers — that is the
# accepted tradeoff documented in UPGRADER_CONTRACT.md section 8
# (LAN-only, no host port, superadmin-JWT auth on every request).
FROM python:3.12-alpine
# bash + the compose plugin are REQUIRED, not optional (deploy fix
# 2026-11-28): the scripts have a `#!/usr/bin/env bash` shebang and
# drive the stack via `docker compose`. The original image installed
# only docker-cli + curl, so the first live operation failed instantly
# with "env: can't execute 'bash': No such file or directory" — and
# even with bash, `docker compose` answered "unknown command"
# (docker-cli alone ships no compose plugin). Nobody had ever run an
# operation inside this container before deploy verification.
RUN apk add --no-cache docker-cli docker-compose bash curl \
    && rm -rf /var/cache/apk/*
WORKDIR /app
# Scripts are bind-mounted from the project at runtime (compose
# mounts ./:/project), but copy them in too so the image is
# self-contained for `docker compose exec upgrader` debugging.
# Build context is the PROJECT ROOT (compose: context: ., dockerfile:
# ./upgrader/Dockerfile), so COPY paths are root-relative.
COPY upgrader/app.py upgrader/auth.py upgrader/ops.py ./
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8899
HEALTHCHECK --interval=15s --timeout=5s --retries=5 --start-period=10s \
  CMD wget -q --spider http://127.0.0.1:8899/health || exit 1
CMD ["python3", "/app/app.py"]
