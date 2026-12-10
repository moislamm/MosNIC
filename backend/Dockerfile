# MosNIC backend image: python 3.12 + FastAPI.
# Build context is the PROJECT ROOT (see docker-compose.yml): backend/app
# imports scanner.nmap_runner and lazily imports worker.celery_app, so
# this image must contain backend/, scanner/ and worker/ — NOT a bare
# `COPY requirements.txt .` / `COPY app ./app` from a per-directory context.
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
# Keep the full backend/ package (not just app/): worker.celery_app
# imports `backend.app.config`, and scans.py resolves the project root
# from its own path — both need /app/backend, /app/scanner, /app/worker.
COPY backend ./backend
COPY scanner ./scanner
COPY worker ./worker
# VERSION file: backend/app/version.py reads /app/VERSION (repo root
# in the image layout). Without this the version endpoint reports
# "dev" live even though the tree's VERSION is 1.5.0 (found at deploy
# verification 2026-11-28 — no Dockerfile copied it).
COPY VERSION ./VERSION
RUN useradd -m -u 10001 mosnic && chown -R mosnic:mosnic /app \
    && mkdir -p /app/reports/scans /app/backups /app/snapshots /app/data/geo && chown -R mosnic:mosnic /app/reports /app/backups /app/snapshots /app/data/geo
# /app/snapshots: the disk guard in backend/app/services/snapshots.py
# stats this path (fail-closed to 0 free bytes when it is missing —
# Pass 2, 2026-11-28: every backend upgrade 409d "0 bytes free"
# with 19 GiB free on the host). The backend never writes snapshots
# here (the upgrader owns /project/snapshots); the directory exists
# only so the guard can stat the filesystem.
USER mosnic
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --retries=5 --start-period=20s \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=5)"
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
