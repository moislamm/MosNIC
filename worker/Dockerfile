FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY backend ./backend
COPY scanner ./scanner
COPY worker ./worker
COPY scheduler ./scheduler
# VERSION file: backend/app/version.py reads /app/VERSION (repo root
# in the image layout). Without this the version endpoint reports
# "dev" live even though the tree's VERSION is 1.5.0 (found at deploy
# verification 2026-11-28 — no Dockerfile copied it).
COPY VERSION ./VERSION
RUN useradd -m -u 10001 mosnic && chown -R mosnic:mosnic /app \
    && mkdir -p /app/reports/scans /app/backups /app/data/geo && chown -R mosnic:mosnic /app/reports /app/backups /app/data/geo
USER mosnic
CMD ["celery", "-A", "worker.celery_app", "worker", "--loglevel=info"]
