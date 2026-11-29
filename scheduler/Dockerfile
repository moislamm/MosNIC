FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY backend ./backend
COPY scanner ./scanner
COPY worker ./worker
COPY scheduler ./scheduler
RUN useradd -m -u 10001 mosnic && chown -R mosnic:mosnic /app
USER mosnic
# Celery Beat — checks DB-driven schedules every 60s (see worker/tasks.py).
CMD ["celery", "-A", "worker.celery_app", "beat", "--loglevel=info"]
