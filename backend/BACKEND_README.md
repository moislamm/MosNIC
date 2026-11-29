# MosNIC Backend — Nmap Network Intelligence Centre

FastAPI + SQLAlchemy 2.x + Celery + Redis. Python 3.12.
**No frontend, docker-compose, nginx or scripts here** — other agents own those.

## Hard lessons (do not regress)
- `DATABASE_URL` must be `postgresql+psycopg2://` everywhere (psycopg v3 is NOT installed).
  `backend/app/config.py` rewrites a bare `postgresql://` defensively.
- `redis==6.4.0` and `packaging==26.4` are pinned in every `requirements.txt`
  (Celery/kombu requirement).
- No hardcoded admin password anywhere. The first admin is created only via
  `POST /api/v1/setup` when no users exist.

## Run (dev)
```bash
cd backend
pip install -r requirements.txt
export DATABASE_URL=postgresql+psycopg2://nnic:nnic@localhost:5432/nnic
export REDIS_URL=redis://localhost:6379/0
uvicorn app.main:app --host 0.0.0.0 --port 8000
# docs: http://localhost:8000/docs
```

## Env vars
| Var | Default | Notes |
|---|---|---|
| `DATABASE_URL` | `postgresql+psycopg2://nnic:nnic@localhost:5432/nnic` | psycopg2 only |
| `REDIS_URL` / `CELERY_BROKER_URL` / `CELERY_RESULT_BACKEND` | `redis://localhost:6379/0` (results `/1`) | |
| `SECRET_KEY` | change-me… | JWT HS256 signing — set in prod |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | `60` | |
| `CORS_ORIGINS` | `http://localhost:3000,http://localhost:8080` | frontend origin |
| `ALLOWED_TARGET_NETWORKS` | `127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` | private+loopback only; public targets rejected unless added |
| `MAX_CONCURRENT_SCANS` | `3` | enforced in `POST /api/v1/scans` |
| `NMAP_PATH` | `nmap` | |
| `SCAN_OUTPUT_DIR` / `REPORTS_DIR` | `/tmp/mosnic/scans` / `/tmp/mosnic/reports` | |
| `SMTP_HOST/PORT/USER/PASSWORD/FROM` | (empty) | email notifications |

## Endpoints (base `/api/v1`, JWT Bearer unless noted)
- `GET /health`, `GET /api/v1/health` → `{"status":"ok"}`
- Setup: `POST /setup` (first admin only), `GET /setup/status`
- Auth: `POST /auth/login` (OAuth2 form, 30/min rate limit, lockout 5 fails/15 min),
  `GET /auth/me`, `POST /auth/logout`, `POST /auth/change-password`
- `GET /dashboard/stats`
- Scans: `POST /scans` (201, 20/min), `GET /scans`, `GET /scans/{id}`,
  `POST /scans/{id}/cancel`, `POST /scans/{id}/restart`, `GET /scans/{id}/output`,
  `WS /ws/scans/{id}` (JSON progress + live_output lines)
- Devices: `GET /devices`, `GET /devices/{id}`, `PATCH /devices/{id}`,
  `GET /devices/{id}/history`, `GET /devices/{id}/ports`
- `GET /ports`, `GET /services` (grouped counts)
- Profiles: `GET/POST /profiles`, `GET/PUT/DELETE /profiles/{id}` — 8 built-ins seeded on startup
- Schedules: `GET/POST/PUT/DELETE /schedules`, `POST /schedules/{id}/run-now`, `GET /schedules/{id}/runs`
- Reports: `GET/POST /reports`, `GET /reports/{id}/download?format=pdf|csv|xlsx|json|xml`
  (real exports: reportlab / openpyxl / csv / json / xml)
- Users (Admin only): `GET/POST/PUT/DELETE /users`
- `GET /logs`, `GET/PUT /settings`, `GET /system/health`,
  `GET/POST /notifications/settings`, `POST /notifications/test`

## Scanner (`../scanner/`)
Real nmap only. `nmap_runner.py` builds argv as a **list** (never `shell=True`),
validates targets with `ipaddress` + allowlist, whitelists NSE scripts and
extra flags, rejects `-o*` / `--script-args` from users, runs
`nmap -oX <tmp> -v …`, streams stdout to Redis `mosnic:scan:{id}` + DB
`live_output`, stores PID for cancel, parses XML and upserts Device/Port
rows with DeviceHistory events (new host, host lost, port opened/closed,
service/OS change).

## Worker / Scheduler (`../worker/`, `../scheduler/`)
- `worker/celery_app.py` — Celery app, queues `scans` / `reports` / `notifications`;
  tasks are imported there so Beat registers them (unregistered periodic
  tasks are silently discarded — a lesson from an earlier project).
- Tasks: `run_scan`, `run_scheduled_scan`, `generate_report`, `send_notification`,
  `check_schedules` (Beat, every 60 s).
- `scheduler/scheduler.py` — DB-driven due-schedule checker; advances
  `next_run`, skips overlapping runs unless `allow_overlap`.

## Tests
```bash
pip install -r backend/requirements.txt pytest httpx
python -m pytest tests/ -v   # SQLite, no Docker/Redis/nmap needed (nmap test skipped if absent)
```
Alembic: `backend/alembic/` — revision `0001` creates all tables;
`alembic upgrade head` with `DATABASE_URL` set.
