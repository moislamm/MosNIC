# MosNIC Backend

FastAPI + SQLAlchemy 2.x + Celery + Redis. Python 3.12.
MosNIC version 1.30.10; Alembic head is revision `0047`.

The API surface is documented in
[../docs/API.md](../docs/API.md), and the live OpenAPI schema
at `/docs` on a running instance is authoritative. Deployment
is covered in [../docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md)
and the security model in
[../docs/SECURITY.md](../docs/SECURITY.md).

## Things not to regress

- `DATABASE_URL` must be `postgresql+psycopg2://` everywhere
  (psycopg v3 is not installed). `backend/app/config.py`
  rewrites a bare `postgresql://` defensively, and compose
  builds the containers' URL from the `POSTGRES_*` variables.
- `redis==6.4.0` and `packaging==26.4` are pinned in
  `requirements.txt` (Celery/kombu requirement).
- No hardcoded admin password anywhere. The first account
  (superadmin) is created only via `POST /api/v1/setup` when
  no users exist.
- Roles are `junior` / `senior` / `manager` / `superadmin`
  plus per-engine permission keys (`backend/app/permissions.py`);
  `admin` / `network_admin` / `readonly` are legacy aliases.
- `SECRET_KEY` signs the JWTs and derives the Fernet key for
  stored credentials/TOTP secrets. There is no separate
  `JWT_SECRET_KEY` or `FERNET_KEY`; rotating `SECRET_KEY`
  orphans stored credentials.
- Scan targets are not restricted to an RFC1918 allowlist:
  `ALLOWED_TARGET_NETWORKS` / `ALLOW_PUBLIC_TARGETS` are inert
  legacy settings. Always-blocked ranges (loopback, link-local,
  multicast, reserved) and the `MAX_SCAN_HOSTS` cap (default
  1024) are enforced in `backend/app/services/scope.py`;
  scope failures return `400`.
- Reports are PDF and CSV only.

## Run (dev)

```bash
cd backend
pip install -r requirements.txt
export DATABASE_URL=postgresql+psycopg2://nnic:nnic@localhost:5433/nnic
export REDIS_URL=redis://localhost:6379/0
uvicorn app.main:app --host 0.0.0.0 --port 8000
# docs: http://localhost:8000/docs
```

(For the full stack, use Docker Compose from the repository
root — see [../docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md).
Postgres is published on host port 5433 by default, the
backend on 8001.)

## Layout

- `app/api/v1/` — one router module per endpoint group
  (scans, devices, engines, Deep Discovery methods, syslog
  ingest, traffic, config drift, …). See
  [../docs/API.md](../docs/API.md) for the group list.
- `app/permissions.py` — roles and per-engine permission keys.
- `app/services/` — scope enforcement, credential vault,
  syslog/traffic/config-drift services, report generation.
- `alembic/` — migrations; head is `0047`. Apply with
  `alembic upgrade head` and `DATABASE_URL` set.
- `../scanner/` — Celery scan/engine workers (nmap and the
  other engine runners, flow listener).
- `../worker/` — Celery app for reports, notifications,
  schedules and the nightly jobs (vulnerability-data update,
  config-drift collection at 03:30 by default).

## Tests

```bash
pip install -r backend/requirements.txt pytest httpx
python -m pytest tests/ -v
```
