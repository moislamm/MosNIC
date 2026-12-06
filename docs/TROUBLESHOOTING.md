# MosNIC — Troubleshooting

Common failures, their causes, and the fix — check here first.
For install and ports see [DEPLOYMENT.md](DEPLOYMENT.md); for
the security model see [SECURITY.md](SECURITY.md).

## First: where to look

```bash
docker compose ps                       # which services are up / (healthy) / restarting
docker compose logs --tail=100 backend  # backend errors
docker compose logs --tail=100 nmap-scanner
docker compose logs --tail=100 worker scheduler
docker compose logs --tail=100 postgres redis
./scripts/healthcheck.sh                # one-shot end-to-end check
```

## 1. postgres exits (1) on a fresh volume — the PGDATA pitfall

**Symptom:** `mosnic-postgres` exits immediately; logs mention
`initdb` / data directory errors.

**Cause:** PostgreSQL 18 moved PGDATA to
`/var/lib/postgresql/18/docker` and expects the volume at
`/var/lib/postgresql`. If the volume is mounted at
`/var/lib/postgresql/data` (the pre-18 convention), postgres 18
refuses the old-format data and exits (1).

**Fix:** the compose file already mounts
`nnic_pgdata:/var/lib/postgresql` with
`PGDATA=/var/lib/postgresql/18/docker`. If you ever see this
failure, check the mount — never "fix" it by pointing the volume
at `.../data`. If a bad volume already exists and is empty, remove
it (`docker compose down -v` — **destroys data**; back up first)
and `up -d` again.

## 2. Backend / worker / scanner crash-loop: `No module named 'psycopg'`

**Symptom:** `ModuleNotFoundError: No module named 'psycopg'`
in `app/database.py` at `create_engine(...)`.

**Cause:** `DATABASE_URL` uses bare `postgresql://`, so SQLAlchemy
defaults to the psycopg (v3) driver, which is not installed. The
images ship `psycopg2-binary` only.

**Fix:** `DATABASE_URL` must be
`postgresql+psycopg2://…` everywhere — in `.env` and in the
compose environment blocks. No rebuild needed after changing
`.env`: `docker compose up -d` picks it up. `install.sh` refuses
to start with a bare `postgresql://` URL.

## 3. Worker / scanner crash-loop: kombu Redis version errors

**Symptom:** `kombu.exceptions.VersionMismatch: Redis transport
requires redis-py >= 6.1.0` or `ModuleNotFoundError: No module
named 'packaging'`.

**Cause:** kombu's Redis transport imports `packaging` and needs
redis-py ≥ 6.1.

**Fix:** verify the pins are present — `redis==6.4.0` and
`packaging==26.4` are already pinned in
`backend/requirements.txt` (kept in sync in the scanner/worker
requirements). If a requirements file has lost them, restore
the pins and rebuild: `docker compose up -d --build worker
nmap-scanner scheduler`.

## 4. Frontend / nginx report (unhealthy) but serve 200s

**Symptom:** `docker compose ps` shows frontend/nginx
`(unhealthy)` while `curl http://…:8080/` returns 200.

**Cause:** the healthcheck used `http://localhost:80/`; busybox
`wget` resolves `localhost` to `::1` first and nginx listens on
IPv4 only.

**Fix:** healthchecks in this compose file already use
`http://127.0.0.1:80/`. If you write a new healthcheck, use
`127.0.0.1`, never `localhost`. (The backend healthcheck uses
Python urllib against `localhost:8000` — Python resolves that to
IPv4 first, so it is unaffected.)

## 5. Disk full / builds failing for space

**Symptom:** `no space left on device`, image pulls fail, builds
abort. The ZAP and Metasploit services are active by default
and their images are large, so a fresh install needs several
GB of free disk.

**Fix:**

```bash
df -h /
docker image prune -f
docker builder prune -af
docker system df
```

`update.sh` prunes the builder cache after every upgrade.
Keep `backups/` copied off-host and pruned (retention 7 by
default; archives contain `.env`).

## 6. Port already in use

**Symptom:** `Bind for 0.0.0.0:8080 failed: port is already allocated`
(or another MosNIC port).

**Cause:** another service on the host already owns one of
MosNIC's default ports (8080, 8443, 3001, 8001, 5433, 5514,
6514, or UDP 2055/6343/4739).

**Fix:** change the clashing port in `.env` (`HTTP_PORT`,
`HTTPS_PORT`, `FRONTEND_PORT`, `BACKEND_PORT`,
`POSTGRES_PORT`) and re-run `docker compose up -d`. Find the
culprit with `ss -ltnp | grep :<port>` (or `ss -lunp` for UDP)
and confirm it is not a stray MosNIC container
(`docker ps --format '{{.Names}} {{.Ports}}'`). Full port
table: [DEPLOYMENT.md](DEPLOYMENT.md) §2.

## 7. Scans fail with permission errors / no results

**Symptom:** nmap errors like `Operation not permitted`,
`SYN scan needs root`, or OS detection silently returns nothing.

**Cause:** the scanner needs raw-socket capabilities.

**Fix:** only the `nmap-scanner` service gets them:
`cap_add: [NET_RAW, NET_ADMIN]` in compose. Never add
`privileged: true` — it is not needed and violates least
privilege. Verify with:
`docker compose exec nmap-scanner capsh --print | grep -i cap_net`
and check scanner logs: `docker compose logs -f nmap-scanner`.

Also check the target itself: loopback, link-local, multicast
and reserved addresses are always blocked, and a scan is
capped at 1024 expanded hosts by default (`max_scan_hosts` in
Settings). Scope failures return `400` before any packet is
sent — that is by design, not a bug. There is no RFC1918
allowlist: `ALLOWED_TARGET_NETWORKS` is an inert legacy
setting (see [SECURITY.md](SECURITY.md) §1).

## 8. Scan stuck in "running" forever

**Symptom:** a scan never completes; no results appear.

**Checks:**
- `docker compose logs nmap-scanner` — is the Celery worker
  alive and consuming the `scans` queue?
- `docker compose exec redis redis-cli llen scans` / check the
  broker: `docker compose exec worker celery -A worker.celery_app inspect active`
- Note `SCAN_TIMEOUT_SECONDS` is a reserved variable that no
  service reads — setting it in `.env` has no effect and will
  not kill or extend a scan.
- A scan of a large range (e.g. /16) with OS detection is slow by
  nature — prefer smaller ranges and the "quick" profile first.

## 9. 400 / 401 / 403 from the API

- **400 on a scan target:** scope failure — a blocked range
  (loopback/link-local/multicast/reserved), more than the
  host cap (default 1024), or an unresolvable/invalid target.
  There is no allowlist to widen; `ALLOWED_TARGET_NETWORKS`
  is inert (see [SECURITY.md](SECURITY.md) §1).
- **401:** no (or expired) token. Log in again and send
  `Authorization: Bearer <token>` (see [API.md](API.md)).
- **403 on an endpoint:** your role lacks the permission key
  that endpoint requires. Roles are junior (view), senior
  (+ run/manage engines), manager (+ users/approvals) and
  superadmin (everything); legacy `admin`/`network_admin`/
  `readonly` are aliases. Ask a manager/superadmin to adjust
  your role.

## 10. "Cannot connect to the Docker daemon"

Either Docker is not installed/running
(`sudo systemctl enable --now docker`) or your user is not in
the `docker` group (`sudo usermod -aG docker $USER`, then log
out and back in). Re-run `./install.sh` afterwards.

## 11. Alembic / migration errors after an upgrade

```bash
docker compose logs backend | grep -i alembic
docker compose exec backend alembic current
docker compose exec backend alembic upgrade head
```

If a migration fails midway, restore the pre-upgrade backup
`update.sh` took: `./scripts/restore.sh backups/mosnic-backup-<ts>.tar.gz`
