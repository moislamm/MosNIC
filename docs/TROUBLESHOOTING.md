# MosNIC — Troubleshooting

Common failures, their causes, and the fix. Most of these were
learned the hard way — check here first.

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
redis-py ≥ 6.1. Both bite on first boot if the pins are wrong.

**Fix:** pin `redis>=6.4.0` (e.g. `redis==6.4.0`) and add
`packaging==26.4` to the worker, scanner and scheduler
requirements. Rebuild: `docker compose up -d --build worker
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

## 5. Tailscale SSH sessions drop after ~30 s

**Symptom:** long commands (builds, installs) get killed mid-run
over the Tailscale SSH proxy.

**Fix:** run them detached and poll the log with short commands:

```bash
setsid nohup ./install.sh > /tmp/mosnic-install.log 2>&1 &
tail -n 50 /tmp/mosnic-install.log        # short, safe commands
docker compose ps                       # short status checks
```

Never leave a `docker compose up --build` attached to a proxied
SSH session.

## 6. Disk full / builds failing for space

**Symptom:** `no space left on device`, image pulls fail, builds
abort. The server disk is 15 GB total with ~4.3 GB free.

**Fix:**

```bash
df -h /
docker image prune -f
docker builder prune -af
docker system df
```

`update.sh` prunes the builder cache after every upgrade.
Do not keep old images around (`docker images` — remove
superseded `mosnic-*:1.0` builds). Keep `backups/` copied off-host
and pruned (retention 7 by default).

## 7. Port already in use

**Symptom:** `Bind for 0.0.0.0:80 failed: port is already allocated`
(or 443 / 3000 / 8000 / 5432).

**Cause:** another service already owns the port MosNIC wants
(commonly 80, 443, 3000, 8000 or 5432 on a shared host).
MosNIC defaults to 8080 / 8443 / 3001 / 8001 / 5433 to avoid the
common ones.

**Fix:** check `.env` — `HTTP_PORT=8080`, `HTTPS_PORT=8443`,
`FRONTEND_PORT=3001`, `BACKEND_PORT=8001`, `POSTGRES_PORT=5433`.
Find the culprit with `ss -ltnp | grep :<port>` and confirm it is
an expected service, not a stray MosNIC one
(`docker ps --format '{{.Names}} {{.Ports}}'`).

## 8. Scans fail with permission errors / no results

**Symptom:** nmap errors like `Operation not permitted`,
`SYN scan needs root`, or OS detection silently returns nothing.

**Cause:** the scanner needs raw-socket capabilities.

**Fix:** only the `nmap-scanner` service gets them:
`cap_add: [NET_RAW, NET_ADMIN]` in compose. Never add
`privileged: true` — it is not needed and violates least
privilege. Verify with:
`docker compose exec nmap-scanner capsh --print | grep -i cap_net`
and check scanner logs: `docker compose logs -f nmap-scanner`.

Also check the target is inside `ALLOWED_TARGET_NETWORKS`
(default: RFC1918 + loopback). Out-of-allowlist targets are
refused by the backend with 403 before any packet is sent —
that is by design, not a bug (see docs/SECURITY.md).

## 9. Scan stuck in "running" forever

**Symptom:** a scan never completes; no results appear.

**Checks:**
- `docker compose logs nmap-scanner` — is the Celery worker
  alive and consuming the `scans` queue?
- `docker compose exec redis redis-cli llen scans` / check the
  broker: `docker compose exec worker celery -A worker.celery_app inspect active`
- `SCAN_TIMEOUT_SECONDS` (default 3600) kills a scan after an
  hour; if scans legitimately need longer, raise it in `.env`.
- A scan of a large range (e.g. /16) with OS detection is slow by
  nature — prefer smaller ranges and the "quick" profile first.

## 10. 401 / 403 from the API

- **401:** no (or expired) token. Log in again and send
  `Authorization: Bearer <token>` (see docs/API.md).
- **403 on a scan target:** target outside
  `ALLOWED_TARGET_NETWORKS` — widen the allowlist in `.env`
  deliberately, or scan an in-range target.
- **403 on an admin endpoint:** your user lacks the admin role;
  use the admin account created in the setup wizard.

## 11. "Cannot connect to the Docker daemon"

Either Docker is not installed/running
(`sudo systemctl enable --now docker`) or your user is not in
the `docker` group (`sudo usermod -aG docker $USER`, then log
out and back in). Re-run `./install.sh` afterwards.

## 12. Alembic / migration errors after an upgrade

```bash
docker compose logs backend | grep -i alembic
docker compose exec backend alembic current
docker compose exec backend alembic upgrade head
```

If a migration fails midway, restore the pre-upgrade backup
`update.sh` took: `./scripts/restore.sh backups/mosnic-backup-<ts>.tar.gz`
