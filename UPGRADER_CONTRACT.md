# MosNIC Upgrader Contract — v1 (Workstream 2, 2026-11-28)

The single contract between the **upgrader sidecar** (workstream 2, this
file's author), the **backend snapshot/upgrade API** (workstream 1), and
the **frontend** upgrade/rollback UI. Workstream 1 also reads/writes
this file: if a later edit conflicts with the implementation, the
implementation in `upgrader/` + `scripts/` wins and this file must be
updated in the same change — never let the contract drift from the code
(`tests/test_upgrader_contract.py` checks the endpoint list both ways).

## 0. The core guarantee

**Rollback must be possible even if the new backend is broken.**

That is achieved by three independent facts, none of which depends on
the backend container:

1. The `upgrader` is a separate compose service with its own tiny
   image. It talks to Docker directly through `/var/run/docker.sock`
   and runs the upgrade/rollback shell scripts. It never imports
   backend code and never calls the backend to do its own work.
2. nginx routes `/upgrader/` **directly** to the upgrader
   (`http://upgrader:8899/`), bypassing the backend entirely. The
   frontend normally calls the backend, which proxies to the
   upgrader — but when backend calls fail, the frontend falls back
   to the direct nginx route with the same JWT. A broken backend
   therefore cannot trap the user on a broken release.
3. Auth does not depend on the backend being up either: the upgrader
   validates the JWT signature itself with the shared `SECRET_KEY`
   from `.env` (see §2). A token issued before the upgrade stays
   valid for rollback afterwards (same secret, same `sub`).

## 1. Endpoints (upgrader listens on internal port 8899, NO host port)

Base URL inside the Docker network: `http://upgrader:8899`.
Public path (via nginx, same host/port as the app): `/upgrader/` —
nginx strips the prefix, so `POST /upgrader/upgrade` reaches the
upgrader as `POST /upgrade`. The backend proxy (workstream 1) must
preserve the same paths (e.g. `POST /api/v1/admin/upgrade` →
`POST http://upgrader:8899/upgrade`).

| Method & path | Auth | Request body (JSON) | Success | Notes |
|---|---|---|---|---|
| `GET /health` | none | — | `200 {"status":"ok","service":"upgrader"}` | Liveness only; used by compose healthcheck. |
| `POST /upgrade` | superadmin JWT | `{"bundle_path": string, "target_version": string, "snapshot_id"?: string, "operation_id"?: string}` | `202 {"operation_id": string, "state": "queued", "status_url": "/status/{operation_id}"}` | Runs asynchronously. See §3. |
| `POST /rollback` | superadmin JWT | `{"snapshot_id": string, "operation_id"?: string}` | `202 {"operation_id": string, "state": "queued", "status_url": "/status/{operation_id}"}` | Runs asynchronously. See §4. |
| `POST /msf-update` | superadmin JWT | `{"target_tag": string, "operation_id"?: string}` | `202 {"operation_id": string, "state": "queued", "status_url": "/status/{operation_id}"}` | Runs asynchronously. `target_tag` must be `x.y.z` (400 otherwise). See §12. |
| `POST /syslog/reload` | superadmin JWT | `{"operation_id"?: string}` | `202 {"operation_id": string, "state": "queued", "status_url": "/status/{operation_id}"}` | Runs asynchronously. Validates the regenerated rsyslog.conf with `rsyslogd -N1` inside the receiver image and restarts ONLY `mosnic-syslog`, restoring the previous config on failure. 409 while another operation runs. (1.18.0) |
| `GET /status/{operation_id}` | superadmin JWT | — | `200 {"operation_id","kind":"upgrade"\|"rollback"\|"msf-update"\|"syslog-reload","state","step","started_at","finished_at","log_lines":[string, ... last 200],"result": {...}\|"error": string}` | `state`: `queued\|running\|succeeded\|failed\|auto_rolled_back\|failed-rollback`. |
| `GET /snapshots` | superadmin JWT | — | `200 {"snapshots": [{"snapshot_id","created_at","version","alembic_revision","archive","verified"}]}` | Verified snapshots only, newest first. Used by the rollback picker UI. |
| `POST /snapshot` | superadmin JWT | `{}` | `201 {"snapshot_id","archive","version","alembic_revision","verified": true, "manifest": {...}}` | Runs `scripts/snapshot.sh` synchronously on the project dir and returns the new snapshot's id + manifest. The backend's on-demand snapshot route (Pass 2, 2026-11-28): the backend/worker containers have no project-dir mount and no `pg_dump`, so `POST /api/v1/upgrades/snapshots` routes here. Refused `409` while an upgrade/rollback holds the operation lock; `502` when the script fails or the archive fails verification. |
| `GET /bundles` | superadmin JWT | — | `200 {"bundles": [{"bundle_id","version","path","size_bytes","alembic_head","created_at","release_notes"}]}` | Release bundles in `/project/releases` (VERSION + manifest.json must parse; unreadable ones skipped). The backend's bundle-resolution route (Pass 2, 2026-11-28): the backend/worker containers cannot see the releases dir at all, so `POST /upgrades/check` and bundle resolution go through here. |

Error responses (all endpoints): `400` malformed body / missing
field, `401` missing/invalid/expired token, `403` valid token but not
superadmin, `404` unknown `operation_id` / `snapshot_id`,
`409` another operation is already running (one operation at a time),
`422` snapshot failed verification (upgrade only).

`operation_id`: client-supplied or server-generated UUID. Poll
`GET /status/{operation_id}` until `state` is terminal
(`succeeded`, `failed`, `auto_rolled_back`, `failed-rollback`).
`result` on success: `{"snapshot_id": ...}` for upgrade,
`{"snapshot_id": ..., "restored_via": "pull"|"rebuild"}` for rollback.
On failure: `{"error": "...", "failed_step": "...",
"auto_rolled_back": true|false}`.

## 2. Auth

- Every request except `GET /health` must carry
  `Authorization: Bearer <JWT>`.
- The JWT is the **same token the backend issues at login**
  (`POST /api/v1/auth/login`), signed HS256 (or `JWT_ALGORITHM`
  from `.env`) with the shared `SECRET_KEY` from `.env`. The
  upgrader reads `SECRET_KEY`/`JWT_ALGORITHM` from its environment
  (passed through compose from the project `.env`) — never
  hardcoded, never logged.
- Verification is done with **stdlib only** (`hmac`/`hashlib`/
  `base64`/`json` in `upgrader/auth.py`): signature, `exp` expiry,
  `alg` must match `JWT_ALGORITHM`. No PyJWT dependency, so the
  image stays small.
- Role check — **known gap, read this before building the UI:**
  the backend's `create_access_token()` (see
  `backend/app/auth.py`) currently signs **only `{"sub": username,
  "exp": ...}` — there is NO `role` claim in issued tokens**.
  The upgrader therefore resolves the role in two stages:
  1. If the token payload carries a `role` claim, it must be
     `"superadmin"` (legacy `"admin"` is accepted as an alias, per
     `backend/app/permissions.py::LEGACY_ROLE_MAP`). Anything else
     → `403`.
  2. If there is no `role` claim, the upgrader resolves the role
     **read-only from Postgres**: `SELECT r.name FROM users u JOIN
     roles r ON r.id = u.role_id WHERE u.username = '<sub>'`
     via `docker exec mosnic-postgres psql` (no writes, ever). The
     resolved name must be `superadmin` (or legacy `admin`) → else
     `403`. If Postgres is unreachable the request is denied
     (fail closed, `503`).
  - **Workstream 1 action (outstanding):** add a `role` claim to
    `create_access_token()` so stage 1 applies to fresh logins and
    the DB lookup becomes a fallback for pre-upgrade tokens only.
    The claim value must be the **new** role name (`superadmin`,
    not `admin`). Until that lands, stage 2 is the live path and
    rollback auth still works while the backend is down (Postgres
    is up — rollback needs it anyway).
  - API keys (`mosnic_...`) are **not** accepted by the upgrader —
    JWT only. A revoked user / changed role applies on the next
    request (stage 2 re-reads the DB every time; stage 1 is bound
    by the token's `exp`, default 60 min).

## 3. Upgrade flow (`POST /upgrade` → `scripts/upgrade.sh`)

Steps, in order. On ANY failure the upgrader automatically runs the
rollback flow against the pre-upgrade snapshot and reports
`auto_rolled_back` (see §4). Step names are the exact `step` values
returned by `GET /status`.

1. `snapshot` — run `scripts/snapshot.sh` (skip if `snapshot_id`
   was supplied **and** verifies — see §5). The new snapshot's id
   is written to `snapshots/.protected` so retention can never
   prune the rollback target mid-upgrade.
2. `disk_guard` — refuse if free disk on the snapshots volume is
   **< 1 GiB** (`df`, threshold `DISK_MIN_FREE_KB=1048576`).
   Refusal is a clean `failed` (no rollback needed — nothing
   changed yet) with `error: "free disk ... below 1 GiB"`.
3. `cancel_scans` — cancel running scans safely. Preferred path:
   `GET /api/v1/scans?status=running` + `?status=pending` on the
   backend (same JWT forwarded), then `POST
   /api/v1/scans/{id}/cancel` for each. The upgrader forwards the
   caller's JWT to `scripts/upgrade.sh` as `MOSNIC_TOKEN` for this
   (deploy fix 2026-11-28 — before that the token died at the
   upgrader and this branch was unreachable). If the backend is
   unreachable, the upgrader checks **read-only** via Postgres
   (`SELECT count(*) FROM scans WHERE status IN
   ('PENDING','RUNNING')` — uppercase enum literals; lowercase
   literals error out and made every upgrade refuse at this step,
   deploy fix 2026-11-28): if the count is > 0 it **refuses**
   (fail closed — it will not guess whether a scan is safe to
   abandon); if 0 it logs a warning and proceeds. **The upgrader
   never writes to the DB directly** — no `UPDATE scans ...` from
   here, ever.
4. `extract_bundle` — verify the bundle (tar.gz containing
   `VERSION`, `manifest.json` with `version` + `alembic_head`, and
   the source tree), then extract it over the project tree. The
   bundle's version must differ from the running version (read
   from the project `VERSION` file) — a same-version upgrade is
   refused outright as a no-op that would still rebuild, migrate
   and risk the stack (rule from workstream 1's `VERSION` file,
   implemented in `scripts/upgrade.sh`). The
   previous tree's `docker-compose.yml`, `.env` and `nginx/` are
   copied to `snapshots/previous-tree-<operation_id>/` first.
   `snapshots/`, `backups/`, `releases/` and the live `.env` are
   never overwritten by a bundle.
5. `rebuild` — `docker compose build backend worker nmap-scanner
   scheduler frontend`, then `docker compose up -d postgres redis
   backend worker nmap-scanner scheduler frontend nginx zap
   metasploit` (the upgrader service is deliberately NEVER named
   in either command). **All** Python images are rebuilt (backend,
   worker, scanner, scheduler) — the PDF lesson: code under
   `backend/` is baked into every Python image, so rebuilding only
   the backend leaves stale code live. The frontend is rebuilt too
   (its code ships in the same bundle). The upgrader itself is
   DELIBERATELY NOT rebuilt here (Pass 2, 2026-11-28 — found live):
   a plain `docker compose up -d --build` rebuilds every image
   with a build section, including the upgrader's own, and
   recreating the upgrader container mid-operation SIGKILLs the
   very script doing the upgrade — the first 1.6.1 upgrade died
   exactly there (old upgrader Exited (137), new containers left
   Created-but-not-started, the operation never reported). Worse,
   even WITHOUT a rebuild a plain `up -d` recreates the upgrader:
   its bind mount `./:/project` resolves to `/project` from inside
   its own container but to the host path from outside, so the two
   views of the resolved config never agree (proven live by
   differing `com.docker.compose.config-hash` labels on the old/new
   containers, same image id). Naming the services explicitly keeps
   `up` away from the upgrader entirely. The upgrader's `app.py`
   is baked into its image (`upgrader/Dockerfile` COPYs it), so a
   release that changes ONLY the upgrader needs a manual
   `docker compose up -d --build upgrader` AFTER the operation
   finishes (the running upgrader already has the current tree's
   code whenever the tree hasn't changed it). The same exclusion
   applies to `scripts/rollback.sh` step 3 (`restore_images`).
6. `migrate` — `alembic upgrade head` run from `/app/backend`
   inside the backend container (`alembic.ini` lives there; plain
   `alembic upgrade head` in `/app` fails with "No config file
   found" — found live 2026-11-28).
7. `restart_nginx` — `docker compose restart nginx`. nginx caches
   the backend upstream IP at startup; after any backend recreate
   it 502s until restarted (found live 2026-11-27).
8. `health_checks` — backend `GET /health` → 200,
   `alembic current` == the bundle's `alembic_head`, and
   `docker compose ps` shows all services up (postgres/redis
   healthy). Any failure → automatic rollback (§4).
   (This check hits the backend directly — `backend_healthy()` in
   `scripts/upgrade.sh` / `rollback.sh` calls `http://backend:8000`
   or `http://127.0.0.1:8001` — NOT via nginx. Via nginx the
   liveness path is `/api/health`; `/health` through nginx is the
   SPA's System Health page, see `nginx/default.conf`.)

## 4. Rollback flow (`POST /rollback` → `scripts/rollback.sh`)

1. `restore_tree` — extract the snapshot archive to a temp dir and
   restore its `.env`, `docker-compose.yml`, `nginx/` **and
   `VERSION`** into the project tree. Restoring the `VERSION` file
   itself is what makes the version endpoint report the snapshot's
   version again after a rollback (deploy fix 2026-11-28 — the
   manifest recorded the version but nothing restored the file, so
   a rollback left the endpoint reporting the new version). For a
   pre-fix snapshot without the file, `rollback.sh` recreates
   `VERSION` from the manifest's recorded version.
2. `restore_db` — **safe method, same as `scripts/restore.sh`:**
   stop app services (`docker compose stop backend nmap-scanner
   worker scheduler frontend nginx`), **keep postgres up**, drop
   + recreate the database, `psql < db.sql`. Never `docker compose
   down -v` on real data (that deletes the pgdata volume — the
   otherapp lesson).
3. `restore_images` — `docker compose pull` the image tags recorded
   in the snapshot manifest; if a tag is unavailable, rebuild from
   the restored tree instead. `result.restored_via` records which
   path was taken (`"pull"` or `"rebuild"`).
4. `downgrade` — `alembic downgrade <snapshot's alembic_revision>`
   from `/app/backend`. **Exactly to the snapshot's revision —
   never `downgrade base`.** Skipped with a loud warning if the
   snapshot's revision is `unknown` (backend was down when the
   snapshot was taken).
5. `restart_stack` — `docker compose up -d`, then restart nginx
   (same stale-upstream-IP reason as §3 step 7).
6. `health_checks` — same checks as §3 step 8 (backend `/health`
   200, `alembic current` == snapshot revision, all services up).
   If these fail, the operation reports `failed-rollback`, the
   failure is logged loudly, and the upgrader **does not loop**
   (no second automatic rollback attempt — a human must intervene
   with `scripts/restore.sh` / the snapshot archive).

## 5. Snapshots — the single implementation

**`scripts/snapshot.sh` is the ONLY snapshot implementation.**
The backend's snapshot service (workstream 1) must shell out to
this exact script — `scripts/snapshot.sh [--id <id>]` from the
project root — and parse its output; it must NOT re-implement
snapshotting (a second implementation will drift and the rollback
path will read a manifest it does not understand).

- **CLI:** `scripts/snapshot.sh [--id <id>] [--no-prune]
  [--dry-run]`. Prints `SNAPSHOT_ID=<id>` and
  `SNAPSHOT_PATH=<absolute path>` on stdout on success; exit 0
  only if the snapshot verified. `--dry-run` prints each step
  without executing any docker command.
- **HTTP form:** `POST /snapshot` on the upgrader runs this exact
  script synchronously and returns its id + manifest (Pass 2,
  2026-11-28) — the backend's `POST /api/v1/upgrades/snapshots`
  and the worker's pre-upgrade snapshot both route through it,
  because the backend/worker containers have no project-dir mount
  and no `pg_dump` binary. The script, not a second implementation,
  is what runs in all three paths.
- **Layout:** canonical store is the project `snapshots/`
  directory: one archive per snapshot,
  `snapshots/<snapshot_id>.tar.gz`, where
  `<snapshot_id>` is `snap-YYYYMMDD-HHMMSS` (UTC) unless `--id`
  is given. Archive contents: `db.sql`, `.env`,
  `docker-compose.yml`, `nginx/`, `VERSION` (the file itself —
  rollback restores it; deploy fix 2026-11-28), `manifest.json`.
- **Contents:** `db.sql` is a `pg_dump` of the **running**
  postgres (never a stopped DB; never `down -v` on real data).
  `manifest.json` fields: `snapshot_id`, `created_at` (UTC ISO),
  `version` (project `VERSION` file if present — first
  non-comment, non-empty line, the file has a header comment —
  else `"unknown"`),
  `alembic_revision` (from `alembic current` in the backend
  container, or `"unknown"` with a warning if the backend is
  down), `images` (image tags + digests from
  `docker compose images`), `row_counts` (best-effort read-only
  counts for `devices`, `scans`, `users`, `ports` — a missing
  table is recorded as `null`, never a failure),
  `db_bytes`, `archive_sha256`.
- **Verification (must pass or the snapshot is deleted and the
  command fails):** archive lists cleanly (`tar tzf`), `db.sql`
  inside the archive is non-empty, `manifest.json` parses and
  has all required fields.
- **Retention:** keep at least the **last 3 verified snapshots**.
  Older archives are pruned only after a newer snapshot has
  verified good. An id listed in `snapshots/.protected` (written
  when an upgrade starts, removed when it finishes or rolls
  back) is **never** pruned, nor is any snapshot an in-progress
  operation references. Implemented in
  `scripts/prune-snapshots.sh`, called by `snapshot.sh` unless
  `--no-prune` is given. `snapshots/.protected` is a plain
  newline-separated id list.
- **Safety:** idempotent and safe to run while the app is live
  (pg_dump + file copies only; nothing is stopped, no volume is
  removed). The working dir is a `mktemp -d` removed on exit; the
  archive is the only durable artifact.
- **Ownership (rule, found live 2026-11-28):** the upgrader runs as
  root, but every file it writes into the project tree must stay
  owned by the project directory's owner (mosnic on the server).
  The 05:02 auto-rollback restored `.env` / `docker-compose.yml` /
  `VERSION` as root-owned 640, so `docker compose` as mosnic failed
  with "permission denied" and the stack could not be managed until
  ownership was restored by hand. Every script that writes into the
  tree defines `fix_owner` (chown to the project directory's owner,
  failures swallowed) and calls it on what it writes:
  `snapshot.sh` chowns the staging dir BEFORE tarring (busybox tar
  has no `--owner` flag) and chowns the archive + `.sha256` after;
  `rollback.sh` chowns the restored tree files after `restore_tree`;
  `upgrade.sh` chowns the whole tree after the bundle extract;
  `make-bundle.sh` chowns the bundle file; `upgrader/ops.py`
  chowns the operation log when an operation ends. Enforced by
  `test_ownership_fix_wired_in_scripts` in
  `tests/test_upgrader_contract.py`.

## 6. Operation logs & progress

Every step appends timestamped lines to a per-operation log file
` snapshots/operations/<operation_id>.log` (also kept in memory,
last 200 lines, for `GET /status`). Log lines never contain
secrets (no `SECRET_KEY`, no DB passwords, no tokens — the scripts
pass credentials only via the environment / docker exec, never on
a command line that gets echoed).

## 7. Disk guard & retention (summary)

- Upgrade refuses when free disk on the snapshots volume is
  **< 1 GiB** (`DISK_MIN_FREE_KB=1048576`, `scripts/upgrade.sh`).
  **Threshold (unified 2026-11-28, deploy coordinator decision):
  1 GiB = 1,073,741,824 bytes everywhere** — the backend guard
  (`backend/app/services/snapshots.py::UPGRADE_MIN_FREE_BYTES`) and
  the upgrader both use 1,073,741,824 bytes. Previously the backend
  used 1,000,000,000 bytes (decimal GB), ~7% looser than the
  upgrader, so an upgrade could pass the backend's check and still
  be refused by the upgrader; that mismatch is now closed.
- Snapshot retention: **last 3 verified snapshots minimum**;
  prune only after a newer verified snapshot; never prune a
  protected / in-progress snapshot (`scripts/prune-snapshots.sh`).
- `scripts/update.sh` (and the upgrader rebuild step) still runs
  `docker builder prune -f` after a successful build — the server
  has ~4.7 GiB free on a 15 GiB disk.

## 8. Wiring (compose + nginx)

- `docker-compose.yml` adds service `upgrader`: built from
  `./upgrader` (`python:3.12-alpine` + `docker-cli` +
  `docker-compose` plugin + `bash` + `curl`, target
  < 150 MB). `bash` and the compose plugin are required, not
  optional (deploy fix 2026-11-28 — without them the first live
  operation failed instantly: no `bash` for the scripts' shebang,
  and `docker compose` was an unknown command). `container_name: mosnic-upgrader`,
  `restart: unless-stopped`, **no host ports**, command
  `python3 /app/app.py`. Volumes: `/var/run/docker.sock`, the
  project dir **read-write** (`./:/project`), `nnic_backups:/backups`,
  environment `SECRET_KEY`/`JWT_ALGORITHM` (+ `POSTGRES_USER`/
  `POSTGRES_DB` for the read-only role/scan checks). No
  `depends_on` the backend — the upgrader must stay up when the
  backend is down. Healthcheck: `GET http://127.0.0.1:8899/health`.
- **Deliberate deviation from the brief:** the brief asked for the
  project dir mounted read-only except `snapshots/`/`releases/`.
  That cannot work — the upgrader's job is to *replace files in the
  tree* (extract a bundle over it, restore `.env` /
  `docker-compose.yml` / `nginx/` on rollback). A read-only mount
  makes upgrade and rollback fail at the first write. The mount is
  therefore read-write, and the containment rests on the same facts
  as the docker.sock tradeoff in §8 (no host port, superadmin-JWT
  auth, single-purpose, LAN-only; docker.sock alone already gives
  host-root-equivalent control, so a read-only tree mount would not
  have been a real security boundary anyway).
- `nginx/default.conf` adds `upstream upgrader { server
  upgrader:8899; }` and `location /upgrader/ { proxy_pass
  http://upgrader/; ... }` (trailing slash strips the prefix).
  Same location belongs in the commented HTTPS server block when
  TLS is enabled. nginx must be restarted/reloaded after the
  upgrader container is (re)created, like any backend recreate.
- **Security note (accepted tradeoff, LAN-only admin tool):**
  mounting `/var/run/docker.sock` gives the upgrader effective
  root-equivalent control of the Docker host — that is precisely
  what rollback needs (stop/start/rebuild containers). It is
  contained by: no host port (reachable only via nginx on the LAN
  or from inside `mosnic-net`), superadmin-JWT auth on every
  request except `/health`, stdlib-only code with no third-party
  dependencies, and a single-purpose service that runs no other
  workload. Do not expose it on a host port and do not put this
  stack on the public internet.

## 9. What workstream 1 still owes this contract (outstanding)

1. ~~`role` claim in `create_access_token()` (§2 stage 1)~~ — DONE
   2026-11-28 (workstream 1): `create_access_token()` takes an
   optional `role` and all three login paths (password, TOTP,
   RADIUS) pass the canonical new role name (`superadmin`, ...).
   Stage 1 now applies to fresh logins; the DB lookup is the
   fallback for pre-upgrade tokens only.
2. ~~Backend snapshot service must call `scripts/snapshot.sh`
   (§5)~~ — DONE 2026-11-28 (workstream 1):
   `backend/app/services/snapshots.py::create_snapshot()` shells
   out to the script whenever it is present and parses its output;
   a clearly-labelled pure-Python fallback exists only for
   environments where the script cannot run (tests / build environment /
   containers without the project mount). See §11.3 for the known
   gap: on the live stack the backend/worker containers have no
   project-dir mount, so on-demand snapshots need one (or routing
   through the upgrader).
3. ~~Backend upgrade proxy must forward the caller's JWT unchanged
   to `http://upgrader:8899`~~ — DONE 2026-11-28 (workstream 1):
   the API passes the caller's raw Bearer token to the Celery
   task, which forwards it unchanged on every upgrader call
   (`worker/tasks.py::run_upgrade` / `run_rollback` via
   `backend/app/services/upgrader_client.py`). The frontend polls
   the backend's `GET /api/v1/upgrades/status` (and can fall back
   to the direct `/upgrader/status/{id}` route when the backend is
   down, per §0).
4. ~~No Alembic migration is part of this workstream~~ — migration
   0016 (`app_snapshots` + `upgrade_history`) is workstream 1's
   and is done; see §11.5.
5. Same-version refusal (§3 step 4) comes from workstream 1's
   `VERSION` file and is implemented in `scripts/upgrade.sh` —
   if the coordinator drops that rule, it is a one-block removal
   there plus this line. Note the consequence: `update.sh`
   building a bundle from the current tree and upgrading it will
   refuse unless `VERSION` was bumped (or `--target-version X`
   is passed to build an X bundle) — a version bump is the
   release act.
6. ~~Disk-guard threshold (§7): backend uses 1,000,000,000 bytes,
   upgrader uses 1 GiB — unify to one number at deploy time.~~ —
   DONE 2026-11-28 (deploy verification): unified to **1 GiB =
   1,073,741,824 bytes everywhere** — backend
   `UPGRADE_MIN_FREE_BYTES` changed to 1,073,741,824, matching the
   upgrader's `DISK_MIN_FREE_KB=1048576`.

## 10. Verification status (2026-11-28, build environment — no Docker)

- `bash -n` passes on all scripts in scope; `python3 -m
  py_compile` passes on `upgrader/*.py`.
- `tests/test_upgrader_contract.py` (pytest, stdlib-only):
  contract↔implementation endpoint consistency, JWT
  verify/role/expiry cases, snapshot-manifest schema, and
  `--dry-run` step-order checks. Run with `--noconftest` (the
  repo `tests/conftest.py` imports the whole backend app, which
  needs FastAPI/SQLAlchemy — not installed on this VM).
- `docker compose config -q` **NOT verified here** (no Docker on
  this build environment) — must be run at deploy time, before `up -d`.
- Live end-to-end upgrade → rollback has not been run anywhere
  yet; the deploy coordinator must exercise it on the server
  (snapshot → upgrade a test bundle → break the backend on
  purpose → rollback via the direct `/upgrader/` route with the
  backend down → verify data + health).

## 11. Workstream 1 additions (backend API, 2026-11-28)

### 11.1 Version endpoint (done)
- `GET /api/v1/system/version` (any authenticated role) and
  `GET /api/v1/upgrades/version` (manager+): `{version,
  alembic_head, alembic_current, git_sha, image_digest,
  deployed_at}`. `version` comes from the repo-root `VERSION` file
  (1.5.0 at time of writing; semver scheme in its header).
  `git_sha` is null when the tree is not a git checkout (true on
  the server today); `image_digest` is null unless the deploy
  stamps `MOSNIC_IMAGE_DIGEST`.
- `create_access_token()` now signs a `role` claim (new RBAC name,
  e.g. `"superadmin"`) on fresh logins, so §2 stage 1 applies; the
  DB read-only fallback stays for pre-upgrade tokens.

### 11.2 Backend upgrade API (done, `backend/app/api/v1/upgrades.py`)
- `GET /upgrades/snapshots` (manager+), `POST /upgrades/snapshots`
  (superadmin — 409 while an operation runs), `GET
  /upgrades/history` (manager+), `GET /upgrades/status` (manager+;
  Redis-backed live state, readable mid-upgrade, falls back to the
  latest `upgrade_history` row), `POST /upgrades/upgrade` and
  `POST /upgrades/rollback` (superadmin, 202 + `operation_id`),
  `POST /upgrades/check` (manager+ — local bundles by default,
  remote manifest only when `release_source_url` is set).
- Bundle resolution (Pass 2, 2026-11-28): the backend/worker
  containers have no releases-dir mount, so a bundle is resolved
  local-first (tests / build environment) and otherwise through the
  upgrader's `GET /bundles` — the path handed to the Celery task
  and the upgrader is the upgrader-side `/project/releases/...`
  path. `POST /upgrades/check` likewise falls back to the
  upgrader's bundle list when the local scan finds nothing. Only
  bundles the upgrader itself lists are ever accepted (no
  traversal). The frontend sends `{confirm: true, target_version,
  bundle_id}` for upgrades and `{confirm: true, snapshot_id}` for
  rollbacks, and reads `available_version` / `bundle_path` from
  the check response (before Pass 2 it sent no `confirm`/bundle
  and read only `latest_version`, so the Updates page 400d every
  upgrade and never showed an available update).
- Permissions are `settings.edit` (mutating — only superadmin
  holds it) and `settings.view` (reads — manager+). There is no
  dedicated `upgrades.*` permission in the catalogue yet; when the
  roles coordinator adds `upgrades.manage` / `upgrades.view` the
  dependencies swap over one line each.
- Disk guard: the API refuses an upgrade with 409 when free disk on
  the snapshots dir is < 1 GiB (same threshold as §7).
- The API never runs Docker commands: it validates, writes the
  `upgrade_history` row (status `started`), and enqueues the Celery
  task with the caller's JWT (forwarded unchanged to the upgrader).

### 11.3 Snapshot service (done, `backend/app/services/snapshots.py`)
- `create_snapshot()` shells out to `scripts/snapshot.sh` (the §5
  canonical implementation) whenever the script is present, and
  parses its `SNAPSHOT_ID=` / `SNAPSHOT_PATH=` output. A
  pure-Python fallback (same archive layout + manifest schema)
  exists ONLY for environments where the script cannot run (tests,
  build environment, containers without the project dir mounted) — it is
  labelled as the fallback in the module docstring.
- KNOWN GAP (integration, for the deploy coordinator): the backend
  and worker containers do NOT have the project dir mounted and
  have no `pg_dump` binary, so on the live stack on-demand
  snapshots (`POST /upgrades/snapshots`) depend on the project dir
  being reachable from the backend — either a `./:/project:ro`
  mount or snapshot creation routed through the upgrader. The
  upgrade flow itself is NOT blocked: when no `snapshot_id` is
  supplied, the upgrader takes the snapshot as its step 1 (§3).
  — RESOLVED (Pass 2, 2026-11-28): routing through the upgrader
  was chosen (no backend project-dir mount — the contract's §0
  guarantee is that the upgrader owns the tree). The upgrader
  exposes `POST /snapshot` (§1); the backend's `create_snapshot()`
  routes there whenever the script is not present locally and a
  caller JWT is available, and the worker's `run_upgrade` passes
  the caller's token through (it also gains the missing
  `create_snapshot` import — without it every upgrade without a
  `snapshot_id` died with a NameError before handoff). The
  pure-Python fallback now runs only with neither a script nor a
  token (tests / build environment).
- Retention: last 3 verified snapshots, prune only after a newer
  verified snapshot, never a `.protected` / in-progress id
  (`prune_snapshots()` mirrors `scripts/prune-snapshots.sh`).

### 11.4 Celery orchestration (done, `worker/tasks.py`)
- `run_upgrade` / `run_rollback` (queue `reports`, generic worker):
  cancel running scans safely (mark CANCELLED, never kill
  mid-write), snapshot when none was given, hand off to the
  upgrader with the caller's JWT, poll `GET /status/{id}` every
  10 s (30 min max), record the outcome in `upgrade_history` +
  audit log, notify via the existing dispatcher
  (`upgrade_succeeded` / `upgrade_failed` /
  `upgrade_rolled_back`). Upgrader-unreachable fails loudly
  (history `failed` + audit + notification), never silent success.
- Post-upgrade health-check gate (what the upgrader must run, §3
  step 8 — restated here so both sides agree): backend `GET
  /health` → 200, `alembic current` == the bundle's
  `alembic_head`, all compose services up (postgres/redis healthy
  at minimum). Any failure → automatic rollback (§4). Full login
  is a manual verification step, not part of the gate.

### 11.5 Migration 0016 (done)
- `app_snapshots` + `upgrade_history` (plain strings, no Postgres
  ENUMs). `down_revision = "0015"` + `# COORDINATOR: wire chain at
  integration`, same convention as 0011–0015. Downgrade drops both
  tables; covered by `tests/test_migrations_downgrade.py`, which
  also enforces the standing rule that EVERY migration has a
  working downgrade().

### 11.6 Pass 2 fixes (safe-upgrades Pass 2, 2026-11-28)

Live verification found the Updates-page upgrade flow broken in
five places at once; all five were fixed in this pass and shipped
in the 1.6.1 bundle:
1. `POST /api/v1/upgrades/snapshots` → 502: the backend container
   has no project-dir mount and no `pg_dump`, so the script path
   was unavailable and the Python fallback failed loudly. Fixed by
   routing through the upgrader (`POST /snapshot`, §1/§5).
2. The worker's `run_upgrade` never imported `create_snapshot`, so
   every upgrade without a supplied `snapshot_id` died with a
   NameError before handoff. Fixed (import + caller token
   threading, §11.3).
3. The frontend's upgrade call sent only `{target_version}` — the
   backend requires `confirm: true` + a bundle — so every upgrade
   400d. Fixed in `frontend/src/api/client.ts` (+ rollback's
   missing `confirm`).
4. The frontend read only `latest_version`/`version` from the
   check response, but the backend returns `available_version` —
   so the page never showed an available update. Fixed (reads
   `available_version` first; backend also returns
   `update_available` now).
5. The backend resolved bundles under its own container path
   (`/app/releases`, which does not exist live); the real bundles
   live in the upgrader's `/project/releases`. Fixed by resolving
   through `GET /bundles` (§11.2).
6. The upgrader killed its own operation: `scripts/upgrade.sh`
   step 5 ran a plain `docker compose up -d --build`, which
   rebuilt the upgrader's own image and recreated its container
   mid-operation — the first 1.6.1 upgrade died there (old
   upgrader Exited (137), new containers Created-but-not-started,
   no RESULT line). Fixed: the rebuild step now builds the app
   images explicitly (`backend worker nmap-scanner scheduler
   frontend`) and never rebuilds the upgrader mid-operation; a
   release changing only the upgrader needs a manual rebuild
   afterwards. Same fix in `scripts/rollback.sh` (`restore_images`).
   The second 1.6.1 attempt then proved the deeper half: even
   WITHOUT a rebuild, a plain `up -d` recreates the upgrader,
   because its bind mount `./:/project` resolves to `/project`
   from inside its own container but to the host path from outside
   (proven by differing config-hash labels, same image id) — so
   the fix also names the services explicitly in `up -d`, keeping
   it away from the upgrader service entirely.
7. A stray `./manifest.json` at the server tree root (the 1.5.1
   bundle manifest, version 1.5.1 / alembic_head 0016, from
   04:35) was being bundled as `./manifest.json` and SHADOWED the
   real bundle manifest on extract — the first 1.6.1 upgrade read
   alembic_head 0016 instead of 0025 (it would have failed the
   health check even if the version check had passed). Removed
   from the tree (moved to `releases/quarantine/` with the stale
   bundle). The shadowing is INHERENT, not a one-off: the bundle's
   own top-level `manifest.json` extracts into the tree root on
   every upgrade, so the next bundle build would re-stage it as
   `./manifest.json` — fixed in `scripts/make-bundle.sh`, which
   now excludes the tree-root `manifest.json` from staging (both
   entries were 1.6.1/0025 in the 21:44 bundle, so that build was
   harmless, but the next release would have shadowed again).
8. The agent's own file sync had copied the local `VERSION`
   (1.6.1) into the live tree ahead of the upgrade, so the
   upgrader's same-version guard refused the bundle as a no-op.
   Lesson: never sync `VERSION` into the live tree outside a
   bundle extract — the bundle is the only thing that installs a
   new `VERSION`.
9. The rollback to snap-20261128-213616 reported failed-rollback
   at `restore_images`: the explicit service list in `up -d`
   still included `nginx`, and nginx's config references
   `backend:8000` — compose started nginx while the backend
   container was still being recreated, nginx exited with "host
   not found in upstream", and the whole `up -d` failed. The
   DB and tree HAD been restored and the app containers were up;
   one manual `docker compose up -d nginx` completed the
   rollback (version back to 1.6.0, counts intact). Fixed:
   nginx is left out of the `up -d` lists in both scripts — the
   later `restart nginx` step runs after the backend is up and
   brings it up (`docker compose restart` starts a stopped
   container). Same fix applied to the `pull` branch of
   `rollback.sh`, which had a bare `up -d` (same self-recreate
   flaw).
10. Diagnostic gap found by item 9: when a script step failed,
    the operation record showed an empty error — the failing
    `docker compose` output went to the script's stderr, which
    the script never mirrors to OPERATION_LOG, and the runner
    only persisted captured output when the log file was empty.
    Fixed in `upgrader/ops.py`: on a non-zero exit the runner
    now appends the last 40 lines of the script's stderr to the
    operation log. (The running upgrader image predates this
    fix — it is baked in at image build — so it only takes
    effect after a manual `docker compose up -d --build
    upgrader` once the pass is done.)
11. The re-apply 409d with "free disk on the snapshots dir is
    0 bytes" although the host had 19 GiB free: the backend
    container has no `/app/snapshots` directory (the Dockerfile
    never created it — snapshots live on the upgrader's side),
    so `shutil.disk_usage` raised FileNotFoundError and the
    guard fail-closed to 0 bytes. Fixed two ways:
    `disk_guard_ok` now stats the nearest existing ancestor
    when the path is missing (a missing directory is not a full
    disk; a genuine stat failure still refuses), and the
    Dockerfile now creates `/app/snapshots`. The running 1.6.0
    backend was unblocked with a single `mkdir -p
    /app/snapshots` inside its container (the dir is only a
    guard probe — the backend never writes snapshots there).
12. Stale-state gap found live (not yet fixed in code — see
    §11.7): after the rollback reported failed-rollback, the
    backend still showed `rolling_back` and refused new
    operations with 409, because the state lives in Redis
    (`mosnic:upgrade:state`, 1 h TTL) and nothing reconciles it
    with the upgrader's terminal state. The upgrader's own
    record was terminal (`failed-rollback`, finished 21:48:13),
    so the stale key was cleared by hand (`redis-cli DEL
    mosnic:upgrade:state`) and the status returned to idle. A
    reconciliation (backend asks the upgrader for the operation's
    state when its own state is a running state older than ~60 s)
    is the proper fix and is left for the next pass.

## 12. Metasploit image update (`POST /msf-update` → `scripts/msf_update.sh`, 2026-11-28)

Why this exists: the nightly vuln-data updater (1.7.0) already
checked Docker Hub for a newer `metasploit-framework` tag, but
could only *report* it — a real module update needs the container
recreated from the newer image, and a true in-place `msfupdate`
is not safely achievable (no docker-exec path by design). This
operation closes that gap: when a newer tag is published, the
updater (or a superadmin, from the Updates page) asks the upgrader
to move the pinned image to the new tag and recreate only the
metasploit service. The newest published tag is currently 6.5.13
— already on latest — so the first live runs of this operation
are expected to report `already_latest` and change nothing.

Steps, in order. Step names are the exact `step` values returned
by `GET /status`.

1. `check_running_scans` — read-only Postgres check
   (`SELECT count(*) FROM scans WHERE status IN
   ('PENDING','RUNNING')`, uppercase enum literals, same as §3
   step 3). Any scan pending/running → clean `failed`, nothing
   changed. The upgrader operation lock is enforced by the
   upgrader itself (a second POST while one runs gets 409), so
   the script does not re-check it.
2. `disk_guard` — refuse if free disk is < 3 GiB
   (`DISK_MIN_FREE_KB=3145728`). The pulled image is ~847 MB
   compressed, ~2.5 GB unpacked, and the old image stays until
   pruned — the 1 GiB upgrade threshold is not enough here.
   Refusal is a clean `failed` (no rollback needed — nothing
   changed yet).
3. `snapshot` — run `scripts/snapshot.sh` (§5); the snapshot id
   is written to `snapshots/.protected` for the operation and is
   the restore path if even the revert fails.
4. `record_current` — record the currently running image tag +
   digest (`docker inspect mosnic-metasploit`) and the current
   `MSF_IMAGE_TAG` value from the live `.env`. A target equal to
   the running tag is ALLOWED (unlike upgrade.sh's same-version
   refusal): re-pulling + recreating the same image is the
   documented way to prove the operation mechanics on first
   deploy. The automatic path never takes this branch —
   `maybe_update_msf_image()` only calls the upgrader when a
   NEWER tag exists.
5. `update_pin` — set `MSF_IMAGE_TAG=<target_tag>` in the live
   `.env` (replace-or-append; the previous value is recorded in
   the operation log — never secret values — for the revert).
   The pin lives in `.env` because a bundle extract never
   overwrites it, so the pin survives full app upgrades; a pin
   edited only in `docker-compose.yml` would be reverted by the
   next bundle upgrade. The compose file resolves the image as
   `metasploitframework/metasploit-framework:${MSF_IMAGE_TAG:-6.5.13}`.
6. `pull` — `docker compose pull metasploit`.
7. `recreate_metasploit` — `docker compose up -d metasploit`
   ONLY that service (never a bare `up -d`, never the upgrader —
   same self-recreate rule as §3 step 5).
8. `verify_msfrpc` — poll up to ~5 min for msfrpc to answer
   (login + `core.version` via the stdlib-only
   `scanner/metasploit_rpc.py`) reporting exactly the new
   version. The msfrpcd takes a while to start; a version
   mismatch is a failure, not a pass.

Rollback (not the §4 DB rollback — this operation never touches
the DB schema or any other service): on ANY failure after the
pin change, the script reverts `MSF_IMAGE_TAG` to the previous
value, runs `docker compose pull metasploit` (local cache) +
`docker compose up -d metasploit`, and re-verifies msfrpc
(login + `core.version` == previous tag). If the revert +
re-verify succeed the operation reports `failed` with the exact
error and `reverted: true`; if even the revert fails it reports
`failed-rollback` with the snapshot id as the restore path
(`scripts/restore.sh`). There is no `auto_rolled_back` state for
this operation — the pin revert IS the rollback, and a DB restore
is only the last-resort human step.

Result on success: `{"target_tag", "previous_tag",
"previous_image", "snapshot_id"}`. On failure:
`{"target_tag", "previous_tag", "snapshot_id", "error",
"failed_step", "reverted": true|false}`.

Triggering: the backend's `maybe_update_msf_image()`
(`backend/app/services/vuln_updates.py`) calls it from the
nightly run (after the msfrpc reload) and from the manual
`POST /vuln-updates/msf-check` Celery task, via
`upgrader_client.start_msf_update()` with a fresh operation id,
polling `GET /status/{operation_id}` to a terminal state
(~20 min max). A newer tag while a scan is RUNNING defers
(audit-logged, no update) — a RUNNING scan covers the
Metasploit-stage case too, since every Metasploit stage runs
inside a scan.
