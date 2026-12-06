# MosNIC Upgrader sidecar

A small independent service that owns **safe upgrades and rollback**.
It exists for one reason: **rollback must be possible even if the new
backend is broken** — so the rollback path never depends on the
backend.

## How the guarantee works

1. **Independent service.** The upgrader is its own compose service
   (`mosnic-upgrader`, `python:3.12-alpine` + `docker-cli`, stdlib-only
   Python, target < 150 MB). It talks to Docker directly through
   `/var/run/docker.sock` and runs the scripts in `../scripts/`. It
   never imports backend code and never calls the backend to do its
   own work.
2. **Direct nginx route.** nginx maps `/upgrader/` straight to the
   upgrader (`http://upgrader:8899/`), bypassing the backend. The
   frontend normally goes through the backend proxy, but falls back
   to this direct route when backend calls fail — same JWT, same
   endpoints. A broken backend cannot trap the user.
3. **Self-contained auth.** The upgrader validates the JWT signature
   itself with the shared `SECRET_KEY` from `.env` (stdlib
   `hmac`/`hashlib`, no PyJWT). A token issued before the upgrade
   stays valid for the rollback afterwards. Role: the backend
   signs a `role` claim into its JWTs; the upgrader checks that
   claim first and falls back to a read-only Postgres lookup
   for tokens without one (see `UPGRADER_CONTRACT.md` §2).

## Endpoints

| Method & path | Auth | Notes |
|---|---|---|
| `GET /health` | none | Liveness. |
| `POST /snapshot` | superadmin JWT | Take a snapshot now → 202, async. |
| `POST /upgrade` | superadmin JWT | `{bundle_path, target_version, snapshot_id?, operation_id?}` → 202, async. |
| `POST /rollback` | superadmin JWT | `{snapshot_id, operation_id?}` → 202, async. |
| `POST /msf-update` | superadmin JWT | Update the Metasploit image pin and recreate its container → 202, async. |
| `POST /syslog/reload` | superadmin JWT | Reload the syslog receiver configuration → 202, async. |
| `GET /status/{operation_id}` | superadmin JWT | `{state, step, log_lines, result}`. |
| `GET /snapshots` | superadmin JWT | Verified snapshots, newest first. |
| `GET /bundles` | superadmin JWT | Available release bundles. |

Full request/response schemas, step lists, the snapshot format and
the disk-guard/retention rules live in
[`UPGRADER_CONTRACT.md`](../UPGRADER_CONTRACT.md) — that file is the
contract; this README is the summary.

## Security tradeoff (accepted, LAN-only admin tool)

Mounting `/var/run/docker.sock` gives this container effective
root-equivalent control of the Docker host — that is precisely what
rollback needs (stop/start/rebuild containers, restore the DB). It
is contained by:

- **No host port.** Reachable only via nginx (`/upgrader/` on
  the published web ports) or from inside the `mosnic-net`
  network. Internal port 8899 is not published.
- **Superadmin JWT on every request** except `/health`, validated
  against the shared `SECRET_KEY`; API keys are not accepted.
- **Single-purpose, stdlib-only code** — no third-party
  dependencies, no other workload in the container.
- **Project dir mounted read-write.** The brief asked for
  read-only, but the upgrader's job is to replace files in the
  tree (bundle extract, config restore) — a read-only mount
  makes upgrade/rollback fail at the first write. The real
  boundary is docker.sock itself, which already gives
  host-root-equivalent control; see `UPGRADER_CONTRACT.md` §8.
- **No DB writes from the upgrader, ever.** Scans are cancelled via
  the backend API; if the backend is unreachable the upgrader only
  *reads* the scan count and refuses when scans are running.

Do not expose the upgrader on a host port, and do not put this stack
on the public internet.

## The scripts are the implementation

`app.py` / `ops.py` only queue operations and report status. The real
work is in `../scripts/` — the same scripts a human runs by hand on
the server, so the HTTP path and the manual path cannot drift:

- `snapshot.sh` — the **only** snapshot implementation (the backend
  snapshot service must call it, not re-implement it).
- `upgrade.sh` / `rollback.sh` — the step flows, each with
  `--dry-run` to print the steps without executing docker commands.
- `prune-snapshots.sh` — retention (last 3 verified snapshots).

## Running / debugging

```bash
docker compose ps upgrader
docker compose logs -f upgrader
# Health (from inside the network):
docker compose exec upgrader wget -qO- http://127.0.0.1:8899/health
# Manual rollback (same code the HTTP endpoint runs):
./scripts/rollback.sh --snapshot-id snap-20261128-023000
# Dry run (prints steps, runs nothing):
./scripts/upgrade.sh --dry-run --bundle releases/mosnic-1.1.0.tar.gz --target-version 1.1.0
./scripts/rollback.sh --dry-run --snapshot-id snap-20261128-023000
```

## Files

- `app.py` — HTTP routes, JSON, status reporting.
- `auth.py` — stdlib HS256 JWT verify + superadmin role check.
- `ops.py` — one-operation-at-a-time registry, log tailing, RESULT parsing.
- `Dockerfile` — `python:3.12-alpine` + `docker-cli`.
- `requirements.txt` — intentionally empty (stdlib only).
