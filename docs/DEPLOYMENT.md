# MosNIC — Deployment Guide

How to install, run, back up and upgrade MosNIC (version
1.38.0) with Docker Compose. Ubuntu 24.04 is the tested
platform.

Once installed, the web UI is at **http://<host>:8080/** (and
**https://<host>:8443/** with a self-signed certificate — see
§11), where `<host>` is your server's hostname or LAN address.

## 1. Prerequisites

- Linux with Docker Engine + Compose v2 plugin
  (`docker compose`). Ubuntu 24.04 is the tested target; the
  installer **warns and continues** on other systems, as long
  as Docker + Compose v2 are available. On Ubuntu/Debian it
  offers to install `docker.io` + `docker-compose-plugin` if
  they are missing.
- Disk and RAM: the stack is **12 services**, and the OWASP ZAP
  and Metasploit services are active by default — they are
  pulled and started on a fresh install, so allow several GB
  of free disk for images and build cache, plus a few GB of
  RAM (ZAP and Metasploit each have a 1 GB memory limit in
  compose).
- Outbound internet for the first image pull/build.
- A user in the `docker` group (or run with `sudo`).
- `openssl` (the installer uses it to generate secrets and the
  TLS certificate).

## 2. Ports

Published host ports bind on **all interfaces by default**.
Firewall the host so only trusted networks can reach them —
in particular postgres (5433), the backend API (8001) and the
frontend (3001) are LAN-reachable by default, not
localhost-only. Do not port-forward MosNIC to the public
internet. See [SECURITY.md](SECURITY.md) §5.

| Service | Host port | Container port | Reachable from |
|---|---|---|---|
| nginx HTTP | **8080/tcp** | 80 | All interfaces — the web UI |
| nginx HTTPS | **8443/tcp** | 443 | All interfaces — self-signed cert by default (§11) |
| backend | 8001/tcp | 8000 | All interfaces — direct API access; firewall it |
| frontend | 3001/tcp | 80 | All interfaces — direct access; firewall it |
| postgres | 5433/tcp | 5432 | All interfaces — direct DB access (`psql`); firewall it |
| mosnic-syslog | 5514/udp, 5514/tcp | 514 | Syslog ingest. All interfaces unless `HOST_LAN_IP` is set (§4, [FEATURES.md](FEATURES.md)) |
| mosnic-syslog (TLS) | 6514/tcp | 6514 | Syslog over TLS; same bind rule |
| nmap-scanner (flow) | 2055/udp | 2055 | NetFlow v5/v9 collector, all interfaces |
| nmap-scanner (flow) | 6343/udp | 6343 | sFlow collector, all interfaces |
| nmap-scanner (flow) | 4739/udp | 4739 | IPFIX collector, all interfaces |
| redis | — | 6379 | Internal only (no host port) |
| zap | — | 8090 | Internal only |
| metasploit | — | 55553 | Internal only (RPC) |
| upgrader | — | 8899 | Internal only (also proxied by nginx under `/upgrader/`) |
| worker, scheduler | — | — | Internal only |

Change the web/API/DB ports in `.env` (`HTTP_PORT`,
`HTTPS_PORT`, `BACKEND_PORT`, `FRONTEND_PORT`,
`POSTGRES_PORT`) if they clash with other services on the
host.

## 3. Install

Run the installer from the repository root:

```bash
cd MosNIC
./install.sh
```

What the installer does:

1. Checks the platform (warns and continues if it is not
   Ubuntu 24.04); installs Docker/Compose on Ubuntu/Debian if
   missing.
2. Copies `.env.example` → `.env` (never overwrites an existing
   `.env`).
3. Generates `SECRET_KEY`, `ZAP_API_KEY`,
   `METASPLOIT_RPC_PASSWORD` and `POSTGRES_PASSWORD` with
   `openssl rand -hex 32` wherever `.env` still holds a
   `CHANGE-ME` placeholder, keeps `DATABASE_URL` in sync with
   the generated database password, and detects
   `DOCKER_GROUP_ID` (the host docker group id) if it is empty
   in `.env`. Secrets are generated **on the server only** —
   no secret is ever committed. There is no separate
   `JWT_SECRET_KEY` or `FERNET_KEY`: `SECRET_KEY` signs the
   JWTs and derives the credential-vault key (see
   [SECURITY.md](SECURITY.md) §3).
4. Generates a self-signed TLS certificate in `nginx/certs/`
   if none exists (never overwrites an existing pair). nginx
   serves HTTPS on :8443 with it; without the files nginx
   fails to start.
5. Validates the compose file (`docker compose config -q`),
   builds and starts all 12 services, waits for postgres +
   backend to report healthy, and prints the URLs.

Re-running the installer is safe: it keeps your `.env`, data
and certificate.

### Manual install (if you prefer)

```bash
cp .env.example .env
# Edit .env: replace every CHANGE-ME value (see §4), and set
# DOCKER_GROUP_ID to your host docker group id
# (`getent group docker`).
# Create the TLS certificate nginx needs, or it will not start:
mkdir -p nginx/certs
openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
  -keyout nginx/certs/privkey.pem -out nginx/certs/fullchain.pem \
  -subj "/CN=mosnic.local"
docker compose config -q
docker compose up -d --build
docker compose ps
```

## 4. Environment variables

All variables live in `.env` (see `.env.example` for the full
list with comments). The important ones:

| Variable | Default | Notes |
|---|---|---|
| `POSTGRES_USER` / `POSTGRES_DB` | `nnic` | |
| `POSTGRES_PASSWORD` | `CHANGE-ME` | Generated by install.sh; required by compose |
| `POSTGRES_PORT` | `5433` | Host port for direct DB access; change if 5433 clashes |
| `DATABASE_URL` | `postgresql+psycopg2://…` | Installer/compose-managed: compose builds the containers' URL from `POSTGRES_*`, and install.sh keeps the `.env` copy in sync. Must use `postgresql+psycopg2://`, never bare `postgresql://` |
| `SECRET_KEY` | `CHANGE-ME` | Generated by install.sh; required. Signs JWTs and derives the vault/TOTP encryption key — rotating it orphans stored credentials |
| `ZAP_API_KEY`, `METASPLOIT_RPC_PASSWORD` | `CHANGE-ME` | Generated by install.sh |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | `60` | Token lifetime |
| `CORS_ORIGINS` | `http://localhost:3001,http://localhost:8080` | Origins allowed direct browser → `:8001` API calls. The nginx-served UI is same-origin and needs no CORS entry |
| `BACKEND_PORT` / `FRONTEND_PORT` | `8001` / `3001` | |
| `HTTP_PORT` / `HTTPS_PORT` | `8080` / `8443` | |
| `HOST_LAN_IP` | `0.0.0.0` | Bind address for the syslog receiver ports (5514/6514). The default listens on **all interfaces**; set it to your LAN address to restrict the receiver to that interface |
| `SYSLOG_HOSTNAME` | `mosnic` | Hostname the syslog receiver stamps on received messages |
| `DOCKER_GROUP_ID` | *(empty)* | Host docker group id for the backend's Docker-socket access. Leave empty in a fresh `.env` so install.sh detects it |
| `MAX_CONCURRENT_SCANS` | `3` | Also the scanner Celery concurrency; the backend returns `429` beyond it |
| `SMTP_*` | empty | Optional mail channel for alerts/password reset (`SMTP_USE_TLS` defaults true). Empty `SMTP_HOST` disables mail |
| `ENVIRONMENT` / `LOG_LEVEL` | `production` / `INFO` | Passed into the containers; not currently read by the application code |

Target scope is **not** controlled from `.env`: there is no
enforced RFC1918 allowlist. The legacy
`ALLOWED_TARGET_NETWORKS` / `ALLOW_PUBLIC_TARGETS` values are
inert, and the per-scan host cap (default 1024) is the
`max_scan_hosts` setting in Settings. See
[SECURITY.md](SECURITY.md) §1 — only scan networks you own or
are authorised to test.

## 5. First login — setup wizard

1. Open **http://<host>:8080/setup** (or the URL the installer
   printed).
2. Create your account in the wizard. This first account is
   the **superadmin**, and the wizard is the only way it is
   created — no installer or script creates one, and there is
   no default password.
3. Log in at **http://<host>:8080/login**.
4. Confirm the setup status any time with:
   `curl http://<host>:8080/api/v1/setup/status`
   (expect `{"setup_completed": true}` after the wizard).

## 6. Running your first scan

1. In the UI, go to **Scans → New scan**.
2. Enter a target — an IP, CIDR, range, hostname, domain or
   wildcard, for example `192.168.1.0/24` for a typical LAN.
   Loopback/link-local/multicast/reserved targets are refused,
   and a scan is capped at 1024 expanded hosts by default
   (scope failures return `400`). There is no allowlist
   restricting you to private ranges, so only enter networks
   you own or are authorised to test (see
   [SECURITY.md](SECURITY.md) §1).
3. Pick a scan profile (8 built-in profiles are seeded on
   first boot) and a scan type, then start the scan.
4. Watch progress live (WebSocket) on the scan page, or poll
   the API with your token (see [API.md](API.md)).
5. Results land in **Devices** and **Topology**; reports
   (PDF/CSV) are downloadable from the scan page and stored
   in the `nnic_reports` volume.

Scan types include host discovery (ping sweep), port scan,
service/version detection and OS detection (needs the
scanner's `NET_ADMIN` capability — already granted in compose,
scanner service only).

Beyond scanning, MosNIC ingests syslog, collects
NetFlow/sFlow/IPFIX traffic, watches network-device configs
for drift, and ships in-app help guides — see
[FEATURES.md](FEATURES.md) and [DEEP_DISCOVERY.md](DEEP_DISCOVERY.md).

## 7. Day-to-day operations

```bash
docker compose ps                  # service states (12 services)
docker compose logs -f backend     # follow backend logs
docker compose logs -f nmap-scanner
docker compose logs -f worker scheduler
./scripts/healthcheck.sh           # nginx :8080, backend health, postgres :5433
docker compose restart backend     # restart one service
docker compose up -d --build       # rebuild after a code change
```

### Disk hygiene

ZAP and Metasploit images are large and start by default, so
keep an eye on free disk:

```bash
df -h /
docker image prune -f        # remove dangling images
docker builder prune -af     # reclaim build cache
docker system df
```

## 8. Backup & restore

```bash
./scripts/backup.sh            # full: pg_dump + reports + config -> backups/mosnic-backup-<ts>.tar.gz
./scripts/backup.sh --db-only  # database dump only -> backups/mosnic-db-<ts>.sql
./scripts/restore.sh backups/mosnic-backup-<ts>.tar.gz   # asks for RESTORE confirmation
```

- Retention: the newest **7** backups are kept; older ones are
  pruned automatically (`RETENTION=14 ./scripts/backup.sh`).
- Full backup archives contain a copy of `.env` — treat them
  as secret material and copy them off the host.
- Restore **replaces** the current database (drop + recreate)
  and, for full archives, the reports/backups volumes. Take a
  backup first if there is any doubt.

## 9. Upgrade

```bash
./scripts/update.sh            # backup -> git pull -> rebuild -> alembic -> health check
./scripts/update.sh v1.2.0     # check out a tag/branch first, then upgrade
```

In-app upgrades with snapshot/rollback are also available to
superadmins on the Updates page (served by the upgrader
sidecar — see [../upgrader/README.md](../upgrader/README.md)).

If the upgrade fails, roll back with the backup it just took:
`./scripts/restore.sh backups/mosnic-backup-<ts>.tar.gz`

## 10. Uninstall

```bash
./scripts/uninstall.sh                  # stops stack, deletes containers + volumes; KEEPS ./backups
./scripts/uninstall.sh --delete-backups # also deletes ./backups (asks twice)
```

## 11. HTTPS

HTTPS on :8443 is **on by default**. `install.sh` generates a
self-signed certificate in `nginx/certs/`
(`fullchain.pem` / `privkey.pem`) on first run, and the
compose file already mounts it into nginx — there is nothing
to uncomment. Your browser will warn about the self-signed
certificate on first visit; that is expected.

To use your own certificate (for example from Let's Encrypt),
replace the two files in `nginx/certs/` with your
`fullchain.pem` and `privkey.pem`, then recreate nginx:

```bash
docker compose up -d --force-recreate nginx
```

The UI is then at **https://<host>:8443/**. Plain HTTP on
:8080 remains available alongside it, and nginx deliberately
sends **no HSTS** header while it does (HSTS is host-based and
would force-upgrade the HTTP port). If you expose MosNIC
beyond a trusted LAN, firewall :8080 (and the other published
ports in §2) and use HTTPS — credentials cross the wire in
clear on plain HTTP.

## BloodHound services and AAA server profiles (1.33–1.38)

The BloodHound CE trio (`mosnic-bloodhound`, `-graph`, `-db`) starts
by default but publishes no ports; its passwords are generated by
`./install.sh` into `.env`. The RADIUS (`mosnic-radius`, UDP
1812/1813) and TACACS+ (`mosnic-tacacs`, TCP 49) daemons are compose
profiles and do not start by default: `docker compose --profile radius up -d`
/ `--profile tacacs`. Both bind `${HOST_LAN_IP}` (default all
interfaces — set it to your LAN address). Enabling either server in
the UI publishes no listener by itself.
