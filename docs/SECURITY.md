# MosNIC — Security

MosNIC is a network scanner. Misused, it is a reconnaissance tool.
This document states the controls that keep it a defensive tool
on the user's own networks.

## 1. Target scope (what is blocked)

There is no allowlist gate: any target you enter — IP, CIDR, range,
hostname, domain or wildcard — is scanned, subject only to two hard
limits enforced in the backend before any packet is sent:

- loopback (`127.0.0.0/8`), link-local (`169.254.0.0/16`) and
  multicast addresses are always refused;
- each scan is capped at 1024 hosts by default (`MAX_SCAN_HOSTS`).

`ALLOWED_TARGET_NETWORKS` and `allow_public_targets` are still
accepted and stored for backward compatibility, but they are INERT —
they gate nothing. Only scan networks you own or are authorised to
scan; MosNIC is a defensive tool for your own networks.

## 2. Authentication & RBAC

- All `/api/v1/*` routes require a JWT (`Authorization: Bearer …`);
  unauthenticated requests get `401`.
- Roles: **junior**, **senior**, **manager** and **superadmin**
  (128 permission keys; roles are customisable in the UI, and
  custom roles can be created). The admin created in the setup
  wizard is a superadmin.
- The first admin is created only through the setup wizard
  (`/setup`). There is no default password and no script creates
  an admin — see docs/DEPLOYMENT.md §5.
- Passwords are hashed (bcrypt/argon2 — backend's choice);
  plaintext passwords are never logged or stored.

## 3. Secrets

- Secrets live only in `.env` on the host (generated there by
  `./install.sh` with `openssl rand -hex 32`). `.env` is git-ignored
  and never committed; `.env.example` holds only `CHANGE-ME`
  placeholders.
- `SECRET_KEY`, `POSTGRES_PASSWORD`, `ZAP_API_KEY` and
  `METASPLOIT_RPC_PASSWORD` are required by compose (`${VAR:?…}`) —
  the stack refuses to start without them. `JWT_SECRET_KEY` and
  `FERNET_KEY` are reserved for future use and are not read by any
  service in the current code.
- Backups (`backups/*.tar.gz`) contain a copy of `.env` — treat
  them as secret material and keep them off-host / access-controlled.
- Never paste a secret into logs, tickets or chat.

## 4. Least privilege

| Service | Privilege | Why |
|---|---|---|
| `nmap-scanner` | `cap_add: NET_RAW, NET_ADMIN` | Raw SYN/ICMP probes + OS detection. The **only** service with capabilities. |
| everything else | none | No `privileged: true` anywhere in the stack. |
| `postgres` | no host ports beyond 5433 | DB reachable from localhost only (bind `127.0.0.1` in practice via the published port). |
| `redis` | no host port at all | Internal network only. |
| `nginx` | read-only config mounts (`:ro`) | Config cannot be rewritten from inside the container. |

Container images are slim (`python:3.12-slim`,
`node:20-alpine`, `nginx:alpine`, `postgres:18-alpine`,
`redis:7-alpine`) to shrink the attack surface as well as disk.

## 5. Network exposure

- The UI is served on the host's LAN address by default:
  `http://<your-server>:8080/`. There is no port-forwarding or
  public exposure in this design.
- HTTP (not HTTPS) is the default on :8080. For any exposure
  beyond the trusted LAN, enable TLS on :8443 first
  (docs/DEPLOYMENT.md §11) — credentials cross the wire on login.
- Security headers are set by nginx (`X-Content-Type-Options`,
  `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy`, plus HSTS
  once HTTPS is enabled).
- `client_max_body_size 20m` caps upload abuse (report uploads).

## 6. Data & retention

- Scan results, devices and reports are stored in Postgres
  (`nnic_pgdata`) and the `nnic_reports` volume on the host.
- Reports may contain internal network topology — treat exports
  as internal data; do not share them outside the organisation.
- Backups are retained for 7 by default (`RETENTION` in
  `scripts/backup.sh`); delete old ones off-host too.
- Uninstall (`scripts/uninstall.sh`) deletes volumes; backups
  are kept unless `--delete-backups` is explicitly given.

## 7. Audit

- All scan starts/stops, logins and admin actions are recorded
  in the backend audit log (see `GET /api/v1/logs`).
- Container logs are the fallback audit trail:
  `docker compose logs backend nmap-scanner`.
