# MosNIC — Security

MosNIC is a network scanner. Misused, it is a reconnaissance tool.
This document states the controls that keep it a defensive tool
on networks you own or are authorised to test.

## 1. Target scope — operator responsibility

**MosNIC does not enforce an RFC1918 allowlist.** There is no
built-in restriction to private address space. Any IP address,
CIDR, IP range, hostname, domain or wildcard you enter is
accepted as a scan target, subject only to:

- **Always-blocked ranges:** loopback, link-local, multicast,
  reserved and unspecified addresses are refused.
- **Host cap:** a scan may cover at most `MAX_SCAN_HOSTS`
  expanded hosts (default 1024; changeable by a superadmin via
  the `max_scan_hosts` setting in Settings).

Scope failures (blocked range, over the cap, unresolvable name,
invalid format) return `400` before any packet is sent.

The legacy `ALLOWED_TARGET_NETWORKS` and `ALLOW_PUBLIC_TARGETS`
settings are still read for backwards compatibility but are
**inert** — they do not restrict what may be scanned, whatever
values they hold. Do not rely on them as a safety control.

That means the operator is responsible for scope: **only scan
networks and hosts you own or have explicit authorisation to
test.** MosNIC will happily scan a public address if you ask it
to. Restrict who can run scans (see §2), and keep MosNIC itself
off the public internet (see §5).

## 2. Authentication & RBAC

- All `/api/v1/*` routes require authentication (a JWT sent as
  `Authorization: Bearer …`, or an API key); unauthenticated
  requests get `401`.
- Four built-in roles, plus per-engine permission keys (each
  engine has its own view/run/manage-style keys, so access can
  be granted engine by engine):
  - **junior** — view only.
  - **senior** — junior, plus run and manage engines/scans.
  - **manager** — senior, plus user management and approvals
    (for example config-drift baseline approval).
  - **superadmin** — every permission, including settings and
    upgrades.
- Legacy role names are aliases only: `admin` → `superadmin`,
  `network_admin` → `senior`, `readonly` → `junior`.
- The first account is created only through the setup wizard
  (`/setup`) and is a superadmin. There is no default password
  and no script creates an account — see
  [DEPLOYMENT.md](DEPLOYMENT.md) §5.
- Passwords are hashed with argon2; plaintext passwords are
  never logged or stored.

## 3. Secrets

- Secrets live only in `.env` on the server. `./install.sh`
  generates `SECRET_KEY`, `ZAP_API_KEY`,
  `METASPLOIT_RPC_PASSWORD` and `POSTGRES_PASSWORD` with
  `openssl rand -hex 32` wherever `.env` still holds a
  `CHANGE-ME` placeholder. `.env` is git-ignored and never
  committed; `.env.example` holds only placeholders.
- `SECRET_KEY` does double duty: it signs the JWTs, and the
  Fernet key that encrypts stored credentials (the vault) and
  TOTP secrets is derived from it. There is no separate
  `JWT_SECRET_KEY` or `FERNET_KEY` — those names are reserved
  and not read by any service.
- **Rotating `SECRET_KEY` orphans stored vault/TOTP
  credentials** — they can no longer be decrypted and must be
  re-entered. It also invalidates every issued JWT.
- Backups (`backups/*.tar.gz`) contain a copy of `.env` — treat
  them as secret material and keep them off-host /
  access-controlled.
- Never paste a secret into logs, tickets or chat.

## 4. Least privilege

No service runs with `privileged: true`. Two services mount the
Docker socket, which is host-root-equivalent control; that is
the largest privilege in the stack and is deliberate:

| Service | Privilege | Why |
|---|---|---|
| `nmap-scanner` | `cap_add: NET_RAW, NET_ADMIN` | Raw SYN/ICMP probes + OS detection. The only service with added capabilities. |
| `backend` | `/var/run/docker.sock` mounted `:ro`, plus the host docker group (`DOCKER_GROUP_ID`) | Health page container list/stats. Note `:ro` does **not** make the Docker API read-only — the protection is code-level: the backend issues GET requests only (list/inspect/one-shot stats, never create/start/stop/remove/exec) and filters the list to the MosNIC project. |
| `upgrader` | `/var/run/docker.sock` mounted read-write | Safe upgrades/rollback: it must stop, rebuild and start containers and restore the database even if the backend is broken. Contained by: no host port, superadmin JWT on every request except `/health`, stdlib-only single-purpose code. See [../upgrader/README.md](../upgrader/README.md). |
| `nginx` | read-only config/certs mounts (`:ro`) | Config cannot be rewritten from inside the container. |
| everything else | none | No added capabilities, no Docker socket. |

Because the backend and upgrader hold the Docker socket, treat
access to MosNIC — especially superadmin — as access to the
host. Do not expose the stack to untrusted networks.

## 5. Network exposure

Published host ports bind on **all interfaces by default**
unless noted. Firewall the host so only trusted networks can
reach them; do not port-forward MosNIC to the public internet.

| Host port | Service | Notes |
|---|---|---|
| 8080/tcp | nginx HTTP | The web UI: `http://<host>:8080/` |
| 8443/tcp | nginx HTTPS | On by default with a self-signed certificate generated by `install.sh` (see [DEPLOYMENT.md](DEPLOYMENT.md) §11) |
| 8001/tcp | backend API | Direct API access; the UI normally goes through nginx. All interfaces — firewall it. |
| 3001/tcp | frontend | Direct frontend access. All interfaces — firewall it. |
| 5433/tcp | postgres | Direct DB access (e.g. `psql`). All interfaces — firewall it; the database password is the only barrier. |
| 5514/udp, 5514/tcp | syslog receiver | Log ingest (see [FEATURES.md](FEATURES.md)). Binds all interfaces unless `HOST_LAN_IP` is set to your LAN address. |
| 6514/tcp | syslog receiver (TLS) | Same bind rule as 5514. |
| 2055/udp | flow collector | NetFlow v5/v9. All interfaces. |
| 6343/udp | flow collector | sFlow. All interfaces. |
| 4739/udp | flow collector | IPFIX. All interfaces. |

Internal only (no host port): redis (6379), ZAP (8090),
Metasploit RPC (55553), upgrader (8899), and the worker,
scheduler and syslog services' internal ports. These are
reachable only on the internal Docker network (the upgrader is
also proxied by nginx under `/upgrader/` for superadmin
rollback).

- HTTP on :8080 and HTTPS on :8443 are both served by default.
  Credentials cross the wire in clear on plain HTTP — use
  HTTPS, or keep :8080 on a trusted LAN only.
- Security headers are set by nginx (`X-Content-Type-Options`,
  `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy`). There is
  deliberately **no HSTS** header while plain HTTP on :8080
  remains available: HSTS is host-based and would force-upgrade
  the HTTP port in browsers that had visited :8443.
- `client_max_body_size 20m` caps upload abuse.

## 6. Data & retention

- Scan results, devices and reports are stored in Postgres
  (`nnic_pgdata`) and the `nnic_reports` volume on the server.
- Reports may contain internal network topology — treat exports
  as internal data; do not share them outside the organisation.
- Backups are retained for 7 by default (`RETENTION` in
  `scripts/backup.sh`); delete old ones off-host too. Backups
  contain `.env` (see §3).
- Uninstall (`scripts/uninstall.sh`) deletes volumes; backups
  are kept unless `--delete-backups` is explicitly given.

## 7. Audit

- Logins, scan starts/stops and administrative actions are
  recorded in the backend audit log, readable at
  `GET /api/v1/logs` (there is no `/api/v1/alerts` endpoint).
- Container logs are the fallback audit trail:
  `docker compose logs backend nmap-scanner`.

## AAA servers (RADIUS/TACACS+)

Both servers are off by default, run only under explicit compose
profiles, and must stay on a trusted LAN: legacy TACACS+ is
obfuscation, not encryption. Bind `HOST_LAN_IP` to the LAN address,
never WAN-forward UDP 1812/1813 or TCP 49, and keep a local
break-glass admin on every network device. External login methods
(RADIUS/TACACS+ client, Entra ID) are off by default and fall
through to local accounts.
