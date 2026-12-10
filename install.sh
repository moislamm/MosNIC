#!/usr/bin/env bash
# MosNIC — Mo's Network Intelligence Centre — one-command installer.
#
# Run from the root of a cloned MosNIC repository:
#   git clone <repo-url> mosnic
#   cd mosnic
#   ./install.sh
#
# What it does:
#   1. Checks it is being run from the repo root (docker-compose.yml
#      + .env.example must be in the current directory).
#   2. Checks Docker Engine + Compose v2 are available. On
#      Ubuntu/Debian it offers to install docker.io +
#      docker-compose-plugin via apt (with sudo) when they are
#      missing; on other systems it prints manual install
#      instructions and stops.
#   3. Copies .env.example to .env if there is no .env yet. It NEVER
#      overwrites an existing .env and never touches existing data,
#      so re-running this script is safe.
#   4. Generates SECRET_KEY, ZAP_API_KEY, METASPLOIT_RPC_PASSWORD
#      and POSTGRES_PASSWORD with `openssl rand -hex 32` wherever
#      .env still holds a placeholder (CHANGE-ME… or <redacted>),
#      and keeps DATABASE_URL in sync with the generated database
#      password. No secret is ever written anywhere except .env,
#      and no secret is hardcoded in this script.
#   5. Detects the host `docker` group id and writes it to .env as
#      DOCKER_GROUP_ID (the backend needs it for read-only Docker
#      socket access on the Health page).
#   6. Generates a self-signed TLS certificate (nginx/certs/) if none
#      exists, so nginx HTTPS works on first boot; an existing pair is
#      never overwritten (the user may have replaced it with their own
#      certificate).
#   7. Warns about any MosNIC host port already in use, naming the
#      port and the .env variable that overrides it.
#   8. Validates the compose file, builds and starts all services,
#      waits for postgres + backend to report healthy, prints
#      `docker compose ps`, then prints the web URL, the setup
#      wizard URL, the API docs URL and the next steps.
#
# This installer NEVER creates an admin account and contains no
# password. The first admin is created only through the setup
# wizard in the browser (see the URLs printed at the end).
#
# Target scope (post-1.8.1): any IP, CIDR, range, hostname, domain
# or wildcard you enter, except loopback, link-local and multicast
# addresses (always blocked) and a 1024-host cap per scan
# (MAX_SCAN_HOSTS in .env).

set -euo pipefail

# ---------------------------------------------------------------- banners
banner() { printf '\n=== %s ===\n' "$*"; }
info()   { printf '  %s\n' "$*"; }
warn()   { printf '  WARNING: %s\n' "$*" >&2; }
die()    { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

# ------------------------------------------------------------ repo root
if [[ ! -f docker-compose.yml || ! -f .env.example ]]; then
  die "This script must be run from the root of a cloned MosNIC repository.
  Expected to find docker-compose.yml and .env.example in the current
  directory, but at least one is missing.
  Clone the repository, cd into it, and run ./install.sh from there."
fi

banner "MosNIC installer"

# ------------------------------------------------------------ OS notice
# Any Linux with Docker works. Ubuntu 24.04 is the tested target;
# anything else gets a warning, not a refusal.
OS_PRETTY="unknown Linux"
OS_ID=""
OS_ID_LIKE=""
if [[ -f /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_PRETTY="${PRETTY_NAME:-unknown Linux}"
  OS_ID="${ID:-}"
  OS_ID_LIKE="${ID_LIKE:-}"
fi
info "Operating system: ${OS_PRETTY}"
if [[ "${OS_PRETTY}" != *"Ubuntu 24.04"* ]]; then
  warn "Ubuntu 24.04 is the tested platform. You are on ${OS_PRETTY} —"
  warn "continuing anyway, as long as Docker + Compose v2 are available."
fi

# ------------------------------------------------------------ prerequisites
command -v openssl >/dev/null 2>&1 \
  || die "openssl is required (to generate secrets) but was not found.
  Install it first (Ubuntu/Debian: sudo apt-get install -y openssl), then re-run ./install.sh."

DOCKER_OK=0
COMPOSE_OK=0
command -v docker >/dev/null 2>&1 && DOCKER_OK=1
if [[ "${DOCKER_OK}" -eq 1 ]] && docker compose version >/dev/null 2>&1; then
  COMPOSE_OK=1
fi

if [[ "${DOCKER_OK}" -eq 0 || "${COMPOSE_OK}" -eq 0 ]]; then
  banner "Docker is missing"
  IS_DEBIAN=0
  case " ${OS_ID} ${OS_ID_LIKE} " in
    *" debian "*|*" ubuntu "*) IS_DEBIAN=1 ;;
  esac
  if [[ "${IS_DEBIAN}" -eq 1 ]]; then
    info "Docker and/or Compose v2 were not found."
    printf 'Install Docker (docker.io + docker-compose-plugin) via apt now? [y/N] '
    read -r answer || answer=""
    case "${answer}" in
      y|Y|yes|YES)
        info "Installing docker.io and docker-compose-plugin (needs sudo)…"
        sudo apt-get update
        sudo apt-get install -y docker.io docker-compose-plugin
        ;;
      *)
        die "Docker install declined. Install Docker Engine + the Compose v2 plugin,
  then re-run ./install.sh.
  Ubuntu/Debian: sudo apt-get install -y docker.io docker-compose-plugin
  Other systems: https://docs.docker.com/engine/install/"
        ;;
    esac
    command -v docker >/dev/null 2>&1 \
      || die "docker is still not available after the apt install. Install Docker Engine
  manually (https://docs.docker.com/engine/install/) and re-run ./install.sh."
    docker compose version >/dev/null 2>&1 \
      || die "docker is installed but 'docker compose' (Compose v2 plugin) is not.
  Install the Compose v2 plugin (Ubuntu/Debian: sudo apt-get install -y docker-compose-plugin)
  and re-run ./install.sh."
  else
    die "Docker Engine + the Compose v2 plugin are required but were not found.
  Install them manually for your system, then re-run ./install.sh:
    https://docs.docker.com/engine/install/
  (On Ubuntu/Debian: sudo apt-get install -y docker.io docker-compose-plugin)"
  fi
fi

info "Docker: $(docker --version)"
info "Compose: $(docker compose version --short 2>/dev/null || docker compose version)"

# A quick sanity check that the daemon answers. A common cause of
# failure here is the user not being in the `docker` group yet.
if ! docker info >/dev/null 2>&1; then
  warn "docker is installed but 'docker info' failed — the daemon may not be"
  warn "running, or your user may not be in the 'docker' group yet."
  warn "Try: sudo systemctl start docker"
  warn "  or: sudo usermod -aG docker \"\$USER\"  (then log out and back in)"
  warn "  or run this installer with sudo."
  die "Cannot talk to the Docker daemon. Fix that and re-run ./install.sh."
fi

# ------------------------------------------------------------------- .env
banner "Configuration (.env)"
if [[ ! -f .env ]]; then
  cp .env.example .env
  chmod 600 .env
  info "Created .env from .env.example (permissions 600)."
else
  info "Found an existing .env — it will NOT be overwritten."
  info "Only placeholder secret values in it will be filled in."
fi

# Read one KEY=value line from .env (value only, no quotes handling —
# .env.example uses plain values).
env_get() {
  local key="$1" line
  line="$(grep -m1 -E "^${key}=" .env || true)"
  printf '%s' "${line#*=}"
}

# Replace (or append) one KEY=value line in .env, preserving every
# other line byte-for-byte. Pure bash — no sed escaping pitfalls with
# URLs and passwords.
env_set() {
  local key="$1" value="$2" tmp found=0
  tmp="$(mktemp)"
  while IFS= read -r line || [[ -n "${line}" ]]; do
    if [[ "${line}" =~ ^${key}= ]]; then
      printf '%s=%s\n' "${key}" "${value}" >> "${tmp}"
      found=1
    else
      printf '%s\n' "${line}" >> "${tmp}"
    fi
  done < .env
  if [[ "${found}" -eq 0 ]]; then
    printf '%s=%s\n' "${key}" "${value}" >> "${tmp}"
  fi
  mv "${tmp}" .env
}

# A value still needs a generated secret when it is empty, a
# CHANGE-ME placeholder, or the literal <redacted> left in
# .env.example by sanitisation.
needs_secret() {
  local value="$1"
  [[ -z "${value}" || "${value}" == *CHANGE-ME* || "${value}" == "<redacted>" ]]
}

gen_secret() { openssl rand -hex 32; }

# Generate the secrets wherever a placeholder remains (incl. BloodHound).
for key in SECRET_KEY ZAP_API_KEY METASPLOIT_RPC_PASSWORD POSTGRES_PASSWORD BLOODHOUND_ADMIN_PASSWORD BLOODHOUND_NEO4J_PASSWORD BLOODHOUND_DB_PASSWORD; do
  current="$(env_get "${key}")"
  if needs_secret "${current}"; then
    env_set "${key}" "$(gen_secret)"
    info "Generated ${key}."
  else
    info "${key} is already set — leaving it untouched."
  fi
done

# Keep DATABASE_URL in sync with the generated database password:
# replace only the password segment (between "://user:" and "@"),
# preserving the scheme, host, port and database name.
POSTGRES_USER="$(env_get POSTGRES_USER)"
POSTGRES_USER="${POSTGRES_USER:-nnic}"
POSTGRES_DB="$(env_get POSTGRES_DB)"
POSTGRES_DB="${POSTGRES_DB:-nnic}"
POSTGRES_PASSWORD="$(env_get POSTGRES_PASSWORD)"
DATABASE_URL="$(env_get DATABASE_URL)"

if [[ -z "${DATABASE_URL}" ]]; then
  DATABASE_URL="postgresql+psycopg2://${POSTGRES_USER}:${POSTGRES_PASSWORD}@postgres:5432/${POSTGRES_DB}"
  env_set DATABASE_URL "${DATABASE_URL}"
  info "DATABASE_URL was missing — built it from POSTGRES_USER/POSTGRES_DB."
elif [[ "${DATABASE_URL}" == *CHANGE-ME* || "${DATABASE_URL}" == *"<redacted>"* ]]; then
  scheme="${DATABASE_URL%%://*}"
  remainder="${DATABASE_URL#*://}"
  if [[ "${remainder}" == *"@"* ]]; then
    userpass="${remainder%%@*}"
    after_at="${remainder#*@}"
    db_user="${userpass%%:*}"
    DATABASE_URL="${scheme}://${db_user}:${POSTGRES_PASSWORD}@${after_at}"
  else
    DATABASE_URL="postgresql+psycopg2://${POSTGRES_USER}:${POSTGRES_PASSWORD}@postgres:5432/${POSTGRES_DB}"
  fi
  env_set DATABASE_URL "${DATABASE_URL}"
  info "DATABASE_URL password updated to match POSTGRES_PASSWORD."
else
  info "DATABASE_URL is already set — leaving it untouched."
fi

# DATABASE_URL must use the psycopg2 driver. A bare postgresql://
# scheme makes SQLAlchemy default to psycopg (v3), which is not
# installed in the MosNIC images, and the backend crash-loops.
DATABASE_URL="$(env_get DATABASE_URL)"
case "${DATABASE_URL}" in
  postgresql+psycopg2://*) ;;
  *)
    die "DATABASE_URL must start with postgresql+psycopg2://
  Current value starts with: ${DATABASE_URL%%://*}://
  Fix DATABASE_URL in .env (see .env.example), then re-run ./install.sh."
    ;;
esac
if [[ "${DATABASE_URL}" == *CHANGE-ME* || "${DATABASE_URL}" == *"<redacted>"* ]]; then
  die "DATABASE_URL still contains a placeholder value. Fix it in .env, then re-run ./install.sh."
fi

# ------------------------------------------------------- docker group id
# The backend needs the host docker group id for read-only Docker
# socket access (Health page container list). Detect it; if the
# host has no `docker` group, leave the compose default alone.
if [[ -z "$(env_get DOCKER_GROUP_ID)" ]]; then
  if DOCKER_GID="$(getent group docker | cut -d: -f3)" && [[ -n "${DOCKER_GID}" ]]; then
    env_set DOCKER_GROUP_ID "${DOCKER_GID}"
    info "Detected host docker group id ${DOCKER_GID} (DOCKER_GROUP_ID)."
  else
    warn "No 'docker' group found on this host (getent group docker)."
    warn "DOCKER_GROUP_ID was not written; compose will use its default (988)."
    warn "If the Health page cannot list containers, set DOCKER_GROUP_ID in .env"
    warn "to your host docker group id and run: docker compose up -d backend"
  fi
else
  info "DOCKER_GROUP_ID is already set in .env — leaving it untouched."
fi

# ------------------------------------------------- TLS certificate
# nginx serves HTTPS (port 8443) with a self-signed certificate; the
# certs volume is mounted read-only into nginx, so the files must
# exist before `docker compose up` or nginx fails to start. Generate
# them on first run only — never overwrite an existing pair, so a
# user-supplied certificate survives re-runs of this installer.
banner "TLS certificate (self-signed, for nginx HTTPS)"
if [[ ! -f nginx/certs/fullchain.pem || ! -f nginx/certs/privkey.pem ]]; then
  mkdir -p nginx/certs
  openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
    -keyout nginx/certs/privkey.pem -out nginx/certs/fullchain.pem \
    -subj "/CN=mosnic.local" \
    -addext "subjectAltName=DNS:mosnic.local,IP:127.0.0.1" >/dev/null 2>&1
  info "Generated a self-signed certificate (nginx/certs/, CN=mosnic.local)."
  info "Your browser will warn about it on first visit — that is expected;"
  info "accept it once (Firefox: Advanced -> Accept the Risk and Continue)."
else
  info "TLS certificate already exists — leaving it untouched."
fi

# ------------------------------------------------------------ port check
banner "Port check"
# Map each MosNIC host port to the .env variable that overrides it.
# These are read from .env (falling back to the compose defaults).
HTTP_PORT="$(env_get HTTP_PORT)";     HTTP_PORT="${HTTP_PORT:-8080}"
HTTPS_PORT="$(env_get HTTPS_PORT)";   HTTPS_PORT="${HTTPS_PORT:-8443}"
FRONTEND_PORT="$(env_get FRONTEND_PORT)"; FRONTEND_PORT="${FRONTEND_PORT:-3001}"
BACKEND_PORT="$(env_get BACKEND_PORT)";   BACKEND_PORT="${BACKEND_PORT:-8001}"
POSTGRES_PORT="$(env_get POSTGRES_PORT)"; POSTGRES_PORT="${POSTGRES_PORT:-5433}"

PORT_CONFLICT=0
if command -v ss >/dev/null 2>&1; then
  check_port() {
    local port="$1" var="$2" service="$3"
    if ss -ltn 2>/dev/null | grep -qE "[:.]${port}[[:space:]]"; then
      warn "Port ${port} (${service}) is already in use on this host."
      warn "  Change it in .env with ${var}=<free-port> and re-run ./install.sh,"
      warn "  or stop whatever is using port ${port} first."
      PORT_CONFLICT=1
    else
      info "Port ${port} (${service}) is free."
    fi
  }
  check_port "${HTTP_PORT}"     HTTP_PORT     "nginx HTTP / web UI"
  check_port "${HTTPS_PORT}"    HTTPS_PORT    "nginx HTTPS"
  check_port "${FRONTEND_PORT}" FRONTEND_PORT "frontend"
  check_port "${BACKEND_PORT}"  BACKEND_PORT  "backend API"
  check_port "${POSTGRES_PORT}" POSTGRES_PORT "postgres"
  if [[ "${PORT_CONFLICT}" -eq 1 ]]; then
    warn "One or more ports above are already in use. The stack will fail to"
    warn "start until the clash is resolved — fix the .env overrides named"
    warn "above and re-run ./install.sh. Continuing to the build step anyway"
    warn "so you can see the full error if you prefer."
  fi
else
  warn "'ss' was not found, so port conflicts could not be checked."
  warn "If 'docker compose up' fails with a port clash, change the port in"
  warn ".env (HTTP_PORT / HTTPS_PORT / FRONTEND_PORT / BACKEND_PORT /"
  warn "POSTGRES_PORT) to a free port and re-run ./install.sh."
fi

# ------------------------------------------------------- validate + start
banner "Validating compose file"
docker compose config -q
info "docker compose config -q: OK"

banner "Building and starting MosNIC (this pulls several large images on first run)"
docker compose up -d --build

# ------------------------------------------------------------- wait loop
banner "Waiting for services to become healthy"

# postgres: up to ~90 s via pg_isready inside the container.
POSTGRES_READY=0
for _ in $(seq 1 18); do
  if docker compose exec -T postgres pg_isready -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" >/dev/null 2>&1; then
    POSTGRES_READY=1
    break
  fi
  sleep 5
done
if [[ "${POSTGRES_READY}" -eq 1 ]]; then
  info "postgres is ready."
else
  warn "postgres did not report ready within ~90 s. Check: docker compose logs postgres"
fi

# backend: up to ~180 s via its /health endpoint on the host port.
BACKEND_READY=0
if command -v curl >/dev/null 2>&1; then
  HEALTH_CMD=(curl -fsS "http://127.0.0.1:${BACKEND_PORT}/health")
elif command -v wget >/dev/null 2>&1; then
  HEALTH_CMD=(wget -q -O /dev/null "http://127.0.0.1:${BACKEND_PORT}/health")
else
  HEALTH_CMD=()
  warn "Neither curl nor wget was found, so the backend health check is skipped."
fi
if [[ "${#HEALTH_CMD[@]}" -gt 0 ]]; then
  for _ in $(seq 1 36); do
    if "${HEALTH_CMD[@]}" >/dev/null 2>&1; then
      BACKEND_READY=1
      break
    fi
    sleep 5
  done
  if [[ "${BACKEND_READY}" -eq 1 ]]; then
    info "backend is healthy."
  else
    warn "backend did not answer /health within ~180 s. Check: docker compose logs backend"
    warn "The stack may still be starting (first boot builds the frontend and warms"
    warn "caches). Wait a minute, then check: docker compose ps"
  fi
fi

banner "Service status"
docker compose ps || true

# ------------------------------------------------------------------ URLs
HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
if [[ -z "${HOST_IP}" ]]; then
  HOST_IP="localhost"
fi

banner "MosNIC is up"
info "Web UI:      http://${HOST_IP}:${HTTP_PORT}/"
info "Web UI (HTTPS, self-signed certificate — accept the browser warning once):"
info "             https://${HOST_IP}:${HTTPS_PORT}/"
info "Setup wizard (create the admin account — there is no default password):"
info "             http://${HOST_IP}:${HTTP_PORT}/setup"
info "API docs:    http://${HOST_IP}:${HTTP_PORT}/docs"
info "Direct API:  http://${HOST_IP}:${BACKEND_PORT}/docs"
if [[ "${HOST_IP}" != "localhost" ]]; then
  info "Also reachable on this host as: http://localhost:${HTTP_PORT}/"
fi
printf '\nNext steps:\n'
printf '  1. Open the setup wizard URL above and create your admin account.\n'
printf '  2. Log in, add a target (an IP, CIDR, range, hostname, domain or\n'
printf '     wildcard) and run your first scan.\n'
printf '  3. Useful commands: docker compose ps | docker compose logs -f backend\n'
printf '     Full guide: docs/DEPLOYMENT.md — troubleshooting: docs/TROUBLESHOOTING.md\n'
printf '\nNote: loopback, link-local and multicast targets are always blocked,\n'
printf 'and each scan is capped at %s hosts (MAX_SCAN_HOSTS in .env).\n' \
  "$(env_get MAX_SCAN_HOSTS)"
