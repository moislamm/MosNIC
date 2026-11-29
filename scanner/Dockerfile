# MosNIC scanner image: python 3.12 + real nmap + nuclei binary.
# CAP_NET_RAW is granted ONLY in docker-compose.yml (cap_add), never here.
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Nuclei binary, pinned:
# installing the binary into this image (~136 MB installed, ~35 MB zip)
# instead of a 9th compose service running projectdiscovery/nuclei
# (~268 MB compressed image, v2.9.9 measured) — the server has 4.7 GB
# free. The zip is verified against the release checksums before
# unpacking. Flags used by scanner/nuclei_runner.py were verified
# against this version's `nuclei -h` — re-verify if the pin changes.
ARG NUCLEI_VERSION=3.11.1
RUN apt-get update && apt-get install -y --no-install-recommends nmap curl unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL -o /tmp/nuclei_${NUCLEI_VERSION}_linux_amd64.zip "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" \
    && curl -fsSL -o /tmp/nuclei_${NUCLEI_VERSION}_checksums.txt "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_checksums.txt" \
    && cd /tmp && sha256sum -c "nuclei_${NUCLEI_VERSION}_checksums.txt" --ignore-missing \
    && unzip -o nuclei_${NUCLEI_VERSION}_linux_amd64.zip -d /usr/local/bin nuclei \
    && chmod +x /usr/local/bin/nuclei \
    && rm -f /tmp/nuclei_${NUCLEI_VERSION}_linux_amd64.zip /tmp/nuclei_${NUCLEI_VERSION}_checksums.txt \
    && nuclei -version
# NOTE (pass-2 catch 2026-11-28): the zip MUST keep its release
# filename — the checksums file lists that exact name, and
# `sha256sum -c --ignore-missing` exits 1 ("no file was verified") if
# the file was renamed (e.g. to nuclei.zip), failing the build.
# Measured 2026-11-28: zip 46,148,343 bytes (~44 MB), binary
# 143,294,626 bytes (~137 MB).
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY backend ./backend
COPY scanner ./scanner
COPY worker ./worker
COPY scheduler ./scheduler
# VERSION file: backend/app/version.py reads /app/VERSION (repo root
# in the image layout). Without this the version endpoint reports
# "dev" live even though the tree's VERSION is 1.5.0 (found at deploy
# verification 2026-11-28 — no Dockerfile copied it).
COPY VERSION ./VERSION
# Runs as ROOT inside this container — deliberately, and only here.
# nmap SYN (-sS) / UDP (-sU) / OS (-O) scans need raw sockets. Docker
# grants cap_add NET_RAW/NET_ADMIN to the container, but a non-root
# process gets CapEff 0 (verified live 2026-11-28: uid 10001 had
# CapEff 0000000000000000, nmap failed "requires root privileges" /
# "Couldn't open a raw socket"); as root the same scan finds
# 22/tcp open in 0.19s. This container is single-purpose (Celery scan
# worker only, no web port, no shell exposed to users) and still has
# no privileged:true — only NET_RAW + NET_ADMIN from compose.
RUN mkdir -p /app/reports/scans /app/backups && chmod 755 /app/reports /app/reports/scans /app/backups
# Templates live in the nnic_nuclei_templates volume (mounted at
# /nuclei-templates by compose); the entrypoint updates them once at
# container start, never per scan. NUCLEI_TEMPLATES_DIR env overrides.
RUN chmod +x /app/scanner/entrypoint.sh
ENTRYPOINT ["/app/scanner/entrypoint.sh"]
# Runs the Celery scan worker (queue 'scans'); same code as worker image.
CMD ["celery", "-A", "worker.celery_app", "worker", "-Q", "scans", "--loglevel=info"]
