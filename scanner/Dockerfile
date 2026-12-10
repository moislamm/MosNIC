# MosNIC scanner image: python 3.14 + real nmap + nuclei + twelve
# engines (the nine 1.10.0 engines + the three 1.14.0 engines:
# Prowler, massdns, subfinder).
# CAP_NET_RAW is granted ONLY in docker-compose.yml (cap_add), never here.
#
# Base image (1.10.0 decision, see the project notes): python:3.14-slim-bookworm
# — the BOOKWORM variant is pinned deliberately, not the plain
# python:3.14-slim (trixie): the Debian package names below
# (libpcap0.8, zmap 2.1.1, onesixtyone, snmp 5.9.3) are the bookworm
# ones. TheHarvester 5.0.0 needs Python >= 3.14 (the probe verified
# 5.0.0 installs on Python 3.14.10 in 1m13s); the backend/worker
# images stay on python:3.12-slim.
# If the bookworm tag ever stops resolving, fall back to
# python:3.14-slim (trixie) and rename libpcap0.8 -> libpcap0.8t64.
FROM python:3.14-slim-bookworm
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Nuclei binary, pinned. Choice recorded 2026-11-28 (see the project notes):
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
# ---------------------------------------------------------------------
# 1.10.0 engines. Pins (see the project notes for the per-engine rationale):
#   theHarvester 5.0.0 (git commit pin — there is NO 5.0.0 tag/branch:
#     5.0.0 is unreleased on main; the probe installed main at commit
#     dcd906d (2026-11-21, __version__ = '5.0.0'). The first 1.10.0
#     build used --branch "5.0.0", the clone failed, and the probe
#     tail's `|| true` masked the failure — the image shipped with
#     NO theHarvester/amass/whatweb/nikto/gobuster/ffuf and the
#     scanner crash-looped. The clone below pins that exact commit.
#   masscan 1.3.2 (bookworm apt; its .deb does NOT declare the
#     libpcap dependency, so libpcap0.8 is installed explicitly —
#     without it masscan fails "failed to load libpcap shared library")
#   Amass v4.2.0 (GitHub release zip; v5's daemon is broken, upstream
#     issue #1082)
#   WhatWeb git v0.6.4 (apt has 0.5.5) + ruby + ruby-addressable
#   Nikto git 2.6.1 (apt has 2.1.5, which has two XML output bugs) +
#     libxml-writer-perl + libjson-perl (2.6.1 REQUIRES XML::Writer) +
#     libnet-ssleay-perl + libio-socket-ssl-perl (1.17.15: Nikto's
#     TLS/SSL support REQUIRES Net::SSLeay — without it every HTTPS
#     scan fails with "TLS/SSL support not available" and no XML
#     output, while HTTP scans work fine, so the missing packages
#     shipped unnoticed from 1.10.0 until a user hit it live
#     2026-12-01. The probe below fails the build if SSL support
#     is missing — a bare `nikto -Version` exits 0 even then.)
#   Gobuster 3.8.2 (GitHub tarball + sha256)
#   ffuf 2.3.0 (GitHub tarball + sha256)
#   snmpwalk (apt snmp) + onesixtyone (apt)
#   ZMap 2.1.1 (bookworm apt)
# All downloads are verified (sha256 where the project publishes one;
# Amass v4.2.0 publishes no checksums file — the build instead runs
# `amass -version` and the deploy agent records the observed zip
# sha256 in the project notes on first build). Every binary gets a version
# probe at the end of this RUN: a missing/renamed asset fails the
# build loudly instead of failing the first scan at 03:00.
# ---------------------------------------------------------------------
ARG HARVESTER_COMMIT=dcd906d3270ef9125753053c91177785b6c065a2
ARG AMASS_VERSION=4.2.0
ARG GOBUSTER_VERSION=3.8.2
ARG FFUF_VERSION=2.3.0
RUN apt-get update && apt-get install -y --no-install-recommends \
        git masscan libpcap0.8 zmap snmp onesixtyone \
        ruby ruby-addressable libxml-writer-perl libjson-perl \
        libnet-ssleay-perl libio-socket-ssl-perl \
    && rm -rf /var/lib/apt/lists/* \
    && git clone --depth 1 \
        https://github.com/laramies/theHarvester.git /tmp/theHarvester-src \
    && (cd /tmp/theHarvester-src && git fetch --depth 1 origin "${HARVESTER_COMMIT}" && git checkout "${HARVESTER_COMMIT}") \
    && pip install --no-cache-dir /tmp/theHarvester-src \
    && rm -rf /tmp/theHarvester-src \
    && curl -fsSL -o /tmp/amass_Linux_amd64.zip \
        "https://github.com/owasp-amass/amass/releases/download/v${AMASS_VERSION}/amass_Linux_amd64.zip" \
    && unzip -o /tmp/amass_Linux_amd64.zip -d /tmp/amass_pkg amass_Linux_amd64/amass \
    && install -m 0755 /tmp/amass_pkg/amass_Linux_amd64/amass /usr/local/bin/amass \
    && sha256sum /tmp/amass_Linux_amd64.zip \
    && rm -rf /tmp/amass_Linux_amd64.zip /tmp/amass_pkg \
    && git clone --depth 1 --branch v0.6.4 \
        https://github.com/urbanadventurer/WhatWeb.git /opt/whatweb \
    && printf '#!/bin/sh\nexec ruby /opt/whatweb/whatweb "$@"\n' > /usr/local/bin/whatweb \
    && chmod +x /usr/local/bin/whatweb \
    && git clone --depth 1 --branch 2.6.1 \
        https://github.com/sullo/nikto.git /opt/nikto \
    && printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto \
    && chmod +x /usr/local/bin/nikto \
    && curl -fsSL -o /tmp/gobuster_Linux_x86_64.tar.gz \
        "https://github.com/OJ/gobuster/releases/download/v${GOBUSTER_VERSION}/gobuster_Linux_x86_64.tar.gz" \
    && curl -fsSL -o /tmp/gobuster_${GOBUSTER_VERSION}_checksums.txt \
        "https://github.com/OJ/gobuster/releases/download/v${GOBUSTER_VERSION}/gobuster_${GOBUSTER_VERSION}_checksums.txt" \
    && cd /tmp && sha256sum -c "gobuster_${GOBUSTER_VERSION}_checksums.txt" --ignore-missing \
    && tar -xzf gobuster_Linux_x86_64.tar.gz -C /usr/local/bin gobuster \
    && rm -f /tmp/gobuster_Linux_x86_64.tar.gz /tmp/gobuster_${GOBUSTER_VERSION}_checksums.txt \
    && curl -fsSL -o /tmp/ffuf_${FFUF_VERSION}_linux_amd64.tar.gz \
        "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_amd64.tar.gz" \
    && curl -fsSL -o /tmp/ffuf_${FFUF_VERSION}_checksums.txt \
        "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_checksums.txt" \
    && cd /tmp && sha256sum -c "ffuf_${FFUF_VERSION}_checksums.txt" --ignore-missing \
    && tar -xzf ffuf_${FFUF_VERSION}_linux_amd64.tar.gz -C /usr/local/bin ffuf \
    && rm -f /tmp/ffuf_${FFUF_VERSION}_linux_amd64.tar.gz /tmp/ffuf_${FFUF_VERSION}_checksums.txt \
    && cd / \
    && (theHarvester --help >/dev/null 2>&1 || theHarvester -h >/dev/null) \
    && amass -version \
    && whatweb --version \
    && nikto -Version \
    && perl -MNet::SSLeay -e 'print "Net::SSLeay $Net::SSLeay::VERSION\n"' \
    && perl -MIO::Socket::SSL -e 'print "IO::Socket::SSL $IO::Socket::SSL::VERSION\n"' \
    && ! (nikto -Version 2>&1 | grep -q "TLS/SSL support not available") \
    && gobuster --version \
    && ffuf -V \
    && snmpwalk -V \
    && (onesixtyone -h 2>&1 | head -1 || true) \
    && (masscan --version || true) \
    && zmap --version
# Quirk probes are wrapped in subshells on purpose: a bare
# `... || true` ANYWHERE in this &&-chain makes the whole chain
# true and masks every earlier failure (that is how the first
# 1.10.0 build shipped a scanner with six binaries missing).
# `snmpwalk -V` runs WITHOUT a pipe on purpose — `| head -1`
# would mask a missing binary the same way.
# ---------------------------------------------------------------------
# 1.14.0 engine pack. Pins (see the project notes for the per-engine rationale):
#   Prowler 5.53.0 (pip, in a Python 3.11 venv — see below).
#     REQUIRES-PYTHON: Prowler 5.53.0 declares requires-python
#     <3.14,>=3.10 (verified on PyPI 2026-11-30; still the latest
#     release), and this image is python:3.14-slim-bookworm. The
#     first attempt installed it on 3.14 with
#     --ignore-requires-python; the install succeeded but the
#     binary CRASHED at import (third 1.14.0 deploy, 2026-11-30):
#     pydantic v1's ModelField.infer fails on Python 3.14
#     ("Core Pydantic V1 functionality isn't compatible with
#     Python 3.14 or greater", ConfigError on ItemId) — the cap
#     is real, not conservative. Prowler now runs in a
#     python3.11 venv at /opt/prowler (bookworm's own Python;
#     the probe venv proved 5.53.0 on Python 3.12.3, and 3.11 is
#     inside the supported range), symlinked to
#     /usr/local/bin/prowler so the runner (PATH lookup +
#     PROWLER_PATH override) needs no change. The venv install
#     also avoids the pandas-from-source meson build: pandas
#     2.2.3 has cp311 wheels, so no 20-minute compile. If a
#     later Prowler release lifts the cap, the venv can go and
#     the system pip install returns — do NOT downgrade the
#     whole scanner image (theHarvester 5.0.0 needs >=3.14).
#   massdns 1.1.0 (source tarball, sha256 verified — the release
#     asset URL 404s, so the build uses the GitHub auto-generated
#     archive refs/tags/v1.1.0.tar.gz, the same file the probe
#     verified). Built with gcc/make, which are PURGED in the same
#     layer so the image does not keep a compiler. `massdns
#     --version` prints just "massdns" with no number, so the
#     probe is `massdns -h` and the pin is the version.
#   subfinder 2.17.0 (GitHub release zip + checksums file, same
#     pattern as nuclei above — keep the release filename, the
#     checksums file lists that exact name). Probed with
#     `subfinder -version` and `-ls` (54 sources).
# Every binary gets a version probe at the end of this RUN: a
# missing/renamed asset fails the build loudly instead of failing
# the first run at 03:00.
# massdns builds from source: gcc alone is NOT enough on slim —
# the build needs libc6-dev for stdint.h (first 1.14.0 deploy
# failed at `make` with "fatal error: stdint.h: No such file or
# directory" because only gcc+make were installed). The compilers
# are purged at the end of this RUN, after the massdns build and
# the Prowler venv install (any venv sdist build uses them too).
# (Second 1.14.0 deploy failed in the Prowler system-pip install
# with meson "Unknown compiler(s)" — no g++ — before the venv
# fix; g++ stays in the install line for massdns `make`.)
# ---------------------------------------------------------------------
ARG PROWLER_VERSION=5.53.0
ARG MASSDNS_VERSION=1.1.0
ARG MASSDNS_SHA256=93b14431496b358ee9f3a5b71bd9618fe4ff1af8c420267392164f7b2d949559
ARG SUBFINDER_VERSION=2.17.0
RUN apt-get update && apt-get install -y --no-install-recommends gcc g++ libc6-dev make python3.11 python3.11-venv \
    && curl -fsSL -o /tmp/massdns-${MASSDNS_VERSION}.tar.gz \
        "https://github.com/blechschmidt/massdns/archive/refs/tags/v${MASSDNS_VERSION}.tar.gz" \
    && echo "${MASSDNS_SHA256}  /tmp/massdns-${MASSDNS_VERSION}.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/massdns-${MASSDNS_VERSION}.tar.gz -C /tmp \
    && (cd /tmp/massdns-${MASSDNS_VERSION} && make -j2) \
    && install -m 0755 /tmp/massdns-${MASSDNS_VERSION}/bin/massdns /usr/local/bin/massdns \
    && rm -rf /tmp/massdns-${MASSDNS_VERSION}.tar.gz /tmp/massdns-${MASSDNS_VERSION} \
    && curl -fsSL -o /tmp/subfinder_${SUBFINDER_VERSION}_linux_amd64.zip \
        "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_amd64.zip" \
    && curl -fsSL -o /tmp/subfinder_${SUBFINDER_VERSION}_checksums.txt \
        "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_checksums.txt" \
    && cd /tmp && sha256sum -c "subfinder_${SUBFINDER_VERSION}_checksums.txt" --ignore-missing \
    && unzip -o subfinder_${SUBFINDER_VERSION}_linux_amd64.zip -d /usr/local/bin subfinder \
    && chmod +x /usr/local/bin/subfinder \
    && rm -f /tmp/subfinder_${SUBFINDER_VERSION}_linux_amd64.zip /tmp/subfinder_${SUBFINDER_VERSION}_checksums.txt \
    && python3.11 -m venv /opt/prowler \
    && /opt/prowler/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/prowler/bin/pip install --no-cache-dir "prowler==${PROWLER_VERSION}" \
    && (/opt/prowler/bin/pip check || echo "WARNING: pip check found dependency conflicts in the Prowler venv — record them in the project notes and verify the scanner still imports (see deploy checklist); a conflict here must NOT silently ship.") \
    && ln -sf /opt/prowler/bin/prowler /usr/local/bin/prowler \
    && apt-get purge -y --auto-remove gcc g++ libc6-dev make \
    && rm -rf /var/lib/apt/lists/* \
    && cd / \
    && massdns -h >/dev/null \
    && subfinder -version \
    && (subfinder -ls | head -5 || true) \
    && prowler --version \
    && prowler aws --list-checks >/dev/null
# ---------------------------------------------------------------------
# 1.32.0 NetExec engine. Pin: git tag v1.5.1 (commit c7dc286,
# verified by git ls-remote + probe install 2026-12-07 — see
# netexec-13200/probe-notes.md). There is no PyPI 'netexec' package.
# Install shape, all three points load-bearing:
#   1. python3.11 venv at /opt/netexec (the Prowler pattern above;
#      python3.11 is already installed for Prowler and stays).
#      NetExec's dependency tree (Impacket, lsassy, pypykatz, ...)
#      must NOT land in the scanner's Python 3.14 environment.
#   2. The four git dependencies in pyproject.toml are UNPINNED
#      (HEAD) upstream and have already drifted: a plain
#      `pip install git+https://github.com/Pennyw0rth/NetExec@v1.5.1`
#      now FAILS (certipy HEAD renamed itself certipy-nxc, so pip
#      rejects it as certipy-ad). The sed below pins each git dep to
#      the exact commit in the tag's poetry.lock.
#   3. PyPI dependencies are constrained to poetry.lock versions
#      (generated from the lock at build time). Unconstrained,
#      dploot 4.x removed dploot.lib.smb and the SMB protocol
#      crashes at import (probed) — the lock is the only known-good
#      set. Dev-only and Windows-only lock entries are skipped.
# Probes: `nxc --version` EXITS 1 even on success (upstream quirk),
# so the probe greps its output instead of trusting the exit code;
# a bare `nxc --version` in this &&-chain would fail every build.
# NXC_PATH points at a throwaway dir for the probes so no ~/.nxc
# credential database is baked into the image; the runner sets a
# per-run NXC_PATH and deletes it after every run.
# ---------------------------------------------------------------------
ARG NETEXEC_VERSION=1.5.1
ARG NETEXEC_COMMIT=c7dc286ba65daf10402cdc470e531b84e6d3d911
RUN git clone --depth 1 --branch "v${NETEXEC_VERSION}" \
        https://github.com/Pennyw0rth/NetExec.git /tmp/netexec-src \
    && test "$(git -C /tmp/netexec-src rev-parse HEAD)" = "${NETEXEC_COMMIT}" \
    && sed -i \
        -e 's|certipy-ad @ git+https://github.com/Pennyw0rth/Certipy"|certipy-ad @ git+https://github.com/Pennyw0rth/Certipy@017dab8ff4d4447976b2a0c2b2203fd61b888681"|' \
        -e 's|impacket @ git+https://github.com/fortra/impacket"|impacket @ git+https://github.com/fortra/impacket@caba5facdd3a01b5d0decc6daf5871839f22f792"|' \
        -e 's|oscrypto @ git+https://github.com/wbond/oscrypto"|oscrypto @ git+https://github.com/wbond/oscrypto@1547f535001ba568b239b8797465536759c742a3"|' \
        -e 's|pynfsclient @ git+https://github.com/Pennyw0rth/NfsClient"|pynfsclient @ git+https://github.com/Pennyw0rth/NfsClient@9b61e0a6385743923ccffa6a80f8dbbf0714121d"|' \
        /tmp/netexec-src/pyproject.toml \
    && grep -q "Certipy@017dab8" /tmp/netexec-src/pyproject.toml \
    && python3 -c "import tomllib; d=tomllib.load(open('/tmp/netexec-src/poetry.lock','rb')); skip={'flake8','pytest','ruff','shiv','iniconfig','pluggy','mccabe','pycodestyle','pyflakes','pip','pyreadline3','sspilib','exceptiongroup','tomli'}; lines=[p['name']+'=='+p['version'] for p in d['package'] if p['name'].lower() not in skip and p.get('source',{}).get('type')!='git']; open('/tmp/netexec-constraints.txt','w').write(chr(10).join(lines)+chr(10)); print('netexec constraints:',len(lines))" \
    && python3.11 -m venv /opt/netexec \
    && /opt/netexec/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/netexec/bin/pip install --no-cache-dir -c /tmp/netexec-constraints.txt /tmp/netexec-src \
    && (/opt/netexec/bin/pip check || echo "WARNING: pip check found dependency conflicts in the NetExec venv — record them in the project notes; a conflict here must NOT silently ship.") \
    && ln -sf /opt/netexec/bin/nxc /usr/local/bin/nxc \
    && rm -rf /tmp/netexec-src /tmp/netexec-constraints.txt \
    && export NXC_PATH=/tmp/nxc-build-probe \
    && (nxc --version > /tmp/nxc-version.txt 2>&1 || true) \
    && grep -q "${NETEXEC_VERSION}" /tmp/nxc-version.txt \
    && nxc smb --help >/dev/null \
    && nxc ldap --help >/dev/null \
    && nxc winrm --help >/dev/null \
    && nxc rdp --help >/dev/null \
    && nxc mssql --help >/dev/null \
    && nxc ssh --help >/dev/null \
    && nxc smb -L > /tmp/nxc-smb-modules.txt 2>&1 \
    && grep -q "spooler" /tmp/nxc-smb-modules.txt \
    && grep -q "smbghost" /tmp/nxc-smb-modules.txt \
    && nxc ldap -L > /tmp/nxc-ldap-modules.txt 2>&1 \
    && grep -q "maq" /tmp/nxc-ldap-modules.txt \
    && nxc winrm -L >/dev/null \
    && nxc rdp -L >/dev/null \
    && nxc mssql -L >/dev/null \
    && nxc ssh -L >/dev/null \
    && ! grep -q "Failed loading" /tmp/nxc-smb-modules.txt /tmp/nxc-ldap-modules.txt \
    && rm -rf /tmp/nxc-build-probe /tmp/nxc-version.txt /tmp/nxc-smb-modules.txt /tmp/nxc-ldap-modules.txt
# 1.33.0 BloodHound CE collector. Pin: bloodhound-ce==1.9.1 (CE
# collector; the legacy package is `bloodhound` / binary
# bloodhound-python — never install that). Isolated python3.11
# venv at /opt/bloodhound-ce (the Prowler/NetExec pattern) so its
# dependency tree cannot disturb the scanner's own. The runner
# invokes the fixed argv bloodhound-ce-python -d/-dc/-u/-p/-c/
# --zip/-op only.
RUN python3.11 -m venv /opt/bloodhound-ce \
    && /opt/bloodhound-ce/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/bloodhound-ce/bin/pip install --no-cache-dir "bloodhound-ce==1.9.1" \
    && (/opt/bloodhound-ce/bin/pip check || echo "WARNING: pip check found dependency conflicts in the BloodHound venv — record them in the project notes; a conflict here must NOT silently ship.") \
    && ln -sf /opt/bloodhound-ce/bin/bloodhound-ce-python /usr/local/bin/bloodhound-ce-python \
    && command -v bloodhound-ce-python \
    && bloodhound-ce-python --help > /tmp/bloodhound-help.txt 2>&1 \
    && grep -qi "collection" /tmp/bloodhound-help.txt \
    && rm -f /tmp/bloodhound-help.txt
COPY backend/requirements.txt ./requirements.txt
# pip install MUST fail the build on error: the first 1.10.0 build
# swallowed its failure with `&& pip check || echo WARNING`, so the
# image shipped with no celery at all (psycopg2-binary 2.9.10 has no
# cp314 wheel; the pin is now 2.9.11, which does). `pip check`
# stays non-fatal — it only reports conflicts as a warning.
RUN pip install --no-cache-dir -r requirements.txt \
    && (pip check || echo "WARNING: pip check found dependency conflicts after the 3.14 bump — record them in the project notes and verify the scanner still imports (see deploy checklist); a conflict here must NOT silently ship.")
# Deep Discovery 1.27.0 pins (scanner/requirements.txt): pywinrm,
# dnspython, scapy (+ pysnmp, same pin as backend/requirements.txt).
# Installed as a separate step — the backend requirements above do NOT
# include them, and the final deps check below imports them. (1.27.0
# attempt 1 shipped without this step: the check failed, the upgrade
# failed, and the rollback's rebuild failed the same way —
# failed-rollback with the app down. The pin file must not use a
# relative `-r` include: it breaks once copied into the image.)
COPY scanner/requirements.txt ./scanner-requirements.txt
RUN pip install --no-cache-dir -r scanner-requirements.txt \
    && (pip check || echo "WARNING: pip check found dependency conflicts after the Deep Discovery pins — record them in the project notes.")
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
# (1.10.0: masscan and ZMap also need raw sockets — same caps, no
# change. The other seven engines make ordinary outbound calls and
# need no caps.)
RUN mkdir -p /app/reports/scans /app/backups /app/wordlists && chmod 755 /app/reports /app/reports/scans /app/backups /app/wordlists
# Templates live in the nnic_nuclei_templates volume (mounted at
# /nuclei-templates by compose); the entrypoint updates them once at
# container start, never per scan. NUCLEI_TEMPLATES_DIR env overrides.
# Wordlists live in the nnic_wordlists volume (mounted at
# /app/wordlists by compose); the curated in-repo defaults ship in
# /app/scanner/wordlists (copied with the scanner tree above) and the
# volume holds user-uploaded lists.
RUN chmod +x /app/scanner/entrypoint.sh
# Fail the build loudly if ANY engine binary (or celery) is missing
# — belt and braces on top of the version probes above, after the
# first 1.10.0 build proved a masked probe can ship a broken image.
# (1.27.0 Deep Discovery: the Python deps get the same treatment —
# a missing pysnmp/winrm/scapy fails the build here, not the first
# run at 03:00. NOTE: the PyPI package is `pywinrm` but the module is
# `winrm` — the check must import `winrm`, not `pywinrm`. The first
# two deploy attempts used `pywinrm` and failed the build with
# "No module named 'pywinrm'" even though pip had installed it.)
# (1.28.0 SSH collector: paramiko gets the same treatment — the
# 1.17.15 Nikto SSL lesson. A scanner image without paramiko must
# fail the build, not the first SSH run.)
RUN for b in theHarvester masscan amass whatweb nikto gobuster ffuf snmpwalk onesixtyone zmap nuclei nmap celery prowler massdns subfinder nxc bloodhound-ce-python; do command -v "$b" >/dev/null || { echo "MISSING BINARY: $b"; exit 1; }; done \
    && python3 -c "import pysnmp, winrm, scapy, dns, paramiko; print('deep-discovery deps ok: pysnmp', pysnmp.__version__, 'paramiko', paramiko.__version__)"
ENTRYPOINT ["/app/scanner/entrypoint.sh"]
# Runs the Celery scan worker (queue 'scans'); same code as worker image.
CMD ["celery", "-A", "worker.celery_app", "worker", "-Q", "scans", "--loglevel=info"]
