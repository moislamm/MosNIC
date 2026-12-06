# MosNIC syslog ingest receiver (1.18.1) — rsyslog + ompgsql + gnutls.
#
# Debian bookworm-slim + the Debian rsyslog packages (8.2302.0-1+deb12u2,
# probed live 2026-12-01: imudp, imtcp, ompgsql and lmnsd_gtls all
# present at /usr/lib/x86_64-linux-gnu/rsyslog/). The brief pins
# upstream 8.2610.0 but explicitly allows the Debian packages from the
# chosen base — the probe proves all four modules exist, so no source
# build is needed. If a needed module is ever missing, the build
# probes below FAIL the build (the 1.10.0 probe rule) instead of
# shipping a receiver that cannot listen or cannot write to Postgres.
FROM debian:bookworm-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        rsyslog \
        rsyslog-pgsql \
        rsyslog-gnutls \
        postgresql-client \
        openssl \
        ca-certificates \
        python3 \
    && rm -rf /var/lib/apt/lists/*

# Build-time probes (fail the build if a module is missing):
# 1. the four module files exist;
# 2. rsyslogd -N1 validates a test config that loads imudp, imtcp,
#    ompgsql and gtls (a config that only parses is not enough — the
#    modules must LOAD).
# NOTE (1.18.1): the probe ruleset MUST contain a real action. The
# 1.18.0 probe used `ruleset(name="probe") { stop; }` and rsyslogd
# -N1 treats a ruleset whose only statement is `stop` as a parser
# WARNING (error 2207) and -N1 escalates warnings to failure, so the
# image build died even though every module was present (proven in a
# throwaway container 2026-12-02: C0 `stop` EXIT=1, C1 omfile
# EXIT=0, C4 main-ruleset `stop` EXIT=1). Do NOT "simplify" this back
# to `stop`. The omfile action writes nowhere in production — this
# config exists only for the build-time probe.
RUN test -f /usr/lib/x86_64-linux-gnu/rsyslog/imudp.so \
    && test -f /usr/lib/x86_64-linux-gnu/rsyslog/imtcp.so \
    && test -f /usr/lib/x86_64-linux-gnu/rsyslog/ompgsql.so \
    && test -f /usr/lib/x86_64-linux-gnu/rsyslog/lmnsd_gtls.so \
    && printf '%s\n' \
        'module(load="imudp")' \
        'module(load="imtcp")' \
        'module(load="ompgsql")' \
        'global(DefaultNetstreamDriver="gtls")' \
        'ruleset(name="probe") { action(type="omfile" file="/tmp/probe-out.log") }' \
        'input(type="imudp" port="514" ruleset="probe")' \
        'input(type="imtcp" port="514" ruleset="probe")' \
        > /tmp/rsyslog-probe.conf \
    && rsyslogd -N1 -f /tmp/rsyslog-probe.conf \
    && rm -f /tmp/rsyslog-probe.conf /tmp/probe-out.log \
    && rsyslogd -v | head -1

COPY entrypoint.sh /entrypoint.sh
COPY watchdog.py /watchdog.py
RUN chmod 755 /entrypoint.sh /watchdog.py \
    && mkdir -p /var/spool/rsyslog /var/log/rsyslog /etc/rsyslog.d

# The config volume (named volume nnic_syslog_config, shared with the
# backend which generates rsyslog.conf into it) and the spool volume
# (nnic_syslog_spool, the disk-assisted queue). The entrypoint
# generates a safe default config + self-signed TLS material into the
# config volume when it is empty.
VOLUME ["/etc/rsyslog.d", "/var/spool/rsyslog"]

EXPOSE 514/udp 514 6514

ENTRYPOINT ["/entrypoint.sh"]
