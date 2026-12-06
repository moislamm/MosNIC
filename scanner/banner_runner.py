"""SSH banner + host-key / HTTP(S) banner + favicon (MosNIC 1.27.0
Deep Discovery, §2.6). Fingerprinting WITHOUT logging in.

SSH: banner string + host-key type and SHA-256 fingerprint (as
`ssh-keygen -lf` prints it, `SHA256:<base64>`), via paramiko
Transport.start_client() — no auth is ever attempted. The key
fingerprint is stored; the key itself is never stored.
HTTP(S): status, Server header, <title>, redirect chain, favicon
MurmurHash3 (the Shodan-style favicon hash — hash only, the icon
bytes are not stored unless the user exports them).
No login is ever attempted by this capability — that is the
default-creds engine's job, and the two must not be confused.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import logging
import re
import socket
import ssl
from urllib.parse import urlparse

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run, record_engine_version,
    scrub_secrets, start_run, store_results,
)

_ensure_project_root()

logger = logging.getLogger("mosnic.banner")

BANNER_VERSION = "banner 1.27.0 (paramiko 3.5.1)"

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


# ---------------------------------------------------------------------------
# MurmurHash3 (x86, 32-bit) — pure Python, for favicon hashing.
# ---------------------------------------------------------------------------

def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit (the Shodan favicon-hash algorithm).
    Matches mmh3.hash(data, signed=False) for the same input."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h = seed & 0xFFFFFFFF
    nblocks = length // 4
    for i in range(nblocks):
        k = int.from_bytes(data[i * 4:(i + 1) * 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[nblocks * 4:]
    k = 0
    for j, b in enumerate(reversed(tail)):
        k |= b << (8 * (len(tail) - 1 - j))
    if tail:
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h


def favicon_mmh3(data: bytes) -> int:
    """Shodan-style favicon hash: mmh3 of the base64-encoded icon."""
    return murmur3_32(base64.encodebytes(data))


# ---------------------------------------------------------------------------
# SSH banner + host key (paramiko, no auth)
# ---------------------------------------------------------------------------

def ssh_banner(host: str, port: int = 22, timeout: int = 5) -> dict:
    """Connect, read the banner + host key, disconnect. Returns
    {banner, key_type, key_fingerprint} or raises. No auth attempted;
    the key fingerprint is SHA-256 base64 (ssh-keygen -lf style)."""
    import paramiko
    sock = socket.create_connection((host, int(port)), timeout=timeout)
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=timeout)
        banner = transport.remote_version
        key = transport.get_remote_server_key()
        key_type = key.get_name() if key is not None else None
        fingerprint = None
        if key is not None:
            raw = key.asbytes()
            fingerprint = "SHA256:" + base64.b64encode(
                hashlib.sha256(raw).digest()).decode().rstrip("=")
        return {"banner": banner, "key_type": key_type,
                "key_fingerprint": fingerprint}
    finally:
        try:
            transport.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# HTTP(S) banner + title + favicon hash (stdlib http.client)
# ---------------------------------------------------------------------------

def _fetch_once(scheme: str, host: str, port: int, path: str,
                timeout: int) -> tuple[int, dict, bytes, str | None]:
    """One HTTP(S) request. Returns (status, headers, body, location)."""
    conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    if scheme == "https":
        ctx = ssl.create_default_context()
        conn = conn_cls(host, port, timeout=timeout, context=ctx)
    else:
        conn = conn_cls(host, port, timeout=timeout)
    try:
        conn.request("GET", path or "/", headers={"User-Agent": "MosNIC-banner/1.27.0"})
        resp = conn.getresponse()
        body = resp.read(1_000_000)
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, body, headers.get("location")
    finally:
        conn.close()


def http_banner(url: str, timeout: int = 5, max_redirects: int = 5) -> dict:
    """GET a URL, following redirects (max 5). Returns status, server
    header, title, redirect chain, favicon MurmurHash3 (or None when
    no favicon could be fetched)."""
    parsed = urlparse(url if "://" in url else f"http://{url}")
    scheme = (parsed.scheme or "http").lower()
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    chain: list[str] = []
    current = url if "://" in url else f"{scheme}://{host}:{port}{path}"
    status, headers, body = 0, {}, b""
    favicon_hash: int | None = None
    for _ in range(max_redirects + 1):
        chain.append(current)
        p = urlparse(current)
        scheme = (p.scheme or "http").lower()
        host = p.hostname or ""
        port = p.port or (443 if scheme == "https" else 80)
        status, headers, body, location = _fetch_once(
            scheme, host, port, p.path or "/", timeout)
        if status in (301, 302, 303, 307, 308) and location:
            current = location if "://" in location else f"{scheme}://{host}:{port}{location}"
            continue
        break
    title = None
    m = _TITLE_RE.search(body.decode("utf-8", "replace"))
    if m:
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:500]
    # Favicon: same host, /favicon.ico (best-effort — missing is None).
    try:
        f_status, _fh, f_body, _loc = _fetch_once(scheme, host, port, "/favicon.ico", timeout)
        if f_status == 200 and f_body:
            favicon_hash = favicon_mmh3(f_body)
    except Exception:  # noqa: BLE001 — no favicon is normal
        favicon_hash = None
    return {"url": url, "final_url": current, "status": status,
            "server": headers.get("server"),
            "title": title, "redirect_chain": chain,
            "favicon_mmh3": favicon_hash}


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run_banner_run(run_id: str, *, db_factory=None,
                   secrets: dict | None = None) -> dict:
    """Run one banner run over the target host(s)/URL(s). SSH ports
    and HTTP ports come from options (defaults 22 / 80,443,8080,8443).
    A host that does not answer is a completed 0-result host, never
    an error; a refused connection is a plain-words note per host."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("banner")
    result_model = engine_result_model("banner")
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        timeout = int(options.get("timeout_seconds", "5"))
        ssh_ports = [int(p) for p in str(options.get(
            "ssh_ports", engine_setting(db, "banner_ssh_ports", "22") or "22")
            ).split(",") if p.strip().isdigit()]
        http_ports = [int(p) for p in str(options.get(
            "http_ports", engine_setting(db, "banner_http_ports", "80,443,8080,8443")
            or "80,443,8080,8443")).split(",") if p.strip().isdigit()]
        targets = [t.strip() for t in str(run.target or "").split(",") if t.strip()]
        if not targets:
            raise ValueError("no target host or URL — give one or more hosts/URLs")
        rows: list[dict] = []
        notes: list[str] = []
        for target in targets:
            check_cancelled(db, run)
            is_url = "://" in target or target.startswith("http")
            host = urlparse(target).hostname if is_url else target
            if is_url:
                try:
                    info = http_banner(target, timeout=timeout)
                    rows.append({"kind": "http", "value": target, "source": "http",
                                 "extra": scrub_secrets(info)})
                except Exception as exc:  # noqa: BLE001 — per-host, noted
                    notes.append(f"{target}: HTTP banner failed ({exc})")
                continue
            for port in ssh_ports:
                check_cancelled(db, run)
                try:
                    info = ssh_banner(host, port, timeout=timeout)
                    rows.append({"kind": "ssh", "value": f"{host}:{port}", "source": "ssh",
                                 "extra": scrub_secrets({**info, "host": host, "port": port})})
                except (socket.timeout, ConnectionRefusedError, OSError) as exc:
                    notes.append(f"{host}:{port}: SSH not answering ({exc})")
                except Exception as exc:  # noqa: BLE001 — per-host, noted
                    notes.append(f"{host}:{port}: SSH banner failed ({exc})")
            for port in http_ports:
                check_cancelled(db, run)
                scheme = "https" if port in (443, 8443) else "http"
                url = f"{scheme}://{host}:{port}/"
                try:
                    info = http_banner(url, timeout=timeout)
                    rows.append({"kind": "http", "value": url, "source": "http",
                                 "extra": scrub_secrets({**info, "host": host, "port": port})})
                except Exception as exc:  # noqa: BLE001 — per-host, noted
                    notes.append(f"{url}: HTTP banner failed ({exc})")
        stored = store_results(db, run, rows, result_model)
        run.options = {**options, "notes": notes[:50]}
        db.commit()
        record_engine_version(db, "banner", BANNER_VERSION,
                              f"{len(targets)} target(s), {stored} banner(s)",
                              status="current")
        return finish_run(db, run, counts={"hosts": len(targets), "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "banner", BANNER_VERSION, "banner run",
                              status="failed", error=str(e)[:500])
        return fail_run(db, run, str(e))
    finally:
        db.close()
