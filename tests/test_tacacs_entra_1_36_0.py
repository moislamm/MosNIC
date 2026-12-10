"""TACACS+ + Entra SSO (1.36.0): fake TACACS+ server + fake OIDC IdP
harnesses (brief §8). No real server, no network beyond localhost."""
import base64
import hashlib
import json
import socket
import struct
import threading
import time
import uuid
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
from jose import jwt as jose_jwt

import backend.app.api.v1.auth as auth_mod
import backend.app.api.v1.settings as settings_mod
from backend.app.database import SessionLocal
from backend.app.models import AuditLog, Setting, User
from backend.app.services import entra as entra_svc
from backend.app.services.entra import EntraConfig, EntraError
from backend.app.services.radius import RadiusResult
from backend.app.services.secrets import decrypt_secret, looks_like_fernet_token
from backend.app.services.tacacs import (
    TacacsConfig, TacacsResult, authenticate_tacacs, resolve_role as tacacs_role,
)

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
GROUP_SENIOR = "99999999-8888-7777-6666-555555555555"


# ---------------- fake TACACS+ server ----------------

def _obfuscate(body, secret, session_id, version, seq):
    out, pad = bytearray(), b""
    while len(out) < len(body):
        pad = hashlib.md5(secret + struct.pack("!I", session_id)
                          + bytes([version, seq]) + pad).digest()
        out.extend(pad)
    return bytes(b ^ p for b, p in zip(body, out))


class FakeTacacs:
    def __init__(self, users, secret=b"shared-secret"):
        self.users = users  # name -> (password, [av pairs])
        self.secret = secret
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(5)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def stop(self):
        self.sock.close()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _read_packet(self, conn):
        header = b""
        while len(header) < 12:
            chunk = conn.recv(12 - len(header))
            if not chunk:
                return None
            header += chunk
        version, ptype, seq, _f, session, length = struct.unpack("!BBBBII", header)
        body = b""
        while len(body) < length:
            body += conn.recv(length - len(body))
        return version, ptype, seq, session, _obfuscate(
            body, self.secret, session, version, seq)

    def _send(self, conn, version, ptype, seq, session, body):
        conn.sendall(struct.pack("!BBBBII", version, ptype, seq, 0, session,
                                 len(body))
                     + _obfuscate(body, self.secret, session, version, seq))

    def _handle(self, conn):
        with conn:
            pkt = self._read_packet(conn)
            if not pkt:
                return
            version, ptype, seq, session, body = pkt
            if ptype == 1:  # AUTHEN
                _action, _priv, authen_type, _svc = body[:4]
                ulen, plen, rlen, dlen = body[4:8]
                pos = 8
                user = body[pos:pos + ulen].decode(); pos += ulen + plen + rlen
                data = body[pos:pos + dlen]
                if authen_type == 1:  # ASCII -> GETPASS, then CONTINUE
                    reply = struct.pack("!BBHH", 5, 0, 0, 0)
                    self._send(conn, version, ptype, seq + 1, session, reply)
                    pkt = self._read_packet(conn)
                    if not pkt:
                        return
                    _v, _t, seq, session, cont = pkt
                    mlen = struct.unpack("!H", cont[:2])[0]
                    data = cont[5:5 + mlen]
                record = self.users.get(user)
                ok = record and record[0].encode() == data
                status = 1 if ok else 2
                msg = b"" if ok else b"bad credentials"
                reply = struct.pack("!BBHH", status, 0, len(msg), 0) + msg
                self._send(conn, version, ptype, seq + 1, session, reply)
            elif ptype == 2:  # AUTHOR
                ulen, plen, rlen, argc = body[4:8]
                lens = list(body[8:8 + argc])
                pos = 8 + argc
                user = body[pos:pos + ulen].decode()
                record = self.users.get(user)
                pairs = [p.encode() for p in (record[1] if record else [])]
                reply = struct.pack("!BBHH", 1, len(pairs), 0, 0)
                reply += bytes(len(p) for p in pairs)
                for p in pairs:
                    reply += p
                self._send(conn, version, ptype, seq + 1, session, reply)


@pytest.fixture()
def fake_tacacs():
    server = FakeTacacs({
        "tuser": ("tpass", ["mosnic-role=senior", "priv-lvl=1"]),
        "privuser": ("ppass", ["priv-lvl=15"]),
        "plain": ("plainpass", []),
    })
    yield server
    server.stop()


def _tacacs_cfg(server, **kw):
    base = dict(enabled=True, host="127.0.0.1", port=server.port,
                secret="shared-secret", timeout=2, retries=1)
    base.update(kw)
    return TacacsConfig(**base)


def test_tacacs_fake_server_three_states(fake_tacacs):
    cfg = _tacacs_cfg(fake_tacacs)
    ok = authenticate_tacacs(cfg, "tuser", "tpass")
    assert ok.status == "accept"
    assert "mosnic-role=senior" in ok.attributes["av_pairs"]
    assert authenticate_tacacs(cfg, "tuser", "wrong").status == "reject"
    bad_secret = _tacacs_cfg(fake_tacacs, secret="nope")
    assert authenticate_tacacs(bad_secret, "tuser", "tpass").status in (
        "reject", "unavailable")
    down = TacacsConfig(enabled=True, host="127.0.0.1", port=1,
                        secret="x", timeout=1, retries=1)
    assert authenticate_tacacs(down, "tuser", "tpass").status == "unavailable"
    assert authenticate_tacacs(TacacsConfig(), "u", "p").status == "unavailable"


def test_tacacs_ascii_and_role_resolution(fake_tacacs):
    cfg = _tacacs_cfg(fake_tacacs, auth_type="ascii")
    assert authenticate_tacacs(cfg, "tuser", "tpass").status == "accept"
    assert tacacs_role({"av_pairs": ["mosnic-role=NetAdmins"]},
                       {"NetAdmins": "network_admin"}) == "senior"
    assert tacacs_role({"av_pairs": ["mosnic-role=senior"]}, {}) == "senior"
    assert tacacs_role({"av_pairs": ["mosnic-role=unknown"]}, {}) == "junior"
    # priv-lvl only when explicitly mapped
    assert tacacs_role({"av_pairs": ["priv-lvl=15"]}, {}, {}) == "junior"
    assert tacacs_role({"av_pairs": ["priv-lvl=15"]}, {},
                       {"15": "superadmin"}) == "superadmin"
    # custom role attr
    assert tacacs_role({"av_pairs": ["custom=manager"]}, {},
                       role_attr="custom") == "manager"


def _enable_tacacs(client, auth_headers, server, **overrides):
    payload = {"tacacs_enabled": "true", "tacacs_host": "127.0.0.1",
               "tacacs_port": str(server.port), "tacacs_secret": "shared-secret",
               "tacacs_timeout": "2", "tacacs_retries": "1"}
    payload.update(overrides)
    r = client.put("/api/v1/settings", json=payload, headers=auth_headers)
    assert r.status_code == 200, r.text
    return r.json()


def _row(username):
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.username == username).first()
        if u is None:
            return None
        return {"role": u.role.name if u.role else None, "email": u.email,
                "auth_source": u.auth_source, "failed": u.failed_logins,
                "active": u.is_active}
    finally:
        db.close()


def _audits(username):
    db = SessionLocal()
    try:
        return [r.action for r in db.query(AuditLog).filter(
            AuditLog.username == username).all()]
    finally:
        db.close()


def test_tacacs_login_provisions_and_reject_locks_out(client, auth_headers, fake_tacacs):
    _enable_tacacs(client, auth_headers, fake_tacacs)
    r = client.post("/api/v1/auth/login", data={"username": "tuser", "password": "tpass"})
    assert r.status_code == 200, r.text
    row = _row("tuser")
    assert row["role"] == "senior" and row["auth_source"] == "tacacs"
    assert row["email"] == "tuser@tacacs.local"
    assert "login_tacacs" in _audits("tuser")
    # reject: no fall-through to local, lockout counts
    for _ in range(5):
        r = client.post("/api/v1/auth/login",
                        data={"username": "tuser", "password": "wrong"})
        assert r.status_code == 401
    assert _row("tuser")["failed"] >= 5
    r = client.post("/api/v1/auth/login", data={"username": "tuser", "password": "tpass"})
    assert r.status_code == 429


def test_method_order_matrix(client, auth_headers, fake_tacacs, monkeypatch):
    _enable_tacacs(client, auth_headers, fake_tacacs)
    calls = []

    def fake_radius(cfg, u, p):
        calls.append("radius")
        return RadiusResult(status="unavailable", detail="down")
    monkeypatch.setattr(auth_mod, "authenticate_radius", fake_radius)
    client.put("/api/v1/settings", headers=auth_headers, json={
        "radius_enabled": "true", "radius_host": "127.0.0.1",
        "radius_secret": "s", "auth_method_order": '["tacacs", "radius", "local"]'})
    r = client.post("/api/v1/auth/login", data={"username": "tuser", "password": "tpass"})
    assert r.status_code == 200 and calls == []  # tacacs first, accept ends chain
    # unavailable falls through to local admin
    client.put("/api/v1/settings", headers=auth_headers, json={
        "tacacs_port": "1", "auth_method_order": '["radius", "tacacs", "local"]'})
    r = client.post("/api/v1/auth/login",
                    data={"username": "admin", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    assert "login_tacacs_unavailable" in _audits("admin")
    assert "login_radius_unavailable" in _audits("admin")
    # order validation: local required, last, known, no dupes
    for bad in ('["radius", "tacacs"]', '["local", "radius"]',
                '["radius", "radius", "local"]', '["ldap", "local"]'):
        r = client.put("/api/v1/settings", headers=auth_headers,
                       json={"auth_method_order": bad})
        assert r.status_code == 400, bad


def test_superadmin_and_disabled_protection(client, auth_headers, fake_tacacs):
    _enable_tacacs(client, auth_headers, fake_tacacs,
                   tacacs_priv_map='{"15": "junior"}')
    # admin via TACACS would need admin in fake table; use privuser
    # promoted to superadmin locally first via direct DB, then login.
    client.post("/api/v1/auth/login", data={"username": "privuser", "password": "ppass"})
    db = SessionLocal()
    from backend.app.models import Role
    u = db.query(User).filter(User.username == "privuser").first()
    u.role = db.query(Role).filter(Role.name == "superadmin").first()
    db.commit(); db.close()
    r = client.post("/api/v1/auth/login", data={"username": "privuser", "password": "ppass"})
    assert r.status_code == 200
    assert _row("privuser")["role"] == "superadmin"  # never demoted
    db = SessionLocal()
    u = db.query(User).filter(User.username == "privuser").first()
    u.is_active = False
    db.commit(); db.close()
    r = client.post("/api/v1/auth/login", data={"username": "privuser", "password": "ppass"})
    assert r.status_code == 403


# ---------------- fake OIDC IdP ----------------

class FakeIdP:
    def __init__(self, claims_extra=None):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "test-key-1"
        numbers = self.key.public_key().public_numbers()

        def b64(n):
            raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        self.jwks = {"keys": [{"kty": "RSA", "kid": self.kid, "use": "sig",
                               "alg": "RS256", "n": b64(numbers.n),
                               "e": b64(numbers.e)}]}
        self.claims_extra = claims_extra or {}
        self.nonce = None
        self.pem = self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode()
        idp = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, obj):
                body = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                base = f"http://127.0.0.1:{idp.port}"
                if self.path.endswith("/.well-known/openid-configuration"):
                    self._json({
                        "issuer": f"{base}/{TENANT}/v2.0",
                        "authorization_endpoint": f"{base}/authorize",
                        "token_endpoint": f"{base}/token",
                        "jwks_uri": f"{base}/jwks"})
                elif self.path == "/jwks":
                    self._json(idp.jwks)
                else:
                    self.send_response(404); self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                form = parse_qs(self.rfile.read(length).decode())
                assert form["grant_type"] == ["authorization_code"]
                assert form["code_verifier"][0]
                self._json({"id_token": idp.id_token(),
                            "access_token": "never-stored"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def authority(self):
        return f"http://127.0.0.1:{self.port}"

    def id_token(self, **overrides):
        now = int(time.time())
        claims = {"iss": f"{self.authority}/{TENANT}/v2.0", "aud": CLIENT,
                  "exp": now + 600, "iat": now, "nonce": self.nonce,
                  "preferred_username": "Sso.User@Example.com",
                  "email": "sso.user@example.com",
                  "groups": [GROUP_SENIOR]}
        claims.update(self.claims_extra)
        claims.update(overrides)
        return jose_jwt.encode(claims, self.pem, algorithm="RS256",
                               headers={"kid": self.kid})

    def stop(self):
        self.server.shutdown()


@pytest.fixture()
def fake_idp():
    idp = FakeIdP()
    yield idp
    idp.stop()


def _entra_cfg(idp, **kw):
    base = dict(enabled=True, tenant_id=TENANT, client_id=CLIENT,
                client_secret="client-secret",
                public_base_url="https://192.168.1.23:8443",
                role_map={GROUP_SENIOR: "senior"},
                authority_base_url=idp.authority)
    base.update(kw)
    return EntraConfig(**base)


def test_entra_verify_id_token_negatives(fake_idp):
    cfg = _entra_cfg(fake_idp)
    fake_idp.nonce = "nonce-1"
    doc = entra_svc.discovery(cfg, force=True)
    claims = entra_svc.verify_id_token(fake_idp.id_token(), cfg, "nonce-1", doc)
    assert claims["preferred_username"].startswith("Sso.User")
    for overrides, nonce in [
            ({"aud": "wrong"}, "nonce-1"),
            ({"iss": f"{fake_idp.authority}/other-tenant/v2.0"}, "nonce-1"),
            ({"exp": int(time.time()) - 10}, "nonce-1"),
            ({}, "wrong-nonce")]:
        with pytest.raises(EntraError):
            entra_svc.verify_id_token(fake_idp.id_token(**overrides), cfg, nonce, doc)
    assert entra_svc.resolve_role([GROUP_SENIOR], cfg.role_map) == "senior"
    assert entra_svc.resolve_role(["unmapped"], cfg.role_map) == "junior"
    assert entra_svc.resolve_role(None, cfg.role_map) == "junior"
    assert entra_svc.groups_overage({"_claim_names": {"groups": "src"}})


def _sso_login(client, fake_idp, monkeypatch):
    cfg = _entra_cfg(fake_idp)
    monkeypatch.setattr(auth_mod, "load_entra_config", lambda db: cfg)
    r = client.get("/api/v1/auth/entra/login", follow_redirects=False)
    assert r.status_code == 302, r.text
    query = parse_qs(urlparse(r.headers["location"]).query)
    fake_idp.nonce = query["nonce"][0]
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"] == ["https://192.168.1.23:8443/auth/entra/callback"]
    return query["state"][0]


def test_sso_full_flow_handoff_single_use(client, auth_headers, fake_idp, monkeypatch):
    state = _sso_login(client, fake_idp, monkeypatch)
    r = client.get("/api/v1/auth/entra/callback",
                   params={"code": "abc", "state": state}, follow_redirects=False)
    assert r.status_code == 302, r.text
    location = r.headers["location"]
    assert location.startswith("/login?sso_token=")
    assert "access_token" not in location
    handoff = parse_qs(urlparse(location).query)["sso_token"][0]
    # state reuse -> 401
    r2 = client.get("/api/v1/auth/entra/callback",
                    params={"code": "abc", "state": state}, follow_redirects=False)
    assert r2.status_code == 401
    r3 = client.post("/api/v1/auth/sso/complete", json={"sso_token": handoff})
    assert r3.status_code == 200, r3.text
    token = r3.json()["access_token"]
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.json()["username"] == "sso.user@example.com"
    assert me.json()["role"]["name"] == "senior"
    assert me.json()["auth_source"] == "sso"
    assert "login_sso" in _audits("sso.user@example.com")
    # handoff reuse + forged -> 401
    assert client.post("/api/v1/auth/sso/complete",
                       json={"sso_token": handoff}).status_code == 401
    assert client.post("/api/v1/auth/sso/complete",
                       json={"sso_token": "forged"}).status_code == 401


def test_sso_overage_and_error_and_empty_users(client, auth_headers, monkeypatch):
    idp = FakeIdP(claims_extra={"groups": None,
                                "_claim_names": {"groups": "src1"}})
    try:
        state = _sso_login(client, idp, monkeypatch)
        r = client.get("/api/v1/auth/entra/callback",
                       params={"code": "abc", "state": state},
                       follow_redirects=False)
        assert r.status_code == 302
        assert _row("sso.user@example.com")["role"] == "junior"
        assert "login_sso_overage" in _audits("sso.user@example.com")
        r = client.get("/api/v1/auth/entra/callback",
                       params={"error": "access_denied"}, follow_redirects=False)
        assert r.status_code == 401
        assert "cancelled at Microsoft" in r.json()["detail"]
    finally:
        idp.stop()


def test_sso_refused_when_no_users(client, fake_idp, monkeypatch):
    cfg = _entra_cfg(fake_idp)
    monkeypatch.setattr(auth_mod, "load_entra_config", lambda db: cfg)
    r = client.get("/api/v1/auth/entra/login", follow_redirects=False)
    assert r.status_code == 403
    cfg2 = client.get("/api/v1/auth/config").json()
    assert cfg2 == {"radius_enabled": False, "tacacs_enabled": False,
                    "sso_enabled": False, "setup_complete": False}


# ---------------- settings / secrets / migration ----------------

def test_settings_validation_masking_fernet(client, auth_headers):
    r = client.put("/api/v1/settings", headers=auth_headers, json={
        "tacacs_secret": "tac-secret", "entra_client_secret": "entra-secret",
        "radius_secret": "radius-secret",
        "entra_tenant_id": TENANT, "entra_client_id": CLIENT})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["tacacs_secret"] == "********"
    assert body["entra_client_secret"] == "********"
    assert body["radius_secret"] == "********"
    assert body["tacacs_enabled"] == "false" and body["entra_enabled"] == "false"
    db = SessionLocal()
    stored = {row.key: row.value for row in db.query(Setting).filter(
        Setting.key.in_(["tacacs_secret", "entra_client_secret",
                         "radius_secret"])).all()}
    db.close()
    for key, plain in [("tacacs_secret", "tac-secret"),
                       ("entra_client_secret", "entra-secret"),
                       ("radius_secret", "radius-secret")]:
        assert looks_like_fernet_token(stored[key]), key
        assert decrypt_secret(stored[key]) == plain
    # mask keeps stored value
    r = client.put("/api/v1/settings", headers=auth_headers,
                   json={"tacacs_secret": "********"})
    assert r.status_code == 200
    # validation negatives
    for payload in ({"tacacs_port": "70000"}, {"tacacs_auth_type": "chap"},
                    {"entra_tenant_id": "not-a-guid"},
                    {"entra_public_base_url": "http://192.168.1.23:8080"},
                    {"tacacs_priv_map": '{"99": "senior"}'},
                    {"entra_role_map": '{"g": "superuser"}'}):
        r = client.put("/api/v1/settings", headers=auth_headers, json=payload)
        assert r.status_code == 400, payload


def test_radius_legacy_secret_self_migrates(client, auth_headers):
    db = SessionLocal()
    db.add(Setting(key="radius_secret", value="legacy-plain"))
    db.commit(); db.close()
    from backend.app.services.radius import load_radius_config
    db = SessionLocal()
    assert load_radius_config(db).secret == "legacy-plain"
    db.close()
    r = client.put("/api/v1/settings", headers=auth_headers,
                   json={"radius_secret": "********"})
    assert r.status_code == 200
    db = SessionLocal()
    row = db.query(Setting).filter(Setting.key == "radius_secret").first()
    assert looks_like_fernet_token(row.value)
    assert decrypt_secret(row.value) == "legacy-plain"
    db.close()


def test_test_endpoints_unavailable(client, auth_headers, fake_tacacs, fake_idp,
                                    monkeypatch):
    _enable_tacacs(client, auth_headers, fake_tacacs)
    r = client.post("/api/v1/settings/tacacs/test", headers=auth_headers,
                    json={"username": "tuser", "password": "tpass"})
    assert r.status_code == 200 and r.json()["status"] == "accept"
    assert r.json()["role"] == "senior"
    r = client.post("/api/v1/settings/tacacs/test", headers=auth_headers,
                    json={"username": "tuser", "password": "wrong"})
    assert r.json()["status"] == "reject"
    r = client.post("/api/v1/settings/tacacs/test", headers=auth_headers,
                    json={"username": "tuser", "password": "tpass", "port": 1})
    assert r.json()["status"] == "unavailable"
    assert "tacacs_test" in _audits("admin")
    cfg = _entra_cfg(fake_idp)
    monkeypatch.setattr(settings_mod, "load_entra_config", lambda db: cfg)
    r = client.post("/api/v1/settings/entra/test", headers=auth_headers, json={})
    assert r.status_code == 200 and r.json()["status"] == "reachable"
    assert r.json()["redirect_uri"].endswith("/auth/entra/callback")
    assert "entra_test" in _audits("admin")


def test_migration_0055_up_down_up(tmp_path):
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location(
        "mig0055", Path(__file__).resolve().parents[1]
        / "backend/alembic/versions/0055_auth_source_1_36_0.py")
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    engine = sa.create_engine(f"sqlite:///{tmp_path}/mig.db")
    with engine.begin() as conn:
        conn.execute(sa.text(
            "CREATE TABLE users (id VARCHAR PRIMARY KEY, username VARCHAR, "
            "email VARCHAR)"))
        conn.execute(sa.text(
            "INSERT INTO users VALUES ('1','admin','a@example.com'),"
            "('2','ruser','ruser@radius.local')"))
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mig.upgrade()
        rows = dict(conn.execute(sa.text(
            "SELECT username, auth_source FROM users")).all())
        assert rows == {"admin": "local", "ruser": "radius"}
        with Operations.context(ctx):
            mig.downgrade()
        cols = [c["name"] for c in sa.inspect(conn).get_columns("users")]
        assert "auth_source" not in cols
        with Operations.context(ctx):
            mig.upgrade()
        cols = [c["name"] for c in sa.inspect(conn).get_columns("users")]
        assert "auth_source" in cols
