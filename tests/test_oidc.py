"""OIDC login: PKCE flow, RS256 id_token checks, account provisioning, hand-off codes.

The provider is a tiny local HTTP server in this file; tokens are signed with
a throwaway RSA-2048 key that only exists here (never in the app).
"""
import base64
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ["MATHQUEST_DB"] = os.path.join(tempfile.mkdtemp(prefix="mqtest-"), "test.db")
os.environ.setdefault("MATHQUEST_MATRIX_ENABLED", "0")

from app import db, oidc, server  # noqa: E402

# Test-only RSA-2048 key pair (generated for this module; unused elsewhere).
N = int(
    "00d00b8d183117413f31d4e5a3f9d0c6cd807cdbaf3d5e95439be5410bc922e9"
    "0f73415e6511622d7c0c3723e17044ed9a915f521693927e8cc8218f688037257b"
    "0685efc4d47583922e5a88adf2acc2dbafe0b8b9d8944f807d86150130048eb4"
    "c2d1bf6726d531650215b615f139915db81740d24168c5c53233c15a87bf26df"
    "251f89e04a2287d9e8432bef5a247abcc3d1caa6f10fdb6a7687c5e131df4568"
    "97614b19199985de59e72f1e0251bfa7536332bc921a028ea69367ef852697fc"
    "84e24c8cb14828289e4e39cee26412da236b412cbb285de53b54f81f8454302d"
    "6b89b0f9ef2bf46254481c4a67e57cb67125ece6380179ef18f756896a32e9a5",
    16,
)
E = 65537
D = int(
    "1a2ed9fb09729bcb9041f304c813f6713692803375cdc98b50bb718c422c1a98"
    "cf3092e8b55f5dca16df79ac8dac9f1aace10a3bbd26dab66d198c2ae2b80e07"
    "85b2a592680ac21c4ba9293a7b2832fde30cad32f686f3da7ff1b80306400c95"
    "c34f127fb0eb73e3fa77310b61e894daeea83e8837a33000b968ba14e2b0b3fb"
    "7730f1234d71fc4c726fffbd779c9e7e170da7ee1a25368587c3cf97413d32c8"
    "e346fdb80489d2104d0834821c477a3043950cd2e473789d71788e9fca9c8b29"
    "3acb2ae24a4fe465afc2c81d62ddb4170989cfad0a78be63b445ab10bff913fc"
    "94434c328c265b3eca64c13fbcc322874ae18086279a67d4ee847a117f3e5601",
    16,
)
DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
CLIENT_ID = "eulerquest-test"
CLIENT_SECRET = "secret-test-value"


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sign_jwt(claims, kid="k1", alg="RS256"):
    header = {"alg": alg, "typ": "JWT", "kid": kid}
    signing_input = b64u(json.dumps(header).encode()) + "." + b64u(json.dumps(claims).encode())
    if alg == "RS256":
        digest = hashlib.sha256(signing_input.encode("ascii")).digest()
        pad = 256 - 3 - len(DIGEST_INFO) - len(digest)
        em = b"\x00\x01" + b"\xff" * pad + b"\x00" + DIGEST_INFO + digest
        sig = pow(int.from_bytes(em, "big"), D, N).to_bytes(256, "big")
    else:
        sig = b"\x00" * 256
    return signing_input + "." + b64u(sig)


class FakeProvider:
    issuer = ""
    kid = "k1"
    alg = "RS256"
    lie_issuer = False
    claims = {}
    form = {}
    auth_header = ""
    jwks_calls = 0
    token_status = 200
    nonce = None
    userinfo = {}
    userinfo_calls = 0
    userinfo_status = 200


class ProviderHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # noqa: A003 - keep test output quiet
        return

    def _json(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        host = self.headers.get("Host") or ("127.0.0.1:%d" % self.server.server_address[1])
        base = "http://" + host
        if self.path == "/.well-known/openid-configuration":
            issuer = "https://evil.example" if FakeProvider.lie_issuer else base
            return self._json(200, {
                "issuer": issuer,
                "authorization_endpoint": base + "/authorize",
                "token_endpoint": base + "/token",
                "jwks_uri": base + "/keys",
                "response_types_supported": ["code"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_basic"],
                "userinfo_endpoint": base + "/userinfo",
            })
        if self.path == "/userinfo":
            FakeProvider.userinfo_calls += 1
            if FakeProvider.userinfo_status != 200:
                return self._json(FakeProvider.userinfo_status, {"error": "unavailable"})
            return self._json(200, FakeProvider.userinfo)
        if self.path == "/keys":
            FakeProvider.jwks_calls += 1
            return self._json(200, {"keys": [{
                "kty": "RSA", "kid": FakeProvider.kid, "use": "sig", "alg": "RS256",
                "n": b64u(N.to_bytes(256, "big")), "e": b64u(E.to_bytes(3, "big")),
            }]})
        return self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if self.path != "/token":
            return self._json(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        FakeProvider.form = {k: v[0] for k, v in form.items()}
        FakeProvider.auth_header = self.headers.get("Authorization", "")
        if FakeProvider.token_status != 200:
            return self._json(FakeProvider.token_status, {"error": "invalid_grant"})
        claims = dict(FakeProvider.claims)
        if FakeProvider.nonce is not None:
            claims["nonce"] = FakeProvider.nonce
        return self._json(200, {
            "access_token": "at-test",
            "token_type": "Bearer",
            "expires_in": 300,
            "id_token": sign_jwt(claims, kid=FakeProvider.kid, alg=FakeProvider.alg),
        })


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OidcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        cls.provider = ThreadingHTTPServer(("127.0.0.1", 0), ProviderHandler)
        threading.Thread(target=cls.provider.serve_forever, daemon=True).start()
        cls.issuer = "http://127.0.0.1:%d" % cls.provider.server_address[1]
        FakeProvider.issuer = cls.issuer

        cls.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.provider.shutdown()

    def setUp(self):
        self._env = {k: os.environ.get(k) for k in (
            "EULERQUEST_OIDC_ISSUER", "EULERQUEST_OIDC_CLIENT_ID", "EULERQUEST_OIDC_CLIENT_SECRET",
            "EULERQUEST_OIDC_LABEL", "EULERQUEST_OIDC_AUTO_PROVISION", "EULERQUEST_OIDC_REDIRECT_URI",
            "EULERQUEST_OIDC_ADMIN_ROLE", "EULERQUEST_OIDC_SCOPES", "EULERQUEST_LOCAL_LOGIN",
            "MATHQUEST_ADMIN_USERS",
        )}
        os.environ["EULERQUEST_OIDC_ISSUER"] = self.issuer
        os.environ["EULERQUEST_OIDC_CLIENT_ID"] = CLIENT_ID
        os.environ["EULERQUEST_OIDC_CLIENT_SECRET"] = CLIENT_SECRET
        os.environ.pop("EULERQUEST_OIDC_REDIRECT_URI", None)
        os.environ.pop("EULERQUEST_OIDC_LABEL", None)
        os.environ["EULERQUEST_OIDC_AUTO_PROVISION"] = "1"
        os.environ.pop("EULERQUEST_OIDC_ADMIN_ROLE", None)
        os.environ.pop("EULERQUEST_OIDC_SCOPES", None)
        os.environ.pop("EULERQUEST_LOCAL_LOGIN", None)
        os.environ.pop("MATHQUEST_ADMIN_USERS", None)
        db.execute("DELETE FROM meta WHERE key LIKE 'oidc_%'")
        server._RL._hits.clear()  # many logins from 127.0.0.1 in one run
        FakeProvider.kid = "k1"
        FakeProvider.alg = "RS256"
        FakeProvider.lie_issuer = False
        FakeProvider.jwks_calls = 0
        FakeProvider.token_status = 200
        FakeProvider.claims = {}
        FakeProvider.form = {}
        FakeProvider.auth_header = ""
        FakeProvider.nonce = None
        FakeProvider.userinfo = {}
        FakeProvider.userinfo_calls = 0
        FakeProvider.userinfo_status = 200

    def tearDown(self):
        for key, value in self._env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    # ---------------------------------------------------------------- helpers

    def _request(self, method, path, body=None, token=None, headers=None, follow=True):
        url = "http://127.0.0.1:%d%s" % (self.port, path)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", "Bearer " + token)
        for key, value in (headers or {}).items():
            req.add_header(key, value)
        opener = urllib.request.build_opener() if follow else urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(req, timeout=10) as resp:
                raw = resp.read().decode()
                return resp.status, dict(resp.headers), raw
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode()

    def _json_request(self, method, path, body=None, token=None):
        status, _, raw = self._request(method, path, body=body, token=token)
        return status, json.loads(raw or "{}")

    def _start_login(self):
        status, headers, _ = self._request("GET", "/auth/oidc/login", follow=False)
        self.assertEqual(status, 302, headers)
        location = headers.get("Location") or headers.get("location")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
        return location, {k: v[0] for k, v in query.items()}

    def _login(self, sub="sub-1", username="oidc-tester", claims=None, profile_in_userinfo=False):
        """Drive the full flow and return (token, user_row, exchange_code)."""
        location, params = self._start_login()
        self.assertEqual(urllib.parse.urlsplit(location).path, "/authorize")
        pending = db.one("SELECT * FROM oidc_pending WHERE state=?", (params["state"],))
        self.assertIsNotNone(pending)
        FakeProvider.claims = dict({
            "iss": self.issuer, "aud": CLIENT_ID, "sub": sub,
            "exp": int(time.time()) + 600, "iat": int(time.time()),
        })
        if profile_in_userinfo:
            FakeProvider.userinfo = {"sub": sub, "preferred_username": username,
                                     "email": username + "@example.org", "name": "Test"}
        else:
            FakeProvider.claims["preferred_username"] = username
            FakeProvider.claims["email"] = username + "@example.org"
        if claims:
            FakeProvider.claims.update(claims)
        FakeProvider.nonce = None  # filled from the pending row below
        # the provider signs the nonce the server generated for this login
        FakeProvider.nonce = params["nonce"]
        status, headers, _ = self._request(
            "GET", "/auth/oidc/callback?" + urllib.parse.urlencode({"code": "auth-code", "state": params["state"]}),
            follow=False,
        )
        self.assertEqual(status, 302, headers)
        target = headers.get("Location") or headers.get("location")
        self.assertTrue(target.startswith("/#oidc_code="), target)
        one_time = urllib.parse.parse_qs(target.split("#", 1)[1])["oidc_code"][0]
        status, data = self._json_request("POST", "/api/v1/oidc/exchange", {"code": one_time})
        self.assertEqual(status, 200, data)
        user = db.one("SELECT * FROM users WHERE id=(SELECT user_id FROM oidc_identities WHERE subject=?)", (sub,))
        return data["token"], user, one_time

    # ---------------------------------------------------------------- tests

    def test_disabled_without_config(self):
        for key in ("EULERQUEST_OIDC_ISSUER", "EULERQUEST_OIDC_CLIENT_ID"):
            os.environ.pop(key, None)
        self.assertFalse(oidc.enabled())
        self.assertEqual(oidc.providers(), {"enabled": False, "label": ""})
        status, data = self._json_request("GET", "/api/v1/auth/providers")
        self.assertEqual(status, 200)
        self.assertEqual(data["oidc"], {"enabled": False, "label": ""})
        status, headers, _ = self._request("GET", "/auth/oidc/login", follow=False)
        self.assertEqual(status, 404)

    def test_providers_metadata_and_label(self):
        os.environ["EULERQUEST_OIDC_LABEL"] = "Mit Zitadel anmelden"
        status, data = self._json_request("GET", "/api/v1/auth/providers")
        self.assertEqual(status, 200)
        self.assertEqual(data["oidc"], {"enabled": True, "label": "Mit Zitadel anmelden"})
        self.assertNotIn("secret", json.dumps(data).lower())

    def test_discovery_is_cached_and_issuer_checked(self):
        cfg = oidc.config()
        doc = oidc._discovery(cfg)
        self.assertEqual(doc["authorization_endpoint"], self.issuer + "/authorize")
        self.assertTrue(db.get_meta(oidc._hash_key("oidc_discovery:", self.issuer)))
        calls_before = FakeProvider.jwks_calls
        oidc._discovery(cfg)  # cached: no new HTTP request happens
        self.assertEqual(FakeProvider.jwks_calls, calls_before)
        db.execute("DELETE FROM meta WHERE key LIKE 'oidc_%'")
        FakeProvider.lie_issuer = True
        with self.assertRaises(ValueError):
            oidc._discovery(cfg)

    def test_login_redirect_contains_pkce_and_state(self):
        location, params = self._start_login()
        self.assertEqual(params["response_type"], "code")
        self.assertEqual(params["client_id"], CLIENT_ID)
        self.assertEqual(params["scope"], "openid profile email")
        self.assertEqual(params["code_challenge_method"], "S256")
        self.assertEqual(params["redirect_uri"], "http://127.0.0.1:%d/auth/oidc/callback" % self.port)
        pending = db.one("SELECT * FROM oidc_pending WHERE state=?", (params["state"],))
        expected = b64u(hashlib.sha256(pending["verifier"].encode()).digest())
        self.assertEqual(params["code_challenge"], expected)
        self.assertTrue(len(pending["verifier"]) >= 43)
        self.assertEqual(pending["nonce"], params["nonce"])
        self.assertNotEqual(params["state"], params["nonce"])

    def test_redirect_uri_honours_forwarded_proto(self):
        got = oidc.redirect_uri_for("https", "quest.example.org")
        self.assertEqual(got, "https://quest.example.org/auth/oidc/callback")
        with self.assertRaises(ValueError):
            oidc.redirect_uri_for("http", "evil host/../x")

    def test_full_login_issues_session_and_provisions_user(self):
        token, user, _ = self._login(sub="sub-full", username="oidc-tester")
        self.assertEqual(user["username"], "oidc-tester")
        self.assertIsNone(user["pw_hash"])
        self.assertEqual(FakeProvider.form["grant_type"], "authorization_code")
        self.assertEqual(FakeProvider.form["code"], "auth-code")
        self.assertEqual(FakeProvider.form["redirect_uri"], "http://127.0.0.1:%d/auth/oidc/callback" % self.port)
        self.assertIsNone(db.one("SELECT * FROM oidc_pending WHERE state=?", ("used-state",)))
        # client_secret_basic, never the secret in the form body
        expected = base64.b64encode((CLIENT_ID + ":" + CLIENT_SECRET).encode()).decode()
        self.assertEqual(FakeProvider.auth_header, "Basic " + expected)
        self.assertNotIn("client_secret", FakeProvider.form)
        self.assertNotIn("client_id", FakeProvider.form)
        self.assertTrue(FakeProvider.form["code_verifier"])
        # the local session token works against the API
        status, me = self._json_request("GET", "/api/v1/me", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(me["user"]["username"], "oidc-tester")

    def test_public_client_without_secret_uses_pkce_only(self):
        os.environ.pop("EULERQUEST_OIDC_CLIENT_SECRET", None)
        token, user, _ = self._login(sub="sub-public", username="oidc-public")
        self.assertEqual(FakeProvider.auth_header, "")
        self.assertEqual(FakeProvider.form["client_id"], CLIENT_ID)
        self.assertNotIn("client_secret", FakeProvider.form)
        self.assertTrue(FakeProvider.form["code_verifier"])
        self.assertEqual(user["username"], "oidc-public")
        self.assertTrue(token)

    def test_same_subject_reuses_account(self):
        token1, user1, _ = self._login(sub="sub-reuse", username="reuse-name")
        count = db.one("SELECT COUNT(*) AS n FROM users")["n"]
        token2, user2, _ = self._login(sub="sub-reuse", username="reuse-name")
        self.assertEqual(user1["id"], user2["id"])
        self.assertEqual(db.one("SELECT COUNT(*) AS n FROM users")["n"], count)
        self.assertNotEqual(token1, token2)

    def test_username_collisions_and_reserved_admins(self):
        os.environ["MATHQUEST_ADMIN_USERS"] = "boss-locked"
        first, user1, _ = self._login(sub="sub-col-1", username="collide")
        self.assertEqual(user1["username"], "collide")
        _, user2, _ = self._login(sub="sub-col-2", username="collide")
        self.assertEqual(user2["username"], "collide2")
        _, user3, _ = self._login(sub="sub-col-3", username="boss-locked")
        self.assertNotEqual(user3["username"], "boss-locked")
        self.assertNotIn(user3["username"].lower(), {"boss", "boss-locked"})
        self.assertTrue(user3["username"])

    def test_hand_off_code_is_single_use_and_expires(self):
        _, _, code = self._login(sub="sub-code", username="code-user")
        status, data = self._json_request("POST", "/api/v1/oidc/exchange", {"code": code})
        self.assertEqual(status, 400, data)
        db.execute("INSERT INTO oidc_codes(code, token, created_at) VALUES(?,?,?)",
                   ("old-code", "tok", db.now() - oidc.CODE_TTL - 5))
        status, data = self._json_request("POST", "/api/v1/oidc/exchange", {"code": "old-code"})
        self.assertEqual(status, 400)
        status, data = self._json_request("POST", "/api/v1/oidc/exchange", {})
        self.assertEqual(status, 400)

    def test_state_is_single_use_and_expires(self):
        _, params = self._start_login()
        status, headers, _ = self._request(
            "GET", "/auth/oidc/callback?" + urllib.parse.urlencode({"code": "x", "state": params["state"]}),
            follow=False)
        self.assertEqual(status, 302)
        status2, headers2, _ = self._request(
            "GET", "/auth/oidc/callback?" + urllib.parse.urlencode({"code": "x", "state": params["state"]}),
            follow=False)
        self.assertEqual(status2, 302)
        self.assertIn("oidc_error=failed", headers2.get("Location") or headers2.get("location"))
        db.execute("INSERT INTO oidc_pending(state, nonce, verifier, redirect_uri, created_at) VALUES(?,?,?,?,?)",
                   ("old-state", "n", "v", "http://127.0.0.1:%d/auth/oidc/callback" % self.port,
                    db.now() - oidc.PENDING_TTL - 5))
        status3, headers3, _ = self._request(
            "GET", "/auth/oidc/callback?" + urllib.parse.urlencode({"code": "x", "state": "old-state"}),
            follow=False)
        self.assertEqual(status3, 302)
        self.assertIn("oidc_error=failed", headers3.get("Location") or headers3.get("location"))

    def test_provider_error_redirects_to_error_fragment(self):
        status, headers, _ = self._request("GET", "/auth/oidc/callback?error=access_denied&state=abc", follow=False)
        self.assertEqual(status, 302)
        self.assertIn("oidc_error=denied", headers.get("Location") or headers.get("location"))
        status, headers, _ = self._request("GET", "/auth/oidc/callback", follow=False)
        self.assertIn("oidc_error=denied", headers.get("Location") or headers.get("location"))

    def test_id_token_negative_cases(self):
        base = {
            "iss": self.issuer, "aud": CLIENT_ID, "sub": "sub-neg", "preferred_username": "neg",
            "exp": int(time.time()) + 600, "iat": int(time.time()), "nonce": "n1",
        }
        cfg = oidc.config()
        cases = {
            "wrong aud": dict(base, aud="other-client"),
            "wrong iss": dict(base, iss="https://evil.example"),
            "expired": dict(base, exp=int(time.time()) - 300),
            "iat in future": dict(base, iat=int(time.time()) + 3600),
            "wrong nonce": dict(base, nonce="other"),
        }
        for name, claims in cases.items():
            token = sign_jwt(claims)
            with self.subTest(case=name), self.assertRaises(ValueError):
                oidc.verify_id_token(token, cfg, nonce="n1")
        with self.assertRaises(ValueError):
            oidc.resolve_user(cfg, dict(base, sub=""))
        # alg none / HS256 are rejected before any key lookup
        for alg in ("none", "HS256"):
            with self.subTest(alg=alg), self.assertRaises(ValueError):
                oidc.verify_id_token(sign_jwt(base, alg=alg), cfg, nonce="n1")
        # tampered payload keeps the signature of the original token
        good = sign_jwt(base)
        head, _, sig = good.split(".")
        forged = head + "." + b64u(json.dumps(dict(base, sub="admin")).encode()) + "." + sig
        with self.assertRaises(ValueError):
            oidc.verify_id_token(forged, cfg, nonce="n1")
        # audience as list is accepted
        self.assertEqual(oidc.verify_id_token(sign_jwt(dict(base, aud=[CLIENT_ID, "x"])), cfg, nonce="n1")["sub"], "sub-neg")

    def test_unknown_kid_refreshes_jwks_once(self):
        base = {"iss": self.issuer, "aud": CLIENT_ID, "sub": "sub-kid", "nonce": "n2",
                "exp": int(time.time()) + 600, "iat": int(time.time())}
        cfg = oidc.config()
        oidc._refresh_attempts.clear()
        # unknown kid on a cold cache: load + one refresh, then reject
        with self.assertRaises(ValueError):
            oidc.verify_id_token(sign_jwt(base, kid="k9"), cfg, nonce="n2")
        self.assertEqual(FakeProvider.jwks_calls, 2)
        # repeat within the window: no further refetch
        with self.assertRaises(ValueError):
            oidc.verify_id_token(sign_jwt(base, kid="k9"), cfg, nonce="n2")
        self.assertEqual(FakeProvider.jwks_calls, 2)
        # known kid verifies from the cache
        self.assertEqual(oidc.verify_id_token(sign_jwt(base), cfg, nonce="n2")["sub"], "sub-kid")
        self.assertEqual(FakeProvider.jwks_calls, 2)
        # key rotation (provider now publishes k2): after the window one refresh picks it up
        FakeProvider.kid = "k2"
        oidc._refresh_attempts.clear()
        self.assertEqual(oidc.verify_id_token(sign_jwt(base, kid="k2"), cfg, nonce="n2")["sub"], "sub-kid")
        self.assertEqual(FakeProvider.jwks_calls, 3)

    def test_auto_provision_off_rejects_unknown_subject(self):
        os.environ["EULERQUEST_OIDC_AUTO_PROVISION"] = "0"
        _, params = self._start_login()
        FakeProvider.claims = {
            "iss": self.issuer, "aud": CLIENT_ID, "sub": "sub-unknown", "preferred_username": "nope",
            "exp": int(time.time()) + 600, "iat": int(time.time()),
        }
        FakeProvider.nonce = params["nonce"]
        status, headers, _ = self._request(
            "GET", "/auth/oidc/callback?" + urllib.parse.urlencode({"code": "c", "state": params["state"]}),
            follow=False)
        self.assertEqual(status, 302)
        self.assertIn("oidc_error=failed", headers.get("Location") or headers.get("location"))
        self.assertIsNone(db.one("SELECT * FROM oidc_identities WHERE subject=?", ("sub-unknown",)))
        self.assertIsNone(db.one("SELECT * FROM users WHERE username=?", ("nope",)))

    def test_token_endpoint_error_is_not_leaked(self):
        FakeProvider.token_status = 400
        _, params = self._start_login()
        FakeProvider.claims = {
            "iss": self.issuer, "aud": CLIENT_ID, "sub": "sub-x", "preferred_username": "x",
            "exp": int(time.time()) + 600, "iat": int(time.time()),
        }
        FakeProvider.nonce = params["nonce"]
        status, headers, _ = self._request(
            "GET", "/auth/oidc/callback?" + urllib.parse.urlencode({"code": "c", "state": params["state"]}),
            follow=False)
        self.assertEqual(status, 302)
        target = headers.get("Location") or headers.get("location")
        self.assertIn("oidc_error=failed", target)
        self.assertNotIn("token", target.lower())

    def test_profile_claims_from_userinfo_when_id_token_has_none(self):
        # Zitadel (default): ID token carries only sub/amr/... — profile comes from userinfo
        token, user, _ = self._login(sub="sub-ui", username="hermes-oidc-test", profile_in_userinfo=True)
        self.assertEqual(user["username"], "hermes-oidc-test")
        self.assertEqual(FakeProvider.userinfo_calls, 1)
        status, me = self._json_request("GET", "/api/v1/me", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(me["user"]["username"], "hermes-oidc-test")
        # a second login reuses the account and needs no userinfo call
        token2, user2, _ = self._login(sub="sub-ui", username="whatever", profile_in_userinfo=True)
        self.assertEqual(user["id"], user2["id"])
        self.assertEqual(FakeProvider.userinfo_calls, 1)

    def test_userinfo_sub_mismatch_is_rejected(self):
        FakeProvider.userinfo = {"sub": "someone-else", "preferred_username": "evil"}
        _, params = self._start_login()
        FakeProvider.claims = {"iss": self.issuer, "aud": CLIENT_ID, "sub": "sub-mismatch",
                               "exp": int(time.time()) + 600, "iat": int(time.time())}
        FakeProvider.nonce = params["nonce"]
        status, headers, _ = self._request(
            "GET", "/auth/oidc/callback?" + urllib.parse.urlencode({"code": "c", "state": params["state"]}),
            follow=False)
        self.assertEqual(status, 302)
        self.assertIn("oidc_error=failed", headers.get("Location") or headers.get("location"))
        self.assertIsNone(db.one("SELECT * FROM oidc_identities WHERE subject=?", ("sub-mismatch",)))
        self.assertIsNone(db.one("SELECT * FROM users WHERE username=?", ("evil",)))

    def test_userinfo_failure_falls_back_to_default_name(self):
        FakeProvider.userinfo_status = 500
        _, user, _ = self._login(sub="sub-noinfo", username="ignored", profile_in_userinfo=True)
        self.assertTrue(user["username"].startswith("spieler"), user["username"])

    # ---------------------------------------------------------------- account linking

    def _register_local(self, username):
        status, data = self._json_request("POST", "/api/v1/register", {"username": username, "password": "localpw123"})
        self.assertEqual(status, 201, data)
        return data["token"], data["user_id"]

    def _link_start(self, user_token):
        status, data = self._json_request("POST", "/api/v1/account/oidc/link", {}, token=user_token)
        self.assertEqual(status, 200, data)
        self.assertTrue(data["url"].startswith("auth/oidc/login?link="), data)
        link_token = urllib.parse.parse_qs(urllib.parse.urlsplit(data["url"]).query)["link"][0]
        status, headers, _ = self._request("GET", "/auth/oidc/login?link=" + urllib.parse.quote(link_token), follow=False)
        self.assertEqual(status, 302, headers)
        location = headers.get("Location") or headers.get("location")
        self.assertNotIn("oidc_error", location)
        params = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(location).query).items()}
        pending = db.one("SELECT * FROM oidc_pending WHERE state=?", (params["state"],))
        self.assertIsNotNone(pending)
        return params, pending

    def _finish_provider_callback(self, params, sub, extra=None):
        FakeProvider.claims = {
            "iss": self.issuer, "aud": CLIENT_ID, "sub": sub, "preferred_username": "provider-name",
            "email": "provider@example.org", "exp": int(time.time()) + 600, "iat": int(time.time()),
        }
        if extra:
            FakeProvider.claims.update(extra)
        FakeProvider.nonce = params["nonce"]
        status, headers, _ = self._request(
            "GET", "/auth/oidc/callback?" + urllib.parse.urlencode({"code": "auth-code", "state": params["state"]}),
            follow=False)
        self.assertEqual(status, 302, headers)
        return headers.get("Location") or headers.get("location")

    def test_oidc_optional_password_login_unaffected(self):
        # without OIDC config the instance is a plain password instance
        for key in ("EULERQUEST_OIDC_ISSUER", "EULERQUEST_OIDC_CLIENT_ID"):
            os.environ.pop(key, None)
        token, uid = self._register_local("plainuser")
        status, data = self._json_request("POST", "/api/v1/login", {"username": "plainuser", "password": "localpw123"})
        self.assertEqual(status, 200, data)
        status, me = self._json_request("GET", "/api/v1/me", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(me["user"]["username"], "plainuser")
        status, data = self._json_request("GET", "/api/v1/account/oidc", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(data["oidc"], {"enabled": False, "linked": False, "label": ""})
        for path in ("/api/v1/account/oidc/link", "/api/v1/account/oidc/unlink"):
            status, _ = self._json_request("POST", path, {}, token=token)
            self.assertEqual(status, 404, path)
        # the web UI ships the SSO card hidden; the providers call tells the app it stays hidden
        status, data = self._json_request("GET", "/api/v1/auth/providers")
        self.assertEqual(data["oidc"]["enabled"], False)

    def test_account_oidc_endpoints_require_login(self):
        status, _ = self._json_request("GET", "/api/v1/account/oidc")
        self.assertEqual(status, 401)
        status, _ = self._json_request("POST", "/api/v1/account/oidc/link", {})
        self.assertEqual(status, 401)
        status, _ = self._json_request("POST", "/api/v1/account/oidc/unlink", {})
        self.assertEqual(status, 401)

    def test_link_existing_account_then_sso_reuses_it(self):
        token, uid = self._register_local("linker")
        status, data = self._json_request("GET", "/api/v1/account/oidc", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(data["oidc"]["enabled"], True)
        self.assertEqual(data["oidc"]["linked"], False)
        users_before = db.one("SELECT COUNT(*) AS n FROM users")["n"]

        params, pending = self._link_start(token)
        self.assertEqual(pending["mode"], "link")
        self.assertEqual(int(pending["user_id"]), uid)
        target = self._finish_provider_callback(params, "sub-link")
        self.assertEqual(target, "/#oidc_linked=1")

        identity = db.one("SELECT * FROM oidc_identities WHERE subject=?", ("sub-link",))
        self.assertIsNotNone(identity)
        self.assertEqual(int(identity["user_id"]), uid)
        self.assertEqual(db.one("SELECT COUNT(*) AS n FROM users")["n"], users_before)
        status, data = self._json_request("GET", "/api/v1/account/oidc", token=token)
        self.assertEqual(data["oidc"]["linked"], True)

        # the provider login now lands in the linked account instead of provisioning a new one
        token2, user2, _ = self._login(sub="sub-link", username="ignored-name")
        self.assertEqual(int(user2["id"]), uid)
        self.assertEqual(user2["username"], "linker")
        self.assertEqual(db.one("SELECT COUNT(*) AS n FROM users")["n"], users_before)
        status, me = self._json_request("GET", "/api/v1/me", token=token2)
        self.assertEqual(status, 200)
        self.assertEqual(me["user"]["username"], "linker")

    def test_link_token_is_single_use_and_can_expire(self):
        token, uid = self._register_local("linktok")
        status, data = self._json_request("POST", "/api/v1/account/oidc/link", {}, token=token)
        raw = urllib.parse.parse_qs(urllib.parse.urlsplit(data["url"]).query)["link"][0]
        status, headers, _ = self._request("GET", "/auth/oidc/login?link=" + urllib.parse.quote(raw), follow=False)
        self.assertEqual(status, 302)
        self.assertNotIn("oidc_error", headers.get("Location") or headers.get("location"))
        status, headers, _ = self._request("GET", "/auth/oidc/login?link=" + urllib.parse.quote(raw), follow=False)
        self.assertIn("oidc_error=link", headers.get("Location") or headers.get("location"))
        status, headers, _ = self._request("GET", "/auth/oidc/login?link=nope", follow=False)
        self.assertIn("oidc_error=link", headers.get("Location") or headers.get("location"))
        db.execute("INSERT INTO oidc_link_tokens(token, user_id, created_at) VALUES(?,?,?)",
                   ("old-link", uid, db.now() - oidc.LINK_TTL - 5))
        status, headers, _ = self._request("GET", "/auth/oidc/login?link=old-link", follow=False)
        self.assertIn("oidc_error=link", headers.get("Location") or headers.get("location"))

    def test_link_conflict_subject_bound_elsewhere(self):
        token_a, uid_a = self._register_local("linkconf-a")
        token_b, uid_b = self._register_local("linkconf-b")
        params, _ = self._link_start(token_a)
        self.assertEqual(self._finish_provider_callback(params, "sub-owner"), "/#oidc_linked=1")
        params, _ = self._link_start(token_b)
        target = self._finish_provider_callback(params, "sub-owner")
        self.assertIn("oidc_error=failed", target)
        identity = db.one("SELECT * FROM oidc_identities WHERE subject=?", ("sub-owner",))
        self.assertEqual(int(identity["user_id"]), uid_a)
        self.assertIsNone(db.one("SELECT * FROM oidc_identities WHERE user_id=?", (uid_b,)))

    def test_link_conflict_account_already_linked_and_idempotent(self):
        token, uid = self._register_local("linkconf-c")
        params, _ = self._link_start(token)
        self.assertEqual(self._finish_provider_callback(params, "sub-first"), "/#oidc_linked=1")
        # same subject again on the same account is idempotent
        params, _ = self._link_start(token)
        self.assertEqual(self._finish_provider_callback(params, "sub-first"), "/#oidc_linked=1")
        # a second subject for the same account is refused
        params, _ = self._link_start(token)
        self.assertIn("oidc_error=failed", self._finish_provider_callback(params, "sub-second"))
        rows = db.query("SELECT subject FROM oidc_identities WHERE user_id=?", (uid,))
        self.assertEqual([r["subject"] for r in rows], ["sub-first"])

    def test_unlink_then_provider_login_provisions_separate_account(self):
        token, uid = self._register_local("unlinker")
        params, _ = self._link_start(token)
        self.assertEqual(self._finish_provider_callback(params, "sub-unlink"), "/#oidc_linked=1")
        status, data = self._json_request("POST", "/api/v1/account/oidc/unlink", {}, token=token)
        self.assertEqual(status, 200)
        self.assertEqual(data["linked"], False)
        self.assertEqual(data["removed"], 1)
        self.assertIsNone(db.one("SELECT * FROM oidc_identities WHERE user_id=?", (uid,)))
        status, data = self._json_request("GET", "/api/v1/account/oidc", token=token)
        self.assertEqual(data["oidc"]["linked"], False)
        # password login of the local account still works
        status, data = self._json_request("POST", "/api/v1/login", {"username": "unlinker", "password": "localpw123"})
        self.assertEqual(status, 200, data)
        # without the link the same subject gets a fresh provisioned account
        _, user2, _ = self._login(sub="sub-unlink", username="fresh-name")
        self.assertNotEqual(int(user2["id"]), uid)
        self.assertEqual(user2["username"], "fresh-name")

    # ---------------------------------------------------------------- admin via provider roles

    ROLE_CLAIM = "urn:zitadel:iam:org:project:roles"
    ROLE_SCOPE = "urn:zitadel:iam:org:project:roles"

    def _admin_me(self, token):
        status, me = self._json_request("GET", "/api/v1/me", token=token)
        self.assertEqual(status, 200, me)
        return me["user"]["is_admin"]

    def test_admin_role_scope_is_requested_only_when_configured(self):
        cfg = oidc.config()
        self.assertNotIn(self.ROLE_SCOPE, cfg["scopes"].split())
        _, params = self._start_login()
        self.assertNotIn(self.ROLE_SCOPE, params["scope"].split())
        os.environ["EULERQUEST_OIDC_ADMIN_ROLE"] = " eulerquest_admin , other "
        cfg = oidc.config()
        self.assertEqual(cfg["admin_roles"], ["eulerquest_admin", "other"])
        self.assertIn(self.ROLE_SCOPE, cfg["scopes"].split())
        _, params = self._start_login()
        self.assertIn(self.ROLE_SCOPE, params["scope"].split())
        # custom scope list keeps the role scope without duplicating it
        os.environ["EULERQUEST_OIDC_SCOPES"] = "openid profile " + self.ROLE_SCOPE
        cfg = oidc.config()
        self.assertEqual(cfg["scopes"].split().count(self.ROLE_SCOPE), 1)

    def test_role_claim_without_admin_role_env_grants_nothing(self):
        token, user, _ = self._login(
            sub="sub-role-off", username="role-off",
            claims={self.ROLE_CLAIM: {"eulerquest_admin": {"org": "dom"}}},
        )
        self.assertFalse(self._admin_me(token))
        status, _ = self._json_request("GET", "/api/v1/admin/users", token=token)
        self.assertEqual(status, 403)
        # the claim is stored on the identity, but no role is configured to match it
        row = db.one("SELECT roles FROM oidc_identities WHERE subject=?", ("sub-role-off",))
        self.assertEqual(row["roles"], "eulerquest_admin")

    def test_admin_role_from_claim_and_revocation_on_next_login(self):
        os.environ["EULERQUEST_OIDC_ADMIN_ROLE"] = "eulerquest_admin"
        token, user, _ = self._login(
            sub="sub-admin", username="role-admin",
            claims={self.ROLE_CLAIM: {"eulerquest_admin": {"org": "dom"}, "eulerquest_user": {"org": "dom"}}},
        )
        self.assertTrue(self._admin_me(token))
        status, data = self._json_request("GET", "/api/v1/admin/users", token=token)
        self.assertEqual(status, 200, data)
        self.assertIn("role-admin", data["admin_users"])
        self.assertIn("role-admin", data["oidc_admin_users"])
        # role removed at the provider: the next login clears it
        token2, user2, _ = self._login(
            sub="sub-admin", username="role-admin",
            claims={self.ROLE_CLAIM: {"eulerquest_user": {"org": "dom"}}},
        )
        self.assertEqual(int(user2["id"]), int(user["id"]))
        self.assertFalse(self._admin_me(token2))
        status, _ = self._json_request("GET", "/api/v1/admin/users", token=token2)
        self.assertEqual(status, 403)
        self.assertNotIn("role-admin", oidc.role_admin_usernames())

    def test_admin_role_only_matches_configured_keys(self):
        os.environ["EULERQUEST_OIDC_ADMIN_ROLE"] = "eulerquest_admin"
        token_normal, _, _ = self._login(
            sub="sub-plain", username="role-plain",
            claims={self.ROLE_CLAIM: {"eulerquest_user": {"org": "dom"}}},
        )
        self.assertFalse(self._admin_me(token_normal))
        token_admin, _, _ = self._login(
            sub="sub-admin2", username="role-admin2",
            claims={self.ROLE_CLAIM: {"eulerquest_admin": {"org": "dom"}}},
        )
        self.assertTrue(self._admin_me(token_admin))
        status, _ = self._json_request("GET", "/api/v1/admin/users", token=token_normal)
        self.assertEqual(status, 403)

    def test_link_with_admin_role_grants_admin_to_existing_account(self):
        os.environ["EULERQUEST_OIDC_ADMIN_ROLE"] = "eulerquest_admin"
        token, uid = self._register_local("role-linker")
        self.assertFalse(self._admin_me(token))
        params, _ = self._link_start(token)
        target = self._finish_provider_callback(params, "sub-role-link",
                                                extra={self.ROLE_CLAIM: {"eulerquest_admin": {}}})
        self.assertEqual(target, "/#oidc_linked=1")
        self.assertTrue(self._admin_me(token))
        status, data = self._json_request("GET", "/api/v1/admin/users", token=token)
        self.assertEqual(status, 200, data)
        self.assertIn("role-linker", data["oidc_admin_users"])
        # unlink drops the provider identity (and with it the role-derived admin)
        status, _ = self._json_request("POST", "/api/v1/account/oidc/unlink", {}, token=token)
        self.assertEqual(status, 200)
        self.assertFalse(self._admin_me(token))

    # ---------------------------------------------------------------- admin page: mapping & migration

    def _make_admin(self, username="oidc-boss"):
        token, uid = self._register_local(username)
        os.environ["MATHQUEST_ADMIN_USERS"] = username
        return token, uid

    def test_admin_oidc_endpoints_require_admin(self):
        token, _ = self._register_local("oidc-nobody")
        for method, path, body in (("GET", "/api/v1/admin/oidc", None),
                                   ("POST", "/api/v1/admin/oidc/link", {"username": "x", "subject": "s"}),
                                   ("POST", "/api/v1/admin/oidc/unlink", {"username": "x"}),
                                   ("POST", "/api/v1/admin/oidc/link-url", {"username": "x"})):
            status, _ = self._json_request(method, path, body, token=token)
            self.assertEqual(status, 403, path)
        admin_token, _ = self._make_admin("oidc-boss")
        status, data = self._json_request("GET", "/api/v1/admin/oidc", token=admin_token)
        self.assertEqual(status, 200, data)
        self.assertTrue(data["enabled"])
        self.assertEqual(data["issuer"], self.issuer)
        self.assertIsInstance(data["identities"], list)
        self.assertNotIn("secret", json.dumps(data).lower())

    def test_admin_maps_existing_account_by_subject(self):
        admin_token, _ = self._make_admin("oidc-boss2")
        _, mapped_id = self._register_local("mapped-user")
        status, data = self._json_request("POST", "/api/v1/admin/oidc/link",
                                          {"username": "mapped-user", "subject": "sub-admin-map"}, token=admin_token)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["username"], "mapped-user")
        status, data = self._json_request("GET", "/api/v1/admin/oidc", token=admin_token)
        self.assertIn("mapped-user", [i["username"] for i in data["identities"]])
        # the provider login with that subject now lands in the mapped account
        _, user, _ = self._login(sub="sub-admin-map", username="ignored-name")
        self.assertEqual(int(user["id"]), mapped_id)
        self.assertEqual(user["username"], "mapped-user")
        # conflicts and bad input are refused
        _, other_id = self._register_local("other-user")
        status, _ = self._json_request("POST", "/api/v1/admin/oidc/link",
                                       {"username": "other-user", "subject": "sub-admin-map"}, token=admin_token)
        self.assertEqual(status, 400)
        status, _ = self._json_request("POST", "/api/v1/admin/oidc/link",
                                       {"username": "mapped-user", "subject": "sub-second"}, token=admin_token)
        self.assertEqual(status, 400)
        status, _ = self._json_request("POST", "/api/v1/admin/oidc/link",
                                       {"username": "mapped-user", "subject": "bad subject with spaces"}, token=admin_token)
        self.assertEqual(status, 400)
        status, _ = self._json_request("POST", "/api/v1/admin/oidc/link",
                                       {"username": "ghost", "subject": "sub-ghost"}, token=admin_token)
        self.assertEqual(status, 400)
        self.assertIsNone(db.one("SELECT * FROM oidc_identities WHERE user_id=?", (other_id,)))

    def test_admin_link_url_and_unlink(self):
        admin_token, _ = self._make_admin("oidc-boss3")
        _, target_id = self._register_local("target-user")
        status, data = self._json_request("POST", "/api/v1/admin/oidc/link-url",
                                          {"username": "target-user"}, token=admin_token)
        self.assertEqual(status, 200, data)
        self.assertTrue(data["url"].startswith("auth/oidc/login?link="))
        link_token = urllib.parse.parse_qs(urllib.parse.urlsplit(data["url"]).query)["link"][0]
        status, headers, _ = self._request("GET", "/auth/oidc/login?link=" + urllib.parse.quote(link_token), follow=False)
        self.assertEqual(status, 302)
        location = headers.get("Location") or headers.get("location")
        params = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(location).query).items()}
        pending = db.one("SELECT * FROM oidc_pending WHERE state=?", (params["state"],))
        self.assertEqual(pending["mode"], "link")
        self.assertEqual(int(pending["user_id"]), target_id)
        self.assertEqual(self._finish_provider_callback(params, "sub-target"), "/#oidc_linked=1")
        identity = db.one("SELECT * FROM oidc_identities WHERE subject=?", ("sub-target",))
        self.assertEqual(int(identity["user_id"]), target_id)
        # admin unlink removes it again
        status, data = self._json_request("POST", "/api/v1/admin/oidc/unlink",
                                          {"username": "target-user"}, token=admin_token)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["removed"], 1)
        self.assertIsNone(db.one("SELECT * FROM oidc_identities WHERE user_id=?", (target_id,)))
        status, data = self._json_request("POST", "/api/v1/admin/oidc/unlink",
                                          {"username": "ghost"}, token=admin_token)
        self.assertEqual(status, 400)

    def test_migration_from_pre_oidc_database(self):
        """An instance upgraded from 0.18/0.19 keeps its data and gets the new columns/tables."""
        old_db = os.path.join(tempfile.mkdtemp(prefix="mqold-"), "old.db")
        con = sqlite3.connect(old_db)
        con.executescript("""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
                pw_hash TEXT, pw_salt TEXT, matrix_user TEXT UNIQUE, matrix_room TEXT,
                points INTEGER NOT NULL DEFAULT 0, streak INTEGER NOT NULL DEFAULT 0,
                best_streak INTEGER NOT NULL DEFAULT 0, last_streak_day TEXT,
                level_warmup INTEGER NOT NULL DEFAULT 2, level_equation INTEGER NOT NULL DEFAULT 2,
                level_challenge INTEGER NOT NULL DEFAULT 2, next_warmup INTEGER NOT NULL DEFAULT 2,
                next_equation INTEGER NOT NULL DEFAULT 2, next_challenge INTEGER NOT NULL DEFAULT 2,
                notify_hour INTEGER NOT NULL DEFAULT 8, created_at INTEGER NOT NULL
            );
            CREATE TABLE oidc_pending (
                state TEXT PRIMARY KEY, nonce TEXT NOT NULL, verifier TEXT NOT NULL,
                redirect_uri TEXT NOT NULL, created_at INTEGER NOT NULL
            );
            CREATE TABLE oidc_identities (
                issuer TEXT NOT NULL, subject TEXT NOT NULL, user_id INTEGER NOT NULL,
                created_at INTEGER NOT NULL, PRIMARY KEY (issuer, subject)
            );
            INSERT INTO users(username, created_at) VALUES('olduser', 1);
            INSERT INTO oidc_pending VALUES('oldstate', 'n', 'v', 'http://x/auth/oidc/callback', 1);
            INSERT INTO oidc_identities VALUES('https://idp.example', 'oldsub', 1, 1);
        """)
        con.commit()
        con.close()
        original = db.DB_PATH
        try:
            db.DB_PATH = old_db
            if hasattr(db._local, "conn"):
                del db._local.conn
            db.init_db()
            pending_cols = {r["name"] for r in db.connect().execute("PRAGMA table_info(oidc_pending)").fetchall()}
            self.assertTrue({"mode", "user_id"} <= pending_cols, pending_cols)
            ident_cols = {r["name"] for r in db.connect().execute("PRAGMA table_info(oidc_identities)").fetchall()}
            self.assertIn("roles", ident_cols)
            tables = {r["name"] for r in db.connect().execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            self.assertIn("oidc_link_tokens", tables)
            # old rows survive with defaults
            pending = db.one("SELECT * FROM oidc_pending WHERE state='oldstate'")
            self.assertEqual(pending["mode"], "login")
            self.assertIsNone(pending["user_id"])
            ident = db.one("SELECT * FROM oidc_identities WHERE subject='oldsub'")
            self.assertEqual(ident["roles"], "")
            self.assertEqual(int(ident["user_id"]), 1)
            self.assertEqual(db.one("SELECT username FROM users WHERE id=1")["username"], "olduser")
            # a second init (every start) is idempotent
            db.init_db()
            # the migrated instance can link and resolve roles
            oidc.link_identity(oidc.config(), {"sub": "newsub"}, 1)
            self.assertIsNotNone(db.one("SELECT * FROM oidc_identities WHERE subject='newsub'"))
        finally:
            db.DB_PATH = original
            if hasattr(db._local, "conn"):
                del db._local.conn

    def test_admin_page_has_oidc_section(self):
        with open(os.path.join(ROOT, "app", "static", "admin.html"), encoding="utf-8") as fh:
            html = fh.read()
        for marker in ('id="oidcCard"', "loadOidc()", '"/admin/oidc"', '"/admin/oidc/link"',
                       '"/admin/oidc/unlink"', '"/admin/oidc/link-url"', "oidcAdminLink()", "oidcLinkUrl()"):
            self.assertIn(marker, html, marker)

    # ---------------------------------------------------------------- SSO-only (EULERQUEST_LOCAL_LOGIN=0)

    def test_local_login_default_on_and_flag_ignored_without_oidc(self):
        self._register_local("loc-default")
        status, data = self._json_request("GET", "/api/v1/auth/providers")
        self.assertEqual(status, 200)
        self.assertEqual(data["local_login"], {"enabled": True})
        # flag set while OIDC is unconfigured must NOT lock anyone out
        os.environ["EULERQUEST_LOCAL_LOGIN"] = "0"
        for key in ("EULERQUEST_OIDC_ISSUER", "EULERQUEST_OIDC_CLIENT_ID"):
            os.environ.pop(key, None)
        self.assertFalse(oidc.sso_only())
        self.assertTrue(oidc.local_login_allowed("loc-default"))
        self.assertTrue(oidc.local_login_allowed())
        status, data = self._json_request("POST", "/api/v1/login", {"username": "loc-default", "password": "localpw123"})
        self.assertEqual(status, 200, data)
        status, data = self._json_request("GET", "/api/v1/auth/providers")
        self.assertEqual(data["local_login"], {"enabled": True})

    def test_sso_only_blocks_local_login_and_register_keeps_break_glass(self):
        self._register_local("loc-normal")
        self._register_local("loc-boss")
        os.environ["MATHQUEST_ADMIN_USERS"] = "loc-boss"
        os.environ["EULERQUEST_LOCAL_LOGIN"] = "0"
        self.assertTrue(oidc.sso_only())
        status, data = self._json_request("GET", "/api/v1/auth/providers")
        self.assertEqual(status, 200)
        self.assertEqual(data["local_login"], {"enabled": False})
        self.assertTrue(data["oidc"]["enabled"])
        # normal accounts: password login and public registration are refused
        status, data = self._json_request("POST", "/api/v1/login", {"username": "loc-normal", "password": "localpw123"})
        self.assertEqual(status, 403)
        self.assertIn("Single Sign-on", data["error"])
        status, data = self._json_request("POST", "/api/v1/register", {"username": "loc-new", "password": "localpw123"})
        self.assertEqual(status, 403)
        self.assertIsNone(db.one("SELECT id FROM users WHERE username=?", ("loc-new",)))
        # break-glass: usernames from EULERQUEST_ADMIN_USERS still get in with a password
        status, data = self._json_request("POST", "/api/v1/login", {"username": "loc-boss", "password": "localpw123"})
        self.assertEqual(status, 200, data)
        self.assertTrue(data.get("token"))
        status, data = self._json_request("POST", "/api/v1/login", {"username": "loc-boss", "password": "wrong-pw"})
        self.assertEqual(status, 400)  # wrong password still fails the normal way
        self.assertFalse(oidc.local_login_allowed("loc-normal"))
        self.assertTrue(oidc.local_login_allowed("LOC-BOSS"))
        self.assertTrue(oidc.local_login_allowed(" Loc-Boss "))
        self.assertFalse(oidc.local_login_allowed(None))

    def test_sso_only_blocks_password_change_for_users_not_admins(self):
        token, uid = self._register_local("loc-pw")
        self._register_local("loc-adm")
        os.environ["MATHQUEST_ADMIN_USERS"] = "loc-adm"
        os.environ["EULERQUEST_LOCAL_LOGIN"] = "0"
        status, data = self._json_request(
            "POST", "/api/v1/account/password",
            {"current_password": "localpw123", "new_password": "newpw456"}, token=token)
        self.assertEqual(status, 403)
        self.assertIn("Single Sign-on", data["error"]) if "Single Sign-on" in data["error"] else self.assertIn("deaktiviert", data["error"])
        # break-glass admin may still change the password
        status, data = self._json_request("POST", "/api/v1/login", {"username": "loc-adm", "password": "localpw123"})
        self.assertEqual(status, 200, data)
        boss_token = data["token"]
        status, data = self._json_request(
            "POST", "/api/v1/account/password",
            {"current_password": "localpw123", "new_password": "newpw456"}, token=boss_token)
        self.assertEqual(status, 200, data)

    def test_sso_only_provider_login_still_works(self):
        os.environ["EULERQUEST_LOCAL_LOGIN"] = "0"
        token, user, _ = self._login(sub="sub-sso-only", username="ssoonly")
        self.assertEqual(user["username"], "ssoonly")
        status, me = self._json_request("GET", "/api/v1/me", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(me["user"]["username"], "ssoonly")
        # and the local password path is closed for that account
        status, data = self._json_request("POST", "/api/v1/login", {"username": "ssoonly", "password": "whatever"})
        self.assertEqual(status, 403)

    def test_frontend_markers(self):
        with open(os.path.join(ROOT, "app", "static", "index.html"), encoding="utf-8") as fh:
            html = fh.read()
        for marker in ('id="oidcRow"', 'id="oidcBtn"', 'data-i18n="login.oidc"', "oidcLogin()",
                       "consumeOidcFragment", '"/auth/providers"', "history.replaceState",
                       'id="oidcAccountCard"', "oidcLinkStart()", "oidcUnlink()", '"/account/oidc"',
                       "loadOidcAccount", 'id="localAuthRow"', 'id="localAuthOff"', 'data-i18n="login.sso_only"',
                       "applyLoginMode", "LOCAL_LOGIN", 'id="pwChangeBtn"'):
            self.assertIn(marker, html, marker)


if __name__ == "__main__":
    unittest.main()
