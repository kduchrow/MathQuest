"""HTTP server + JSON API + static web UI (stdlib only)."""
import json
import mimetypes
import os
import re
import secrets
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import (admin, auth, blitz, chat, db, duels, engine, formulas, growth, i18n, ledger, matrix_bot, mcp,
               mistakes, oidc, ops, prefs, relay, topics, trophies, wolfram, xp)

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
SERVER_VERSION = "0.23.0"


class _RateLimiter:
    """In-memory sliding-window limiter for the unauthenticated/sensitive routes."""

    def __init__(self):
        self._hits = {}
        self._lock = threading.Lock()

    def allow(self, key, limit, window):
        now = time.time()
        cut = now - window
        with self._lock:
            bucket = [t for t in self._hits.get(key, []) if t > cut]
            self._hits[key] = bucket
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True


_RL = _RateLimiter()


def _client_ip(handler):
    return handler.client_address[0] if handler.client_address else "?"


def _text(value, max_len=200, coerce=True):
    """Coerce a JSON field to a bounded string; scalars may be coerced, other types rejected."""
    if value is None:
        return ""
    if isinstance(value, bool):
        raise ApiError("Feld muss Text sein")
    if isinstance(value, (int, float)):
        if not coerce:
            raise ApiError("Feld muss Text sein")
        value = str(value)
    if not isinstance(value, str):
        raise ApiError("Feld muss Text sein")
    if len(value) > max_len:
        raise ApiError("Feld zu lang")
    return value


def _id(value, name="id"):
    """Scalar id (lesson ids are short strings like l_abcd, seq is numeric)."""
    if isinstance(value, bool) or value is None or not isinstance(value, (str, int)):
        raise ApiError(f"{name} ungültig")
    text = str(value).strip()
    if not text or len(text) > 64:
        raise ApiError(f"{name} ungültig")
    return text


def _int_id(value, name="id"):
    if isinstance(value, bool) or value is None:
        raise ApiError(f"{name} muss eine Zahl sein")
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ApiError(f"{name} muss eine Zahl sein")


class ApiError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


def _bridge_key_ok(handler):
    """Shared secret guard for the cron/webhook bridge endpoints."""
    expected = os.environ.get("MATHQUEST_BRIDGE_KEY", "")
    given = handler.headers.get("X-Bridge-Key", "")
    if not expected or not given or not secrets.compare_digest(given, expected):
        raise ApiError("Bridge-Key fehlt oder falsch", 403)


def _bridge_user():
    """The single chat-facing account the Hermes cron bridge acts as."""
    name = os.environ.get("MATHQUEST_BRIDGE_USER", "player").strip().lower()
    row = db.one("SELECT * FROM users WHERE username=?", (name,))
    if row:
        return row
    uid = auth.register(name, secrets.token_urlsafe(24))
    return db.one("SELECT * FROM users WHERE id=?", (uid,))


def _bearer_token(handler):
    """Credentials come from the Authorization header only.

    A ?token= query fallback used to exist; it leaks session tokens into access
    logs, proxy logs, browser history and Referer headers, so it is gone.
    """
    hdr = handler.headers.get("Authorization", "")
    if hdr.lower().startswith("bearer "):
        return hdr[7:].strip()
    return ""


def _user_from_request(handler):
    user = auth.user_from_credential(_bearer_token(handler))
    if not user:
        raise ApiError("Nicht eingeloggt", 401)
    return user


class Handler(BaseHTTPRequestHandler):
    server_version = "EulerQuest/" + SERVER_VERSION
    # Sockets with a half-sent body (Content-Length larger than what arrives) would
    # otherwise block their worker thread forever. StreamRequestHandler applies this
    # timeout to the connection; BaseHTTPRequestHandler closes it on socket.timeout.
    timeout = 20

    # ---------------------------------------------------------------- helpers
    def log_message(self, fmt, *args):  # noqa: A003
        print("[http]", self.address_string(), fmt % args)

    def _send(self, status, body, content_type="application/json; charset=utf-8", extra_headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("X-Content-Type-Options", "nosniff")
        # SAMEORIGIN so the Home Assistant ingress panel can embed the app in its iframe;
        # cross-origin framing stays blocked (and CSP frame-ancestors enforces the same).
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        if content_type.startswith("text/html"):
            self.send_header("Cache-Control", "no-cache")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; "
            "base-uri 'self'; form-action 'self'",
        )
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location):
        """302 without a body; never cache a redirect (it carries one-time codes)."""
        self._send(302, b"", "text/plain; charset=utf-8", {"Location": location, "Cache-Control": "no-store"})

    def _json_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            raise ApiError("Ungültige Content-Length")
        if length < 0:
            raise ApiError("Ungültige Content-Length")
        if length > 200_000:
            raise ApiError("Payload zu groß", 413)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            raise ApiError("Ungültiges JSON")
        if not isinstance(data, dict):
            raise ApiError("JSON-Objekt erwartet")
        return data

    def _ingress_base(self):
        """Base URL for the document: "/" normally, or the ingress prefix behind Home Assistant."""
        raw = (self.headers.get("X-Ingress-Path") or "").strip()
        if not raw or len(raw) > 200 or not raw.startswith("/"):
            return "/"
        if ".." in raw or "//" in raw or not re.match(r"^/[A-Za-z0-9_\-/]*$", raw):
            return "/"
        return raw.rstrip("/") + "/"

    def _static(self, rel_path):
        rel_path = rel_path.lstrip("/") or "index.html"
        full = os.path.realpath(os.path.join(STATIC_DIR, rel_path))
        if not full.startswith(os.path.realpath(STATIC_DIR)) or not os.path.isfile(full):
            return self._send(404, {"error": "Datei nicht gefunden"})
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        with open(full, "rb") as fh:
            data = fh.read()
        if ctype == "text/html":
            # The web UI uses relative URLs; <base> pins them to "/" or to the ingress prefix.
            base = self._ingress_base()
            data = data.replace(b"<head>", b'<head>\n<base href="' + base.encode("utf-8") + b'">', 1)
        self._send(200, data, ctype + ("; charset=utf-8" if ctype.startswith("text/") or ctype.endswith("javascript") else ""))

    # ---------------------------------------------------------------- verbs
    def do_OPTIONS(self):  # noqa: N802
        self._send(204, b"", "text/plain")

    def do_GET(self):  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        try:
            if path in ("/", "/index.html"):
                return self._static("index.html")
            if path in ("/sw.js", "/manifest.json"):
                fname = "sw.js" if path == "/sw.js" else "manifest.json"
                with open(os.path.join(STATIC_DIR, fname), "rb") as fh:
                    blob = fh.read()
                ctype = "text/javascript" if fname == "sw.js" else "application/manifest+json"
                return self._send(200, blob, ctype, {"Service-Worker-Allowed": "/"})
            if path.startswith("/static/"):
                return self._static(path[len("/static/"):])
            if path == "/api/v1/health":
                return self._send(200, {"ok": True, "version": SERVER_VERSION})
            if path == "/api/v1/auth/providers":
                return self._send(200, {"oidc": oidc.providers(),
                                        "local_login": {"enabled": oidc.local_login_allowed()}})
            if path == "/auth/oidc/login":
                if not oidc.enabled():
                    raise ApiError("OIDC ist nicht konfiguriert", 404)
                if not _RL.allow(f"oidc-login:{_client_ip(self)}", 20, 60):
                    raise ApiError("Zu viele Anmeldeversuche – bitte kurz warten", 429)
                link_token = (query.get("link") or [""])[0]
                link_user_id = None
                if link_token:
                    try:
                        link_user_id = oidc.consume_link_token(link_token)
                    except ValueError as exc:
                        print("[oidc] link token rejected:", str(exc)[:120])
                        return self._redirect("/#oidc_error=link")
                try:
                    target = oidc.begin_login(
                        oidc.redirect_uri_for(self.headers.get("X-Forwarded-Proto"), self.headers.get("Host")),
                        link_user_id=link_user_id,
                    )
                except Exception as exc:  # noqa: BLE001 - details stay in the log, not the browser
                    print("[oidc] login start failed:", str(exc)[:160])
                    return self._redirect("/#oidc_error=provider")
                return self._redirect(target)
            if path == "/auth/oidc/callback":
                if not _RL.allow(f"oidc-callback:{_client_ip(self)}", 30, 60):
                    return self._redirect("/#oidc_error=rate")
                error = (query.get("error") or [""])[0]
                code = (query.get("code") or [""])[0]
                state = (query.get("state") or [""])[0]
                if error or not code or not state:
                    ops.audit("oidc", "oidc.callback", "aborted " + str(error)[:40])
                    return self._redirect("/#oidc_error=denied")
                try:
                    kind, value, user = oidc.complete_callback(code, state)
                except Exception as exc:  # noqa: BLE001 - never expose tokens or claims
                    print("[oidc] callback failed:", str(exc)[:160])
                    ops.audit("oidc", "oidc.callback", "failed")
                    return self._redirect("/#oidc_error=failed")
                if kind == "link":
                    ops.audit(user, "oidc.link", "")
                    return self._redirect("/#oidc_linked=1")
                ops.audit(user, "oidc.login", "")
                return self._redirect("/#oidc_code=" + urllib.parse.quote(value, safe=""))
            if path == "/api/v1/i18n":
                user = auth.user_from_credential(_bearer_token(self))
                saved = prefs.get(user["id"]) if user else {}
                header = self.headers.get("Accept-Language")
                return self._send(200, {
                    "default": i18n.DEFAULT,
                    "default_level": i18n.DEFAULT_LEVEL,
                    "languages": i18n.languages(),
                    "levels": i18n.levels(),
                    "detected": i18n.detect(header),
                    "lang": i18n.resolve(saved.get("language", ""), header),
                    "level": i18n.resolve_level(saved.get("reading_level", ""), saved.get("language", "")),
                })
            if path.startswith("/api/v1/i18n/"):
                code = path[len("/api/v1/i18n/"):]
                if not i18n.is_supported(code):
                    return self._send(404, {"error": "Unknown language"})
                return self._send(200, {
                    "lang": code,
                    "fallback": i18n.fallback_chain(code),
                    "version": SERVER_VERSION,
                    "hash": i18n.pack_hash(code),
                    "strings": i18n.effective(code, "standard"),
                    "simple": i18n.effective(code, "simple"),
                }, extra_headers={"Cache-Control": "public, max-age=300"})
            if path == "/api/v1/node":
                return self._send(200, {
                    "id": db.get_meta("node_id"),
                    "name": db.get_meta("node_name"),
                    "url": db.get_meta("node_url") or "",
                    "version": SERVER_VERSION,
                    "wolfram": wolfram.enabled(),
                    "matrix": matrix_bot.enabled(),
                    "mcp": True,
                    "engine_version": xp.ENGINE_VERSION,
                })
            if path == "/api/v1/federation/export":
                return self._send(200, engine.federation_export())
            if path == "/api/v1/me":
                user = _user_from_request(self)
                return self._send(200, {
                    "user": {"id": user["id"], "username": user["username"], "matrix_user": user["matrix_user"],
                             "is_admin": admin.is_admin(user)},
                    **engine.stats(user["id"]),
                })
            if path == "/api/v1/daily":
                user = _user_from_request(self)
                return self._send(200, engine.daily_state(user["id"]))
            if path == "/api/v1/leaderboard":
                user = _user_from_request(self)
                scope = (query.get("scope") or ["global"])[0]
                if scope not in ("global", "friends", "local"):
                    scope = "global"
                return self._send(200, {
                    "scope": scope,
                    "leaderboard": engine.leaderboard(user["id"], scope=scope),
                    "node": {"id": db.get_meta("node_id"), "name": db.get_meta("node_name")},
                })
            if path == "/api/v1/topics":
                user = _user_from_request(self)
                return self._send(200, {
                    "topics": topics.mastery(user["id"]),
                    "weakest": topics.weakest(user["id"]),
                    "labels": topics.LABELS,
                })
            if path == "/api/v1/mistakes":
                user = _user_from_request(self)
                return self._send(200, {"due": mistakes.due(user["id"]), "count": mistakes.due_count(user["id"])})
            if path == "/api/v1/achievements":
                user = _user_from_request(self)
                return self._send(200, {
                    "achievements": trophies.list_for_user(user["id"]),
                    "catalog": trophies.ACHIEVEMENTS,
                    "accessories": trophies.ACCESSORIES,
                    "accessory": user.get("euler_accessory") or trophies.accessory_for(user["id"]),
                    "unlocked_accessories": trophies.unlocked_accessories(user["id"]),
                })
            if path == "/api/v1/blitz/leaderboard":
                _user_from_request(self)
                return self._send(200, {"leaderboard": blitz.leaderboard()})
            if path == "/api/v1/duels":
                user = _user_from_request(self)
                rows = duels.list_for_user(user["id"])
                return self._send(200, {"week": duels.week_key(), "duels": rows})
            if path == "/api/v1/certificates":
                user = _user_from_request(self)
                return self._send(200, {"certificates": engine.certificates(user["id"])})
            if path == "/api/v1/formulas":
                user = _user_from_request(self)
                return self._send(200, {"formulas": formulas.list_for_user(user["id"])})
            if path == "/api/v1/stats/history":
                user = _user_from_request(self)
                return self._send(200, engine.stats_history(user["id"], (query.get("days") or ["90"])[0]))
            if path == "/api/v1/friends":
                user = _user_from_request(self)
                friends = engine.list_friends()
                if not admin.is_admin(user):
                    # peer URLs and error details are admin-only
                    friends = [{"name": f["name"]} for f in friends]
                return self._send(200, {"friends": friends})
            if path == "/api/v1/account/oidc":
                user = _user_from_request(self)
                return self._send(200, {"oidc": oidc.account_status(user)})
            if path == "/api/v1/keys":
                user = _user_from_request(self)
                return self._send(200, {"keys": auth.list_api_keys(user["id"])})
            if path == "/api/v1/prefs":
                user = _user_from_request(self)
                return self._send(200, {"prefs": prefs.get(user["id"])})
            if path == "/api/v1/relay":
                user = _user_from_request(self)
                return self._send(200, {"relay": relay.status(include_secret=admin.is_admin(user))})
            if path == "/api/v1/relay/directory":
                _user_from_request(self)
                query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("query", [""])[0]
                try:
                    entries = relay.directory(query[:80])
                except Exception as exc:  # noqa: BLE001
                    return self._send(503, {"error": "Relais nicht erreichbar: " + str(exc)[:120], "entries": []})
                return self._send(200, {"entries": entries})
            if path == "/api/v1/growth":
                user = _user_from_request(self)
                return self._send(200, {"growth": growth.state(user["id"])})
            if path == "/api/v1/ledger":
                user = _user_from_request(self)
                return self._send(200, {
                    "node": {"id": db.get_meta("node_id"), "name": db.get_meta("node_name")},
                    "engine_version": xp.ENGINE_VERSION,
                    "receipts": ledger.ledger_public(user["id"]),
                    "attestations": [
                        {**a, "peer_url": relay.mask_url(a.get("peer_url"))}
                        for a in db.query(
                            "SELECT receipt_id, peer_url, verdict, detail, created_at FROM attestations "
                            "WHERE receipt_id IN (SELECT id FROM receipts WHERE user_id=?) ORDER BY id DESC LIMIT 100",
                            (user["id"],),
                        )
                    ],
                    "summary": ledger.summary(user["id"]),
                })
            if path == "/api/v1/verify/attested":
                return self._send(200, {"attested": ledger.attested_public(100)})
            if path == "/api/v1/admin/users":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                return self._send(200, {"users": admin.list_users(),
                                        "admin_users": sorted(set(admin.admin_usernames())
                                                              | set(oidc.role_admin_usernames())),
                                        "oidc_admin_users": oidc.role_admin_usernames()})
            if path == "/api/v1/validators":
                _user_from_request(self)
                return self._send(200, {"validators": engine.validators(), "credit_daily_cap": ledger.CREDIT_DAILY_CAP})
            if path == "/api/v1/checkpoints":
                _user_from_request(self)
                return self._send(200, {"local": ledger.local_checkpoints(), "notarised": ledger.notarised_public()})
            if path == "/api/v1/checkpoints/notarised":
                return self._send(200, {"notarised": ledger.notarised_public()})
            if path == "/api/v1/admin/backups":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                return self._send(200, {"backups": ops.list_backups(), "keep": ops._keep_count()})
            bm = re.match(r"^/api/v1/admin/backups/([A-Za-z0-9._-]+)$", path)
            if bm:
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                name = bm.group(1)
                full = ops.backup_path(name)
                with open(full, "rb") as fh:
                    data = fh.read()
                ops.audit(user, "backup.download", name)
                return self._send(200, data, "application/octet-stream",
                                  {"Content-Disposition": f'attachment; filename="{name}"'})
            if path == "/api/v1/admin/audit":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                return self._send(200, {"audit": ops.audit_list(100)})
            if path == "/api/v1/admin/verify-status":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                return self._send(200, ledger.admin_verify_status())
            if path == "/api/v1/admin/verify-pending":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                res = ledger.admin_verify_pending()
                ops.audit(user, "verify.admin_push", f"reset={res['reset']}")
                return self._send(200, res)
            if path == "/api/v1/admin/federation":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                return self._send(200, {"enabled": not engine.federation_private()})
            if path == "/api/v1/admin/oidc":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                return self._send(200, oidc.admin_status())
            raise ApiError("Endpunkt nicht gefunden", 404)
        except ApiError as exc:
            return self._send(exc.status, {"error": exc.message})
        except ValueError as exc:
            return self._send(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            return self._send(500, {"error": "Interner Serverfehler"})

    def do_POST(self):  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        try:
            body = self._json_body()
            uname = _text(body.get("username"), 64, coerce=False)
            if path == "/api/v1/login" and not _RL.allow(
                f"login:{_client_ip(self)}:{uname.lower()}", 10, 60
            ):
                raise ApiError("Zu viele Login-Versuche – bitte eine Minute warten", 429)
            if path == "/api/v1/register" and not _RL.allow(f"register:{_client_ip(self)}", 40, 60):
                raise ApiError("Zu viele Registrierungen – bitte kurz warten", 429)
            # public / sensitive endpoints: per-IP windows (in-memory)
            public_limits = {
                "/api/v1/verify/receipt": ("verify-receipt", 120),
                "/api/v1/checkpoint": ("checkpoint", 60),
                "/api/v1/bridge/answer": ("bridge-answer", 240),
                "/api/v1/bridge/tasks": ("bridge-tasks", 120),
                "/api/v1/bridge/weekly": ("bridge-weekly", 120),
                "/api/v1/bridge/reminder": ("bridge-reminder", 120),
                "/api/v1/blitz/start": ("blitz-start", 30),
                "/api/v1/practice": ("practice", 60),
                "/api/v1/blitz/answer": ("blitz-answer", 300),
                "/api/v1/chat": ("chat", 240),
                "/api/v1/answer": ("answer", 600),
                "/api/v1/prefs": ("prefs", 240),
                "/api/v1/oidc/exchange": ("oidc-exchange", 30),
                "/mcp": ("mcp", 600),
                "/api/v1/mcp": ("mcp", 600),
            }
            if path in public_limits:
                key, limit = public_limits[path]
                if not _RL.allow(f"{key}:{_client_ip(self)}", limit, 60):
                    raise ApiError("Zu viele Anfragen – bitte kurz warten", 429)
            if path == "/api/v1/register":
                if not oidc.local_login_allowed():
                    raise ApiError("Registrierung ist deaktiviert – bitte über Single Sign-on anmelden", 403)
                uid = auth.register(uname, _text(body.get("password"), 200, coerce=False),
                                    bootstrap=body.get("bootstrap"))
                return self._send(201, {"user_id": uid, "token": auth.issue_token(uid)})
            if path == "/api/v1/login":
                if not oidc.local_login_allowed(uname):
                    raise ApiError("Lokaler Login ist deaktiviert – bitte Single Sign-on nutzen", 403)
                return self._send(200, {"token": auth.login(uname, _text(body.get("password"), 200, coerce=False))})
            if path == "/api/v1/logout":
                auth.revoke_token(_bearer_token(self))
                return self._send(200, {"logged_out": True})
            if path == "/api/v1/oidc/exchange":
                token = oidc.exchange_code(_text(body.get("code"), 200, coerce=False))
                return self._send(200, {"token": token}, extra_headers={"Cache-Control": "no-store"})
            if path == "/api/v1/account/password":
                user = _user_from_request(self)
                if not oidc.local_login_allowed(user["username"]):
                    raise ApiError("Lokaler Login ist deaktiviert – Passwortänderung nicht möglich", 403)
                auth.change_password(
                    user["id"], _text(body.get("current_password"), 200, coerce=False),
                    _text(body.get("new_password"), 200, coerce=False),
                    keep_token=_bearer_token(self),
                )
                ops.audit(user, "account.password", "")
                return self._send(200, {"changed": True})
            if path == "/api/v1/account/oidc/link":
                user = _user_from_request(self)
                if not oidc.enabled():
                    raise ApiError("OIDC ist nicht konfiguriert", 404)
                if not _RL.allow(f"oidc-link:{_client_ip(self)}", 10, 60):
                    raise ApiError("Zu viele Anfragen – bitte kurz warten", 429)
                token = oidc.create_link_token(user["id"])
                ops.audit(user, "oidc.link.start", "")
                return self._send(200, {"url": "auth/oidc/login?link=" + urllib.parse.quote(token, safe="")})
            if path == "/api/v1/account/oidc/unlink":
                user = _user_from_request(self)
                if not oidc.enabled():
                    raise ApiError("OIDC ist nicht konfiguriert", 404)
                removed = oidc.unlink(user["id"])
                ops.audit(user, "oidc.unlink", "removed=%d" % removed)
                return self._send(200, {"linked": False, "removed": removed})
            if path == "/api/v1/practice":
                user = _user_from_request(self)
                return self._send(200, {"practice": engine.practice_new(user["id"])})
            if path == "/api/v1/answer":
                user = _user_from_request(self)
                lesson_id = _id(body.get("lesson_id"), "lesson_id")
                seq = body.get("seq")
                if seq is not None:
                    seq = _int_id(seq, "seq")
                res = engine.submit_answer(user["id"], lesson_id, _text(body.get("answer"), 200), seq)
                return self._send(200, res)
            if path == "/api/v1/mistakes/answer":
                user = _user_from_request(self)
                return self._send(200, mistakes.answer(
                    user["id"], _int_id(body.get("id"), "id"), _text(body.get("answer"), 200)
                ))
            if path == "/api/v1/blitz/start":
                user = _user_from_request(self)
                lvl = body.get("level")
                lvl = int(lvl) if isinstance(lvl, (int, float)) and not isinstance(lvl, bool) else user["level_warmup"]
                return self._send(200, blitz.start(user["id"], lvl))
            if path == "/api/v1/blitz/answer":
                user = _user_from_request(self)
                return self._send(200, blitz.answer(
                    user["id"], _id(body.get("round_id"), "round_id"), _text(body.get("answer"), 200)
                ))
            if path == "/api/v1/duels":
                user = _user_from_request(self)
                row = duels.create(user["id"], _text(body.get("peer_url"), 300), _text(body.get("peer_player"), 80))
                return self._send(201, {"duel": row})
            if path == "/api/v1/duels/respond":
                user = _user_from_request(self)
                row = duels.respond(user["id"], _int_id(body.get("id"), "id"), bool(body.get("accept")))
                return self._send(200, {"duel": row})
            if path == "/api/v1/account/accessory":
                user = _user_from_request(self)
                code = _text(body.get("accessory"), 32) or None
                if code and code not in {a["code"] for a in trophies.ACCESSORIES}:
                    raise ApiError("Unbekanntes Zubehör")
                if code and not trophies.accessory_unlocked(user["id"], code):
                    raise ApiError("Zubehör noch nicht freigeschaltet", 403)
                db.execute("UPDATE users SET euler_accessory=? WHERE id=?", (code, user["id"]))
                return self._send(200, {"accessory": code})
            if path == "/api/v1/feedback":
                user = _user_from_request(self)
                res = engine.set_feedback(
                    user["id"], _id(body.get("lesson_id"), "lesson_id"), _text(body.get("feedback"), 16)
                )
                return self._send(200, res)
            if path == "/api/v1/prefs":
                user = _user_from_request(self)
                return self._send(200, {"prefs": prefs.update(user["id"], body)})
            if path == "/api/v1/relay/discoverable":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Nur Admins", 403)
                value = body.get("discoverable")
                if not isinstance(value, bool):
                    raise ApiError("discoverable muss true oder false sein")
                relay.set_discoverable(value)
                return self._send(200, {"relay": relay.status(include_secret=admin.is_admin(user))})
            if path == "/api/v1/growth/seen":
                user = _user_from_request(self)
                growth.mark_seen(user["id"])
                return self._send(200, {"ok": True, "growth": growth.state(user["id"])})
            if path == "/api/v1/relay/config":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Nur Admins", 403)
                url = body.get("url")
                if not isinstance(url, str):
                    raise ApiError("url muss ein String sein (leer = aus)")
                relay.set_url(url)
                return self._send(200, {"relay": relay.status(include_secret=True)})
            if path == "/api/v1/relay/require-secret":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Nur Admins", 403)
                value = body.get("require")
                if not isinstance(value, bool):
                    raise ApiError("require muss true oder false sein")
                relay.set_require_secret(value)
                return self._send(200, {"relay": relay.status(include_secret=True)})
            if path == "/api/v1/relay/secret":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Nur Admins", 403)
                action = body.get("action")
                if action == "rotate":
                    relay.rotate_secret()
                elif action == "clear":
                    relay.clear_secret()
                else:
                    raise ApiError("action muss rotate oder clear sein")
                return self._send(200, {"relay": relay.status(include_secret=True)})
            if path == "/api/v1/bridge/tasks":
                _bridge_key_ok(self)
                user = _bridge_user()
                state = engine.daily_state(user["id"])
                return self._send(200, {
                    "day": state["day"],
                    "message": chat.daily_message(user),
                    "points": state["points"],
                    "streak": state["streak"],
                    "open": sum(l["total"] - l["done"] for l in state["lessons"]),
                })
            if path == "/api/v1/bridge/answer":
                _bridge_key_ok(self)
                user = _bridge_user()
                res = chat.handle_bridge(user, _text(body.get("text"), 2000))
                s = engine.stats(user["id"])
                return self._send(200, {**res, "points": s["points"], "streak": s["streak"]})
            if path == "/api/v1/chat":
                user = _user_from_request(self)
                return self._send(200, {"reply": chat.handle_chat(user, _text(body.get("text"), 2000))})
            if path in ("/mcp", "/api/v1/mcp"):
                token = _bearer_token(self)
                user = auth.user_from_credential(token)
                if not user:
                    return self._send(
                        401,
                        {"jsonrpc": "2.0", "id": None,
                         "error": {"code": -32001, "message": "API-Key fehlt oder ungültig"}},
                        extra_headers={"WWW-Authenticate": "Bearer"},
                    )
                response = mcp.handle(user, body)
                if response is None:
                    return self._send(202, {"ok": True})
                return self._send(200, response)
            if path == "/api/v1/keys":
                user = _user_from_request(self)
                key, meta = auth.create_api_key(user["id"], body.get("label", ""))
                return self._send(201, {"key": key, "meta": meta, "keys": auth.list_api_keys(user["id"])})
            m = re.match(r"^/api/v1/keys/([A-Za-z0-9_]+)/(revoke|rotate)$", path)
            if m:
                user = _user_from_request(self)
                kid, action = m.groups()
                if action == "revoke":
                    return self._send(200, {"meta": auth.revoke_api_key(user["id"], kid)})
                key, meta = auth.rotate_api_key(user["id"], kid)
                return self._send(200, {"key": key, "meta": meta, "keys": auth.list_api_keys(user["id"])})
            am = re.match(r"^/api/v1/admin/users/([^/]+)/(delete|rename|restore|password)$", path)
            if am:
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                target = urllib.parse.unquote(am.group(1))
                action = am.group(2)
                if action == "delete":
                    return self._send(200, admin.delete_user(target, body.get("confirm"), user))
                if action == "rename":
                    return self._send(200, admin.rename_user(target, body.get("new_username"), user))
                if action == "password":
                    return self._send(200, admin.set_password(target, body.get("password"), user))
                return self._send(200, admin.restore_user(target, user))
            if path == "/api/v1/verify/receipt":
                return self._send(200, ledger.accept_receipt(body))
            if path == "/api/v1/checkpoint":
                return self._send(200, ledger.accept_checkpoint(body))
            if path == "/api/v1/checkpoints":
                _user_from_request(self)
                cp = ledger.maybe_checkpoint(publish=True)
                return self._send(200, {"checkpoint": cp, "local": ledger.local_checkpoints(), "notarised": ledger.notarised_public()})
            if path == "/api/v1/ledger/reverify":
                _user_from_request(self)
                ledger.reverify_all_async()
                return self._send(202, {"started": True})
            if path == "/api/v1/receipts/verify":
                user = _user_from_request(self)
                ledger.verify_pending(user["id"])
                return self._send(200, {"summary": ledger.summary(user["id"]),
                                        "receipts": ledger.ledger_public(user["id"])})
            if path == "/api/v1/friends":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                friends = engine.add_friend(_text(body.get("name"), 80, coerce=False), _text(body.get("url"), 300, coerce=False))
                ops.audit(user, "friends.add", _text(body.get("url"), 300))
                return self._send(201, {"friends": friends})
            if path == "/api/v1/friends/remove":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                friends = engine.remove_friend(_text(body.get("url"), 300))
                ops.audit(user, "friends.remove", _text(body.get("url"), 300))
                return self._send(200, {"friends": friends})
            if path == "/api/v1/admin/backup":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                info = ops.create_backup()
                ops.audit(user, "backup.create", info["name"])
                return self._send(200, {"backup": info, "backups": ops.list_backups()})
            if path == "/api/v1/admin/oidc/link":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                res = oidc.admin_link(_text(body.get("username"), 64, coerce=False),
                                      _text(body.get("subject"), 200, coerce=False))
                ops.audit(user, "admin.oidc.link", res["username"])
                return self._send(200, res)
            if path == "/api/v1/admin/oidc/unlink":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                if not oidc.enabled():
                    raise ApiError("OIDC ist nicht konfiguriert", 404)
                name = _text(body.get("username"), 64, coerce=False).strip().lower()
                target = db.one("SELECT * FROM users WHERE username=? AND deleted_at IS NULL", (name,))
                if not target:
                    raise ValueError("Benutzer nicht gefunden")
                removed = oidc.unlink(target["id"])
                ops.audit(user, "admin.oidc.unlink", "%s removed=%d" % (target["username"], removed))
                return self._send(200, {"username": target["username"], "removed": removed})
            if path == "/api/v1/admin/oidc/link-url":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                if not oidc.enabled():
                    raise ApiError("OIDC ist nicht konfiguriert", 404)
                name = _text(body.get("username"), 64, coerce=False).strip().lower()
                target = db.one("SELECT * FROM users WHERE username=? AND deleted_at IS NULL", (name,))
                if not target:
                    raise ValueError("Benutzer nicht gefunden")
                token = oidc.create_link_token(target["id"])
                ops.audit(user, "admin.oidc.link_url", target["username"])
                return self._send(200, {"username": target["username"],
                                        "url": "auth/oidc/login?link=" + urllib.parse.quote(token, safe="")})
            if path == "/api/v1/admin/federation":
                user = _user_from_request(self)
                if not admin.is_admin(user):
                    raise ApiError("Admin-Rechte erforderlich", 403)
                enabled = bool(body.get("enabled"))
                db.set_meta("federation_enabled", "1" if enabled else "0")
                ops.audit(user, "federation.enabled" if enabled else "federation.disabled", "")
                return self._send(200, {"enabled": enabled})
            if path == "/api/v1/bridge/weekly":
                _bridge_key_ok(self)
                user = _bridge_user()
                return self._send(200, {"message": chat.weekly_message(user)})
            if path == "/api/v1/bridge/reminder":
                _bridge_key_ok(self)
                user = _bridge_user()
                text = engine.evening_reminder(user)
                return self._send(200, {"message": text or "", "needed": bool(text)})
            if path == "/api/v1/admin/announce":
                key = self.headers.get("X-Admin-Key", "")
                expected = os.environ.get("MATHQUEST_ADMIN_KEY", "")
                if not expected or key != expected:
                    raise ApiError("Admin-Key fehlt oder falsch", 403)
                sent = 0
                for user in db.query("SELECT * FROM users WHERE matrix_room IS NOT NULL"):
                    try:
                        if matrix_bot.announce_to_user(user, chat.daily_message(user)):
                            sent += 1
                    except Exception as exc:  # noqa: BLE001
                        print("[announce] error:", exc)
                return self._send(200, {"announced": sent})
            raise ApiError("Endpunkt nicht gefunden", 404)
        except ApiError as exc:
            return self._send(exc.status, {"error": exc.message})
        except ValueError as exc:
            return self._send(400, {"error": str(exc)})
        except Exception:  # noqa: BLE001 - never leak internals to clients
            traceback.print_exc()
            return self._send(500, {"error": "Interner Serverfehler"})


def serve(port=None):
    port = int(port or os.environ.get("MATHQUEST_PORT", "8488"))
    db.init_db()
    ops.start_auto_backup()
    ledger.start_retry_loop()
    httpd = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"EulerQuest {SERVER_VERSION} läuft auf http://0.0.0.0:{port}")
    httpd.serve_forever()
