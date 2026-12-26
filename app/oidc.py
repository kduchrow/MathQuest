"""OpenID Connect login (Authorization Code + PKCE, stdlib only).

Lets users sign in with an existing OpenID Provider (e.g. Zitadel) instead
of a local password. The flow is deliberately small and self-contained:

    GET  /auth/oidc/login      -> 302 to the provider (state + nonce + PKCE S256)
    GET  /auth/oidc/callback   -> exchange code, verify id_token, 302 to
                                  /#oidc_code=<one-time code>  (never the token)
    POST /api/v1/oidc/exchange -> one-time code -> local session token

Existing local accounts can be linked to a provider identity from the account
page: POST /api/v1/account/oidc/link hands out a short-lived link token, the
browser starts GET /auth/oidc/login?link=<token>, and the callback stores
(issuer, subject) -> user_id in ``oidc_identities`` (302 /#oidc_linked=1)
instead of issuing a session. POST /api/v1/account/oidc/unlink removes it.

Configuration (OIDC stays off unless ISSUER and CLIENT_ID are set):

    EULERQUEST_OIDC_ISSUER            issuer URL, e.g. https://auth.example.org
    EULERQUEST_OIDC_CLIENT_ID         OIDC client id
    EULERQUEST_OIDC_CLIENT_SECRET     optional; when set the client authenticates
                                      with client_secret_basic, otherwise it is a
                                      public client (token auth method "none")
    EULERQUEST_OIDC_SCOPES            default "openid profile email"
    EULERQUEST_OIDC_LABEL             optional button label override
    EULERQUEST_OIDC_REDIRECT_URI      optional fixed callback URL; default is
                                      <scheme>://<Host>/auth/oidc/callback
    EULERQUEST_OIDC_AUTO_PROVISION    "0" = only existing linked accounts may sign in
    EULERQUEST_OIDC_ADMIN_ROLE        comma separated provider role keys that grant
                                      EulerQuest admin (e.g. "eulerquest_admin"); the
                                      role scope is requested and the claim is stored
                                      on the identity at every login
    EULERQUEST_LOCAL_LOGIN            "0" = SSO-only: local username/password login and
                                      public registration are refused while OIDC is
                                      configured (usernames in EULERQUEST_ADMIN_USERS
                                      keep password access as break-glass)

Security rules:

  * ID tokens must be RS256; alg "none", HS*/ES* and anything else are rejected
    before a key is looked up. Signatures are checked with RSASSA-PKCS1-v1_5
    (pure Python big-int maths — no extra dependency in the image).
  * iss, aud, exp, iat and nonce are verified (30 s leeway).
  * An unknown kid triggers a JWKS refresh (max. once per minute), then the token
    is rejected unless the refreshed key set contains it.
  * state/nonce/PKCE verifier are single use and expire after 10 minutes; the
    hand-off code expires after 60 seconds and is consumed on first exchange.
  * Nothing from tokens or claims is logged — only success/failure events.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import auth, db

PENDING_TTL = 600
CODE_TTL = 60
LINK_TTL = 120
LEEWAY = 30
DISCOVERY_TTL = 86400
JWKS_TTL = 86400
JWKS_MIN_REFRESH = 60
DEFAULT_SCOPES = "openid profile email"
ROLE_SCOPE = "urn:zitadel:iam:org:project:roles"
ROLE_CLAIM = "urn:zitadel:iam:org:project:roles"
HTTP_TIMEOUT = 10
MAX_BODY = 1_000_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS oidc_pending (
    state TEXT PRIMARY KEY,
    nonce TEXT NOT NULL,
    verifier TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    mode TEXT NOT NULL DEFAULT 'login',
    user_id INTEGER
);
CREATE TABLE IF NOT EXISTS oidc_link_tokens (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oidc_identities (
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    roles TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (issuer, subject)
);
CREATE TABLE IF NOT EXISTS oidc_codes (
    code TEXT PRIMARY KEY,
    token TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
"""

# RSASSA-PKCS1-v1_5 DigestInfo prefix for SHA-256 (RFC 8017, section 9.2)
_DIGEST_INFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")
_refresh_lock = threading.Lock()
_refresh_attempts = {}
_HOST_RE = re.compile(r"^[A-Za-z0-9.\-]+(:\d{1,5})?$")
_USER_CLEAN_RE = re.compile(r"[^a-z0-9_-]+")
_SUBJECT_RE = re.compile(r"^[A-Za-z0-9._:@\-]{1,200}$")


def ensure_schema():
    conn = db.connect()
    conn.executescript(SCHEMA)
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(oidc_pending)").fetchall()}
    if "mode" not in cols:
        conn.execute("ALTER TABLE oidc_pending ADD COLUMN mode TEXT NOT NULL DEFAULT 'login'")
    if "user_id" not in cols:
        conn.execute("ALTER TABLE oidc_pending ADD COLUMN user_id INTEGER")
    icols = {row["name"] for row in conn.execute("PRAGMA table_info(oidc_identities)").fetchall()}
    if "roles" not in icols:
        conn.execute("ALTER TABLE oidc_identities ADD COLUMN roles TEXT NOT NULL DEFAULT ''")
    conn.commit()


# ---------------------------------------------------------------- configuration

def config():
    """Return the effective OIDC config, or None when the feature is off."""
    issuer = (os.environ.get("EULERQUEST_OIDC_ISSUER") or "").strip().rstrip("/")
    client_id = (os.environ.get("EULERQUEST_OIDC_CLIENT_ID") or "").strip()
    if not issuer or not client_id:
        return None
    if not issuer.startswith(("https://", "http://")):
        return None
    auto = (os.environ.get("EULERQUEST_OIDC_AUTO_PROVISION") or "1").strip().lower()
    admin_roles = sorted({
        role.strip() for role in (os.environ.get("EULERQUEST_OIDC_ADMIN_ROLE") or "").split(",")
        if role.strip()
    })
    scopes = (os.environ.get("EULERQUEST_OIDC_SCOPES") or DEFAULT_SCOPES).strip()
    if admin_roles and ROLE_SCOPE not in scopes.split():
        scopes = (scopes + " " + ROLE_SCOPE).strip()
    return {
        "issuer": issuer,
        "client_id": client_id,
        "client_secret": (os.environ.get("EULERQUEST_OIDC_CLIENT_SECRET") or "").strip(),
        "scopes": scopes,
        "label": (os.environ.get("EULERQUEST_OIDC_LABEL") or "").strip()[:60],
        "redirect_uri": (os.environ.get("EULERQUEST_OIDC_REDIRECT_URI") or "").strip(),
        "auto_provision": auto not in ("0", "false", "no", "off"),
        "admin_roles": admin_roles,
    }


def enabled():
    return config() is not None


def providers():
    """Public metadata for the login screen (no secrets, no endpoints)."""
    cfg = config()
    if not cfg:
        return {"enabled": False, "label": ""}
    return {"enabled": True, "label": cfg["label"]}


def local_login_setting():
    """The raw operator switch: True unless EULERQUEST_LOCAL_LOGIN is off."""
    raw = (os.environ.get("EULERQUEST_LOCAL_LOGIN") or "1").strip().lower()
    return raw not in ("0", "false", "no", "off")


def sso_only():
    """SSO-only mode: local login is switched off AND a provider is configured.

    Without OIDC the flag is ignored — nobody could sign in otherwise.
    """
    return (not local_login_setting()) and enabled()


def local_login_allowed(username=None):
    """Whether password login / registration / password change is permitted.

    In SSO-only mode only usernames from EULERQUEST_ADMIN_USERS may still use a
    local password (break-glass if the provider is down).
    """
    if not sso_only():
        return True
    if username is not None:
        name = str(username).strip().lower()
        if name and name in auth.reserved_admin_names():
            return True
    return False


def redirect_uri_for(proto_header, host_header):
    """Callback URL for this request: fixed env value or derived from Host."""
    cfg = config()
    if cfg and cfg["redirect_uri"]:
        return cfg["redirect_uri"]
    host = (host_header or "").strip()
    if not host or len(host) > 120 or not _HOST_RE.match(host):
        raise ValueError("Host-Header ungültig")
    proto = "https" if (proto_header or "").strip().lower() == "https" else "http"
    return f"{proto}://{host}/auth/oidc/callback"


# ---------------------------------------------------------------- provider metadata

def _cache_item(key, issuer, ttl):
    """Return (doc, cached_at) or (None, 0) for a fresh cache entry."""
    raw = db.get_meta(key)
    if not raw:
        return None, 0
    try:
        item = json.loads(raw)
    except ValueError:
        return None, 0
    if not isinstance(item, dict) or item.get("issuer") != issuer:
        return None, 0
    at = int(item.get("at") or 0)
    if at < db.now() - ttl:
        return None, 0
    return item.get("doc"), at


def _cache_read(key, issuer, ttl):
    return _cache_item(key, issuer, ttl)[0]


def _cache_write(key, issuer, doc):
    try:
        db.set_meta(key, json.dumps({"issuer": issuer, "at": db.now(), "doc": doc}))
    except Exception:  # noqa: BLE001 - a cache write must not break login
        pass


def _http_json(url, data=None, headers=None):
    req = urllib.request.Request(
        url, data=data, headers=headers or {}, method="POST" if data is not None else "GET"
    )
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            raw = resp.read(MAX_BODY + 1)
    except Exception as exc:  # noqa: BLE001 - urllib raises many error types
        raise ValueError("OIDC-Provider nicht erreichbar") from exc
    if len(raw) > MAX_BODY:
        raise ValueError("OIDC-Antwort zu groß")
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise ValueError("OIDC-Antwort unlesbar") from exc


def _hash_key(prefix, issuer):
    return prefix + hashlib.sha256(issuer.encode("utf-8")).hexdigest()[:16]


def _discovery(cfg, refresh=False):
    key = _hash_key("oidc_discovery:", cfg["issuer"])
    doc = None if refresh else _cache_read(key, cfg["issuer"], DISCOVERY_TTL)
    if doc is None:
        doc = _http_json(cfg["issuer"] + "/.well-known/openid-configuration")
        if not isinstance(doc, dict):
            raise ValueError("OIDC-Discovery ungültig")
        if str(doc.get("issuer") or "").rstrip("/") != cfg["issuer"]:
            raise ValueError("OIDC-Discovery: issuer stimmt nicht")
        for field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            value = doc.get(field)
            if not isinstance(value, str) or not value.startswith(("https://", "http://")):
                raise ValueError("OIDC-Discovery: %s fehlt" % field)
        methods = doc.get("code_challenge_methods_supported") or []
        if "S256" not in methods:
            raise ValueError("OIDC-Provider unterstützt kein PKCE S256")
        _cache_write(key, cfg["issuer"], doc)
    return doc


def _fetch_jwks(doc):
    jwks = _http_json(doc["jwks_uri"])
    if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
        raise ValueError("OIDC-JWKS ungültig")
    return jwks


def _jwks(cfg):
    """JWKS from the meta cache, fetched once when empty."""
    doc = _discovery(cfg)
    key = _hash_key("oidc_jwks:", cfg["issuer"])
    jwks = _cache_read(key, cfg["issuer"], JWKS_TTL)
    if jwks is None:
        jwks = _fetch_jwks(doc)
        _cache_write(key, cfg["issuer"], jwks)
    return jwks


def _refresh_jwks(cfg):
    """Unknown-kid refresh, at most once per JWKS_MIN_REFRESH window (also across threads)."""
    doc = _discovery(cfg)
    url = doc["jwks_uri"]
    with _refresh_lock:
        now = db.now()
        if now - _refresh_attempts.get(url, 0) < JWKS_MIN_REFRESH:
            return _jwks(cfg)
        _refresh_attempts[url] = now
        jwks = _fetch_jwks(doc)
    _cache_write(_hash_key("oidc_jwks:", cfg["issuer"]), cfg["issuer"], jwks)
    return jwks


def _userinfo(doc, access_token, expected_sub):
    """Fetch userinfo for claims the ID token does not carry (e.g. preferred_username).

    Returns {} when the provider has no userinfo endpoint or the request fails; a response
    for a different subject is a hard error (OIDC Core 5.3.4).
    """
    url = doc.get("userinfo_endpoint") if isinstance(doc, dict) else None
    if not access_token or not isinstance(url, str) or not url.startswith(("https://", "http://")):
        return {}
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + access_token,
                                               "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            raw = resp.read(MAX_BODY + 1)
    except Exception:  # noqa: BLE001 - userinfo is optional, login still works without it
        return {}
    if len(raw) > MAX_BODY:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    if str(data.get("sub") or "") != str(expected_sub):
        raise ValueError("OIDC-Userinfo gehört zu einer anderen sub")
    return data


def _select_key(jwks, kid):
    keys = []
    for key in (jwks or {}).get("keys", []):
        if not isinstance(key, dict) or key.get("kty") != "RSA":
            continue
        if key.get("use") not in (None, "sig") or key.get("alg") not in (None, "RS256"):
            continue
        keys.append(key)
    if kid:
        keys = [k for k in keys if k.get("kid") == kid]
        return keys[0] if len(keys) == 1 else None
    return keys[0] if len(keys) == 1 else None


# ---------------------------------------------------------------- JOSE helpers

def _b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(text):
    if not isinstance(text, str) or re.search(r"[^A-Za-z0-9_\-=]", text):
        raise ValueError("Base64url erwartet")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _rs256_verify(signing_input, sig_b64, jwk):
    """Verify RSASSA-PKCS1-v1_5 / SHA-256 with plain integer maths."""
    try:
        n = int.from_bytes(_b64u_dec(jwk.get("n")), "big")
        e = int.from_bytes(_b64u_dec(jwk.get("e")), "big")
        sig = int.from_bytes(_b64u_dec(sig_b64), "big")
    except (ValueError, TypeError, AttributeError):
        return False
    if n.bit_length() < 2048 or e < 3 or e.bit_length() > 32:
        return False
    if sig <= 0 or sig >= n:
        return False
    size = (n.bit_length() + 7) // 8
    em = pow(sig, e, n).to_bytes(size, "big")
    digest = hashlib.sha256(signing_input.encode("ascii")).digest()
    pad = size - 3 - len(_DIGEST_INFO_SHA256) - len(digest)
    if pad < 8:
        return False
    return em == b"\x00\x01" + b"\xff" * pad + b"\x00" + _DIGEST_INFO_SHA256 + digest


def _aud_list(value):
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    if isinstance(value, str):
        return [value]
    return []


def verify_id_token(token, cfg, nonce=None, now=None):
    """Verify an ID token and return its claims; raises ValueError otherwise."""
    if not isinstance(token, str) or token.count(".") != 2:
        raise ValueError("OIDC id_token ungültig")
    header_b64, payload_b64, sig_b64 = token.split(".")
    try:
        header = json.loads(_b64u_dec(header_b64))
        claims = json.loads(_b64u_dec(payload_b64))
    except (ValueError, UnicodeDecodeError):
        raise ValueError("OIDC id_token unlesbar")
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("OIDC id_token ungültig")
    if header.get("alg") != "RS256":
        raise ValueError("OIDC id_token: nur RS256 erlaubt")
    kid = header.get("kid") if isinstance(header.get("kid"), str) else None
    key = _select_key(_jwks(cfg), kid)
    if key is None:
        key = _select_key(_refresh_jwks(cfg), kid)
    if key is None:
        raise ValueError("OIDC signierender Schlüssel unbekannt")
    if not _rs256_verify(header_b64 + "." + payload_b64, sig_b64, key):
        raise ValueError("OIDC id_token Signatur ungültig")
    now = int(now if now is not None else time.time())
    if str(claims.get("iss") or "").rstrip("/") != cfg["issuer"]:
        raise ValueError("OIDC id_token: falscher issuer")
    if cfg["client_id"] not in _aud_list(claims.get("aud")):
        raise ValueError("OIDC id_token: falsche audience")
    try:
        exp = int(claims.get("exp"))
        iat = int(claims.get("iat"))
    except (TypeError, ValueError):
        raise ValueError("OIDC id_token: exp/iat fehlt")
    if exp < now - LEEWAY:
        raise ValueError("OIDC id_token abgelaufen")
    if iat > now + LEEWAY:
        raise ValueError("OIDC id_token: iat in der Zukunft")
    if nonce is not None and not secrets.compare_digest(str(claims.get("nonce") or ""), str(nonce)):
        raise ValueError("OIDC id_token: nonce stimmt nicht")
    return claims


# ---------------------------------------------------------------- login flow

def begin_login(redirect_uri, link_user_id=None):
    """Create state/nonce/PKCE verifier and return the provider authorize URL.

    ``link_user_id`` marks the request as an account link for an already signed-in
    user (the callback then binds the identity instead of issuing a session).
    """
    cfg = config()
    if not cfg:
        raise ValueError("OIDC ist nicht konfiguriert")
    doc = _discovery(cfg)
    now = db.now()
    db.execute("DELETE FROM oidc_pending WHERE created_at < ?", (now - PENDING_TTL,))
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(48)
    mode = "link" if link_user_id else "login"
    db.execute(
        "INSERT INTO oidc_pending(state, nonce, verifier, redirect_uri, created_at, mode, user_id) "
        "VALUES(?,?,?,?,?,?,?)",
        (state, nonce, verifier, redirect_uri, now, mode, link_user_id),
    )
    challenge = _b64u(hashlib.sha256(verifier.encode("ascii")).digest())
    params = {
        "response_type": "code",
        "client_id": cfg["client_id"],
        "redirect_uri": redirect_uri,
        "scope": cfg["scopes"],
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    sep = "&" if "?" in doc["authorization_endpoint"] else "?"
    return doc["authorization_endpoint"] + sep + urllib.parse.urlencode(params)


def _token_request(cfg, doc, form):
    body = dict(form)
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
    if cfg["client_secret"]:
        credentials = (cfg["client_id"] + ":" + cfg["client_secret"]).encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(credentials).decode("ascii")
    else:
        body["client_id"] = cfg["client_id"]
    return _http_json(doc["token_endpoint"], data=urllib.parse.urlencode(body).encode("ascii"), headers=headers)


def _new_username(claims):
    raw = claims.get("preferred_username") or claims.get("email") or "spieler"
    base = _USER_CLEAN_RE.sub("-", str(raw).split("@")[0].lower()).strip("-_")
    if len(base) < 2:
        base = (base + "spieler")[:8]
    base = base[:20]
    reserved = auth.reserved_admin_names()
    name, i = base, 2
    while name in reserved or db.one("SELECT id FROM users WHERE username=?", (name,)):
        suffix = str(i)
        name = base[: 24 - len(suffix)] + suffix
        i += 1
    return name


def create_link_token(user_id):
    """Hand out a short-lived token that starts an account link for this user."""
    now = db.now()
    db.execute("DELETE FROM oidc_link_tokens WHERE created_at < ?", (now - LINK_TTL,))
    token = secrets.token_urlsafe(24)
    db.execute("INSERT INTO oidc_link_tokens(token, user_id, created_at) VALUES(?,?,?)",
               (token, user_id, now))
    return token


def consume_link_token(token):
    """Single-use: returns the user_id the link token was issued for."""
    if not isinstance(token, str) or not token or len(token) > 200:
        raise ValueError("Link-Token fehlt")
    row = db.one("SELECT * FROM oidc_link_tokens WHERE token=?", (token,))
    if not row:
        raise ValueError("Link-Token ungültig")
    cur = db.execute("DELETE FROM oidc_link_tokens WHERE token=?", (token,))
    if cur.rowcount != 1:
        raise ValueError("Link-Token ungültig")
    if int(row["created_at"]) < db.now() - LINK_TTL:
        raise ValueError("Link-Token abgelaufen")
    return int(row["user_id"])


def account_status(user):
    """What the account page needs to show the SSO card."""
    cfg = config()
    if not cfg or not user:
        return {"enabled": bool(cfg), "linked": False, "label": (cfg or {}).get("label", "")}
    linked = bool(db.one("SELECT 1 AS x FROM oidc_identities WHERE issuer=? AND user_id=?",
                         (cfg["issuer"], user["id"])))
    return {"enabled": True, "linked": linked, "label": cfg["label"]}


def _roles_from_claims(claims):
    """Provider role keys from the ID token's project-roles claim (Zitadel: role -> org map)."""
    raw = (claims or {}).get(ROLE_CLAIM)
    roles = set()
    if isinstance(raw, dict):
        roles.update(str(key) for key in raw.keys())
    elif isinstance(raw, list):
        roles.update(str(item) for item in raw if isinstance(item, (str, int)))
    return {role.strip() for role in roles if role.strip()}


def _store_roles(issuer, subject, roles):
    try:
        db.execute(
            "UPDATE oidc_identities SET roles=? WHERE issuer=? AND subject=?",
            (",".join(sorted(roles)), issuer, str(subject)),
        )
    except Exception:  # noqa: BLE001 - role bookkeeping must not break a login
        pass


def role_admin(user_id, cfg=None):
    """True when the user's stored provider roles include a configured admin role."""
    cfg = cfg or config()
    if not cfg or not cfg.get("admin_roles") or not user_id:
        return False
    row = db.one("SELECT roles FROM oidc_identities WHERE issuer=? AND user_id=?",
                 (cfg["issuer"], user_id))
    if not row:
        return False
    have = {role.strip() for role in (row.get("roles") or "").split(",") if role.strip()}
    return bool(have & set(cfg["admin_roles"]))


def role_admin_usernames():
    """Usernames that are admin through a provider role (for the admin user list)."""
    cfg = config()
    if not cfg or not cfg.get("admin_roles"):
        return []
    wanted = set(cfg["admin_roles"])
    out = []
    rows = db.query(
        "SELECT u.username, i.roles FROM oidc_identities i JOIN users u ON u.id=i.user_id "
        "WHERE i.issuer=? AND u.deleted_at IS NULL",
        (cfg["issuer"],),
    )
    for row in rows:
        have = {role.strip() for role in (row.get("roles") or "").split(",") if role.strip()}
        if have & wanted:
            out.append(row["username"])
    return sorted(out)


def link_identity(cfg, claims, user_id):
    """Bind the verified subject to an existing local account (explicit link flow)."""
    subject = str(claims.get("sub") or "").strip()
    if not subject:
        raise ValueError("OIDC id_token ohne sub")
    user = db.one("SELECT id FROM users WHERE id=? AND deleted_at IS NULL", (user_id,))
    if not user:
        raise ValueError("Konto nicht gefunden")
    existing = db.one("SELECT * FROM oidc_identities WHERE issuer=? AND subject=?",
                      (cfg["issuer"], subject))
    if existing:
        if int(existing["user_id"]) == int(user_id):
            return  # already linked to this account: idempotent
        raise ValueError("Diese SSO-Identität gehört bereits zu einem anderen Konto")
    other = db.one("SELECT * FROM oidc_identities WHERE issuer=? AND user_id=?",
                   (cfg["issuer"], user_id))
    if other:
        raise ValueError("Dieses Konto ist bereits mit einer anderen SSO-Identität verknüpft")
    db.execute(
        "INSERT INTO oidc_identities(issuer, subject, user_id, created_at, roles) VALUES(?,?,?,?,?)",
        (cfg["issuer"], subject, user_id, db.now(), ",".join(sorted(_roles_from_claims(claims)))),
    )


def unlink(user_id):
    """Remove all provider links of this account (password login keeps working)."""
    if not config():
        raise ValueError("OIDC ist nicht konfiguriert")
    cur = db.execute("DELETE FROM oidc_identities WHERE issuer=? AND user_id=?",
                     (config()["issuer"], user_id))
    return int(cur.rowcount or 0)


def admin_status():
    """OIDC summary for the admin page (never includes secrets)."""
    cfg = config()
    if not cfg:
        return {"enabled": False, "issuer": "", "label": "", "admin_roles": [], "identities": []}
    rows = db.query(
        "SELECT i.subject, i.user_id, i.roles, i.created_at, u.username FROM oidc_identities i "
        "JOIN users u ON u.id=i.user_id WHERE i.issuer=? ORDER BY u.username",
        (cfg["issuer"],),
    )
    identities = [{
        "username": row["username"],
        "user_id": row["user_id"],
        "subject": row["subject"],
        "roles": [role for role in (row["roles"] or "").split(",") if role],
        "created_at": row["created_at"],
    } for row in rows]
    return {"enabled": True, "issuer": cfg["issuer"], "label": cfg["label"],
            "admin_roles": cfg["admin_roles"], "identities": identities}


def admin_link(username, subject):
    """Admin-side mapping: bind a provider subject to an existing local account.

    Migration path for instances that already have accounts: the admin copies the
    provider's user id (e.g. Zitadel user id) and maps it to the local username.
    """
    cfg = config()
    if not cfg:
        raise ValueError("OIDC ist nicht konfiguriert")
    subject = (subject or "").strip() if isinstance(subject, str) else ""
    if not subject or not _SUBJECT_RE.match(subject):
        raise ValueError("Provider-Subject ungültig (1–200 Zeichen, Buchstaben/Ziffern/._:@-)")
    name = (username or "").strip().lower() if isinstance(username, str) else ""
    user = db.one("SELECT * FROM users WHERE username=? AND deleted_at IS NULL", (name,))
    if not user:
        raise ValueError("Benutzer nicht gefunden")
    link_identity(cfg, {"sub": subject}, user["id"])
    return {"username": user["username"], "user_id": user["id"], "subject": subject}


def resolve_user(cfg, claims, access_token=None):
    """Map an ID-token subject to a local user; provision one if allowed."""
    subject = str(claims.get("sub") or "").strip()
    if not subject:
        raise ValueError("OIDC id_token ohne sub")
    row = db.one(
        "SELECT u.* FROM oidc_identities i JOIN users u ON u.id=i.user_id "
        "WHERE i.issuer=? AND i.subject=?",
        (cfg["issuer"], subject),
    )
    if row:
        if row.get("deleted_at"):
            raise ValueError("Konto ist deaktiviert")
        return row
    if not cfg["auto_provision"]:
        raise ValueError("Für diese Anmeldung gibt es kein lokales Konto")
    if access_token and not claims.get("preferred_username") and not claims.get("email"):
        # Some providers (e.g. Zitadel by default) keep profile claims out of the ID
        # token and serve them from the userinfo endpoint instead.
        extra = _userinfo(_discovery(cfg), access_token, subject)
        if extra:
            claims = dict(claims)
            for key in ("preferred_username", "email"):
                if extra.get(key) and not claims.get(key):
                    claims[key] = extra[key]
    username = _new_username(claims)
    now = db.now()
    try:
        cur = db.execute("INSERT INTO users(username, created_at) VALUES(?,?)", (username, now))
        user_id = cur.lastrowid
    except Exception:  # noqa: BLE001 - concurrent provision for the same subject
        user = db.one("SELECT * FROM users WHERE username=?", (username,))
        if not user:
            raise
        user_id = user["id"]
    try:
        db.execute(
            "INSERT OR IGNORE INTO oidc_identities(issuer, subject, user_id, created_at) VALUES(?,?,?,?)",
            (cfg["issuer"], subject, user_id, now),
        )
    except Exception:  # noqa: BLE001
        pass
    linked = db.one(
        "SELECT u.* FROM oidc_identities i JOIN users u ON u.id=i.user_id WHERE i.issuer=? AND i.subject=?",
        (cfg["issuer"], subject),
    )
    return linked or db.one("SELECT * FROM users WHERE id=?", (user_id,))


def complete_callback(code, state):
    """Exchange the authorization code.

    Returns ("login", one_time_code, user) or ("link", None, user).
    """
    cfg = config()
    if not cfg:
        raise ValueError("OIDC ist nicht konfiguriert")
    if not code or not state:
        raise ValueError("OIDC-Callback unvollständig")
    row = db.one("SELECT * FROM oidc_pending WHERE state=?", (state,))
    if not row:
        raise ValueError("OIDC-state ungültig oder abgelaufen")
    cur = db.execute("DELETE FROM oidc_pending WHERE state=?", (state,))
    if cur.rowcount != 1:
        raise ValueError("OIDC-state ungültig oder abgelaufen")
    if int(row["created_at"]) < db.now() - PENDING_TTL:
        raise ValueError("OIDC-state ungültig oder abgelaufen")
    doc = _discovery(cfg)
    tokens = _token_request(cfg, doc, {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": row["redirect_uri"],
        "code_verifier": row["verifier"],
    })
    if not isinstance(tokens, dict) or not tokens.get("id_token"):
        raise ValueError("OIDC-Token-Antwort ohne id_token")
    claims = verify_id_token(tokens["id_token"], cfg, nonce=row["nonce"])
    if tokens.get("access_token") and not isinstance(tokens["access_token"], str):
        raise ValueError("OIDC-Token-Antwort ungültig")
    if row.get("mode") == "link":
        link_identity(cfg, claims, int(row["user_id"]))
        _store_roles(cfg["issuer"], claims.get("sub"), _roles_from_claims(claims))
        linked = db.one("SELECT * FROM users WHERE id=?", (int(row["user_id"]),))
        return "link", None, linked
    user = resolve_user(cfg, claims, tokens.get("access_token") if isinstance(tokens.get("access_token"), str) else None)
    _store_roles(cfg["issuer"], claims.get("sub"), _roles_from_claims(claims))
    token = auth.issue_token(user["id"])
    one_time = secrets.token_urlsafe(24)
    now = db.now()
    db.execute("DELETE FROM oidc_codes WHERE created_at < ?", (now - CODE_TTL,))
    db.execute("INSERT INTO oidc_codes(code, token, created_at) VALUES(?,?,?)", (one_time, token, now))
    return "login", one_time, user


def exchange_code(code):
    """Consume a one-time hand-off code and return the local session token."""
    if not isinstance(code, str) or not code or len(code) > 200:
        raise ValueError("OIDC-Code fehlt")
    row = db.one("SELECT * FROM oidc_codes WHERE code=?", (code,))
    if not row:
        raise ValueError("OIDC-Code ungültig")
    cur = db.execute("DELETE FROM oidc_codes WHERE code=?", (code,))
    if cur.rowcount != 1:
        raise ValueError("OIDC-Code ungültig")
    if int(row["created_at"]) < db.now() - CODE_TTL:
        raise ValueError("OIDC-Code abgelaufen")
    return row["token"]
