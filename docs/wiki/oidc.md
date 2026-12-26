# OpenID Connect login (single sign-on)

Sign in with an existing OpenID Provider (Zitadel, Keycloak, Authentik, …) instead of a local
password. The instance stays fully usable without it: OIDC is off until `EULERQUEST_OIDC_ISSUER`
and `EULERQUEST_OIDC_CLIENT_ID` are set.

## How it works

EulerQuest uses the **Authorization Code flow with PKCE (S256)** and verifies the ID token itself
(RS256 against the provider's JWKS — pure Python, no extra dependency in the image).

```
Browser          EulerQuest server                      OpenID Provider
   |  GET /auth/oidc/login →                                |
   |  302  (state, nonce, code_challenge S256) ───────────> |  login + consent
   |                                                        |
   | <── 302 /auth/oidc/callback?code=…&state=… ─────────── |
   |  server: state einlösen, Code + code_verifier tauschen  |
   |          id_token prüfen (RS256, iss, aud, exp, nonce)  |
   | <── 302 /#oidc_code=<Einmalcode>  (nie das Token in der URL)
   |  POST /api/v1/oidc/exchange {code} → {token}
   |  → localStorage "mq_token" wie beim Passwort-Login
```

- `state`, `nonce` and the PKCE verifier are stored in `oidc_pending` (single use, 10 min TTL).
- The callback redirects to `/#oidc_code=…` (URL fragment — never sent to the server, not in
  access logs). The browser exchanges the one-time code (60 s TTL) via `POST /api/v1/oidc/exchange`
  for a normal session token.
- Failed callbacks redirect to `/#oidc_error=denied|failed|provider|rate`; details stay in the
  server log and the audit log (`oidc.callback`), never in the browser.
- ID token checks: only `RS256` (alg `none`/HS*/ES* are rejected before any key lookup),
  `iss`, `aud` (string or list), `exp`, `iat` (30 s leeway), `nonce`; an unknown `kid` triggers
  one JWKS refresh (at most once per minute), then the token is rejected.
- First login **provisions** a local account: username from `preferred_username` (fallback:
  email local part, then `spieler`), sanitized to `[a-z0-9_-]{2,24}`, collisions get a numeric
  suffix. Names listed in `EULERQUEST_ADMIN_USERS` are never handed out by provisioning.
  The account has no password — it can only sign in via the provider.
- Providers may keep profile claims out of the ID token (Zitadel does by default): when
  `preferred_username` and `email` are both missing, the server asks the provider's
  `userinfo_endpoint` with the fresh access token. A `sub` that does not match the ID token is
  rejected; an unavailable userinfo endpoint just falls back to the default name.
- Subsequent logins reuse the account via `oidc_identities(issuer, subject)`.
- **No automatic link to existing password accounts.** An existing account with the same username
  is never merged automatically (there is no email column to prove ownership) — the provider login
  gets a new account instead. Existing accounts are linked deliberately from the account page.

## Linking an existing account

A signed-in user with a local password account opens **Konto → Single Sign-on** and clicks
*Mit Single Sign-on verknüpfen* (or *Link with single sign-on*). Behind it:

1. `POST /api/v1/account/oidc/link` (Bearer token) returns `{"url": "auth/oidc/login?link=<token>"}`.
   The link token is single use and valid for 2 minutes.
2. The browser opens `/auth/oidc/login?link=<token>`: the token is consumed, a normal
   authorization request starts, but the pending row is marked `mode = link` with the current
   `user_id`.
3. After the provider callback the verified `(issuer, subject)` is written to `oidc_identities`
   for that user and the browser lands on `/#oidc_linked=1` (no new session token is issued —
   the user is already signed in).
4. From then on an SSO login with that subject signs in to the linked account. Password login
   keeps working; the password is not removed.

Guard rails: a subject that is already bound to another account is refused, and an account that
is already linked to a different subject must be unlinked first (`POST /api/v1/account/oidc/unlink`
removes the link of the signed-in user; after that the next SSO login with that subject creates a
new, separate account). Errors end on `/#oidc_error=failed` (provider/subject) or
`/#oidc_error=link` (link token invalid or expired).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `EULERQUEST_OIDC_ISSUER` | – | Issuer URL, e.g. `https://auth.example.org` (discovery at `<issuer>/.well-known/openid-configuration`) |
| `EULERQUEST_OIDC_CLIENT_ID` | – | OIDC client id |
| `EULERQUEST_OIDC_CLIENT_SECRET` | – | Optional. Set → confidential client (`client_secret_basic` at the token endpoint). Empty → public client with PKCE only (`client_id` in the token request) |
| `EULERQUEST_OIDC_SCOPES` | `openid profile email` | Requested scopes |
| `EULERQUEST_OIDC_LABEL` | (UI string) | Button label, e.g. `Mit Zitadel anmelden` |
| `EULERQUEST_OIDC_REDIRECT_URI` | derived | Fixed callback URL. Default: `<scheme>://<Host>/auth/oidc/callback`, scheme from `X-Forwarded-Proto` (`https` only when the proxy sets it), otherwise `http` |
| `EULERQUEST_OIDC_AUTO_PROVISION` | `1` | `0` = only already linked accounts may sign in |
| `EULERQUEST_OIDC_ADMIN_ROLE` | – | comma separated provider role keys that grant admin (e.g. `eulerquest_admin`); adds the role scope to the request |
| `EULERQUEST_LOCAL_LOGIN` | `1` | `0` = SSO-only: password login, public registration and password change are refused while OIDC is configured (see below) |

`MATHQUEST_OIDC_*` works as the legacy spelling of every variable (env aliasing).

## Registering the client at the provider (Zitadel example)

Create a project (e.g. `EulerQuest`) and a **Web** application:

- Type: *Web* (`OIDC_APP_TYPE_WEB`), auth method `client_secret_basic` (`OIDC_AUTH_METHOD_TYPE_BASIC`)
  — or *User Agent* (`OIDC_APP_TYPE_USER_AGENT`) with auth method `none` for a public client without secret.
- Grant type: *Authorization Code*; response type: *Code*.
- Redirect URI (exact): `http://<host>:8488/auth/oidc/callback`
  (+ `http://localhost:8488/auth/oidc/callback` for local tests).
- Logout: not used yet (logout is local only; `end_session` is a later step).
- **HTTP redirect URIs** (no HTTPS) require `devMode = true` on the Zitadel app. Prefer putting
  EulerQuest behind an HTTPS reverse proxy and keeping `devMode` off in production.
- Example: STORM on the same Zitadel instance uses `http://172.20.5.120:8080/auth/callback` with
  `devMode: true`.
- **Grant users the project:** create the project roles `eulerquest_user` (regular member) and
  `eulerquest_admin` (admin, see below) and assign one to every user who should sign in
  (`POST /management/v1/users/{id}/grants`). Without a membership in the project, Zitadel refuses
  to complete the authorization request (`membership not found`).
- **Role assertion:** for admins via provider roles the app needs the roles in the ID token —
  set `idTokenRoleAssertion = true` on the app (and `projectRoleAssertion = true` on the project).
  The app then requests the `urn:zitadel:iam:org:project:roles` scope automatically.

Then set in EulerQuest:

```dotenv
EULERQUEST_OIDC_ISSUER=https://auth.example.org
EULERQUEST_OIDC_CLIENT_ID=<client-id>
EULERQUEST_OIDC_CLIENT_SECRET=<client-secret>
EULERQUEST_OIDC_LABEL=Mit Zitadel anmelden
```

Restart the container (`docker compose up -d`) — discovery and JWKS are cached in the `meta`
table (24 h) and refreshed on demand.

## SSO-only: disable local login

`EULERQUEST_LOCAL_LOGIN=0` turns the instance into an SSO-only server. Safety rules:

- **Only takes effect while OIDC is configured** (`ISSUER` + `CLIENT_ID`). Without a provider the
  flag is ignored — nobody could sign in otherwise.
- Refused with `403`: `POST /api/v1/login` (except break-glass, below), `POST /api/v1/register`
  and `POST /api/v1/account/password`.
- **Break-glass:** usernames listed in `EULERQUEST_ADMIN_USERS` may still sign in with their
  password (and change it) — so an outage of the provider cannot lock the operator out.
- The login screen hides the username/password row and shows a hint instead
  (`GET /api/v1/auth/providers` reports `local_login: {enabled: false}`); the password fields in
  Konto are hidden as well. The SSO button stays.
- Unaffected: MCP API keys, existing session tokens, federation/relay, admin API.
- Accounts without a linked provider identity can no longer sign in → map them first
  (self-service link, admin **Zuordnen** or **Link-URL erzeugen**).
- Switch back with `EULERQUEST_LOCAL_LOGIN=1` (or unset) and a container restart.

## Admins via provider roles

EulerQuest has two kinds of admins — both are checked by `admin.is_admin()` and surface as
`is_admin` in `GET /api/v1/me`:

1. **Environment list** (always available): `EULERQUEST_ADMIN_USERS` — comma separated usernames.
2. **Provider role** (managed in the IdP): set
   `EULERQUEST_OIDC_ADMIN_ROLE=eulerquest_admin` (comma separated list allowed). The app then
   requests the `urn:zitadel:iam:org:project:roles` scope and reads the claim of the same name from
   the verified ID token (Zitadel maps role key → organisations, so the **keys** are the roles).

How the role takes effect:

- Every successful provider login (and every account link) stores the role keys of that login on
  the `oidc_identities` row (`roles` column). `is_admin()` matches them against
  `EULERQUEST_OIDC_ADMIN_ROLE`.
- **Revocation:** remove the role grant in the IdP — the next SSO login overwrites the stored roles
  and admin rights are gone (a session token issued earlier stays valid, but is no longer admin).
  An immediately effective option is "Konto → Single Sign-on → Verknüpfung trennen": the identity
  row is deleted and with it the role-derived admin.
- Roles from env and from the provider are OR-ed; an account can be admin in both ways.
- `GET /api/v1/admin/users` lists the union in `admin_users` and the role-derived ones separately
  in `oidc_admin_users`.
- Without `EULERQUEST_OIDC_ADMIN_ROLE` (or with OIDC off) role claims in the ID token are stored
  but never grant anything.

## Admin page: mapping & migration

The admin page (`/static/admin.html`, visible to admins from `EULERQUEST_ADMIN_USERS` or a
provider role) has a **🔐 Single Sign-on (OIDC)** section:

- shows whether OIDC is on, the issuer, the configured admin role(s) and every linked account
  (username, provider subject, stored roles, link date) — no secrets;
- **Zuordnen**: maps an existing local account directly to a provider subject (the provider's
  user id, e.g. the Zitadel user id from the console). This is the migration path for instances
  that already have accounts: no new account is created, the old one keeps its points, streak,
  receipts and password;
- **Link-URL erzeugen**: creates a single-use link (2 minutes) for a username. The user opens it
  in the browser and signs in at the provider — the account is linked without the admin needing
  the subject id;
- **Trennen**: removes the link of an account (password login keeps working; a role-derived admin
  loses admin rights immediately).

Admin API (all admin-only, all audited):

| Method | Path | Body | Result |
|---|---|---|---|
| GET | `/api/v1/admin/oidc` | – | `{enabled, issuer, label, admin_roles, identities: [{username, user_id, subject, roles, created_at}]}` |
| POST | `/api/v1/admin/oidc/link` | `{username, subject}` | `{username, user_id, subject}` — conflicts (subject bound elsewhere, account already linked) → 400 |
| POST | `/api/v1/admin/oidc/unlink` | `{username}` | `{username, removed}` |
| POST | `/api/v1/admin/oidc/link-url` | `{username}` | `{username, url}` (single-use, 2 min) |

### Migration path for an existing instance

1. Upgrade the image — nothing to run by hand: `oidc.ensure_schema()` creates the OIDC tables and
   adds the new columns (`oidc_pending.mode`/`user_id`, `oidc_identities.roles`) on first start;
   existing users, passwords, points and receipts are untouched (covered by
   `tests/test_oidc.py::test_migration_from_pre_oidc_database`).
2. Leave OIDC unconfigured → the instance behaves exactly as before (password login only).
3. Configure the provider (`EULERQUEST_OIDC_*`), optionally `EULERQUEST_OIDC_ADMIN_ROLE`.
4. Map existing accounts: users link themselves (Konto → Single Sign-on), or the admin uses
   **Zuordnen** / **Link-URL erzeugen** on the admin page. Unmapped users keep signing in with
   their password; a provider login with an unmapped subject creates a new account (unless
   `EULERQUEST_OIDC_AUTO_PROVISION=0`).

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/auth/providers` | `{"oidc": {"enabled": bool, "label": "…"}}` for the login screen |
| GET | `/auth/oidc/login` | 302 to the provider (or 404 when OIDC is off); `?link=<token>` starts an account link |
| GET | `/auth/oidc/callback` | Provider redirect target: verifies and answers `302 /#oidc_code=…` (or `/#oidc_linked=1`) |
| POST | `/api/v1/oidc/exchange` | `{"code": "…"}` → `{"token": "…"}` (one-time code, 60 s) |
| GET | `/api/v1/account/oidc` | logged-in: `{"oidc": {enabled, linked, label}}` |
| POST | `/api/v1/account/oidc/link` | logged-in: start account linking → `{"url": "auth/oidc/login?link=…"}` |
| POST | `/api/v1/account/oidc/unlink` | logged-in: remove the provider link → `{"linked": false, "removed": n}` |

## Rate limits

`/auth/oidc/login` 20/min per IP, `/auth/oidc/callback` 30/min per IP, `/api/v1/oidc/exchange`
30/min per IP (shared public-endpoint limiter in `server.py`).

## Database

| Table | Columns |
|---|---|
| `oidc_pending` | `state` (PK), `nonce`, `verifier`, `redirect_uri`, `created_at` — 10 min TTL |
| `oidc_identities` | `issuer`, `subject` (PK together), `user_id`, `created_at` |
| `oidc_codes` | `code` (PK), `token`, `created_at` — 60 s TTL, deleted on first exchange |
| `oidc_link_tokens` | `token` (PK), `user_id`, `created_at` — 120 s TTL, single use |
| `oidc_pending.mode` / `.user_id` | `login` (default) or `link` (+ target account for link requests) |

Created by `app/oidc.py:ensure_schema()` through the module schema list in `db.py`.

## Limits / possible follow-ups

- Linking is self-service only (a signed-in user links their own account); admins cannot link or
  unlink on behalf of someone else yet.
- No provider-driven logout (`end_session_endpoint`) and no token refresh (the local session token
  has the usual `EULERQUEST_SESSION_DAYS` lifetime; signing in again through the provider if the
  provider session is still active is a single click).
- Provider roles are read at login time (see above); there is no live back-channel to the IdP, so
  a revoked role applies from the next SSO login (or immediately after unlinking).
- Behind the Home Assistant ingress the callback path includes the ingress prefix (`/api/hassio_ingress/<token>/…`),
  which is not supported by the derived redirect URI — use `EULERQUEST_OIDC_REDIRECT_URI` only where
  the prefix is stable, otherwise use the direct port as for PWA installs.

---

[← Wiki index](README.md) · [Installation](../INSTALL.md) · [API (v1)](api.md)
