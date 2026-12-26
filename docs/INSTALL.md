# Installing EulerQuest

EulerQuest is one small Python service with a SQLite database — no external database, no build
step. Pick whichever hosting option fits your household.

- [Home Assistant add-on](#home-assistant-add-on-recommended-if-you-run-home-assistant)
- [Docker Compose](#docker-compose)
- [Unraid](#unraid)
- [Plain Python](#plain-python)
- [After installing](#after-installing-register-first-user-admin-pwa-federation)
- [Single sign-on (OIDC)](#single-sign-on-oidc)
- [Backups and updates](#backups-and-updates)
- [Troubleshooting](#troubleshooting)

## Home Assistant add-on (recommended if you run Home Assistant)

The add-on runs EulerQuest inside Home Assistant and shows it as a sidebar panel via **ingress**;
the HA companion app works without any port forwarding or certificate.

[![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fkduchrow%2FEulerQuest)

Click the button above (it opens your own Home Assistant instance and pre-fills the repository URL),
then:

1. Confirm **Add** and close the dialog.
2. **Settings → Add-ons → Add-on Store** → scroll to the **EulerQuest** section → **EulerQuest** → **Install**.
3. Open the **Configuration** tab and adjust the options if needed (see below).
4. **Start** the add-on and click **Open web UI** — or open **EulerQuest** from the HA sidebar
   (the add-on registers a panel there once started).

Without the button: **Settings → Add-ons → Add-on Store → ⋮ → Repositories** → paste
`https://github.com/kduchrow/EulerQuest` → **Add** → close → install **EulerQuest** from the store.

### Add-on options

- `node_name` — name of this server in the leaderboard and friend lists (default `EulerQuest`)
- `node_url` — optional public URL of this server, only needed for federation with other servers
- `admin_users` — comma separated usernames that get the admin page (`/static/admin.html`)
- `timezone` — timezone for day rollover and streak (default `Europe/Berlin`)
- `bridge_key` — optional shared key for the chat-bridge endpoints (`/api/v1/bridge/*`)
- `wolfram_app_id` — optional Wolfram|Alpha app id, enriches challenge explanations
- `relay_url` — WebSocket URL of a relay; defaults to the public project relay
  `wss://relay.eulerquest.de` so this instance can validate with friend servers without a public
  IP. Set it to another relay, or clear it to disable the relay connection.

### Data

Everything persistent is in the add-on's `/data` directory (inside the add-on container):
`mathquest.db` and `backups/`. The database is SQLite (WAL mode). Use the admin page to download
a backup before uninstalling; uninstalling with "remove add-on data" deletes it.

### Ingress vs. PWA

- The **ingress** URL (`/api/hassio_ingress/<token>/`) is ideal for the HA app and the sidebar
  panel. The token changes per session, so it is not a stable origin for a PWA install.
- The add-on also publishes port **8488** on the host. Open `http://<home-assistant-host>:8488/`
  in a phone browser to install EulerQuest as a PWA ("Add to home screen"). The service worker is
  only registered on that direct port, on purpose.
- If you do not want the port reachable from your LAN, remove the `8488/tcp` mapping in the
  add-on's network settings; ingress keeps working.

## Docker Compose

```bash
git clone https://github.com/kduchrow/EulerQuest.git
cd EulerQuest
cp .env.example .env      # edit node name / URL if you like
docker compose up -d
```

The compose file binds port `8488` and stores the database in `./data` (mounted to `/data` in the
container). Open `http://localhost:8488/`.

Image reference if you prefer plain `docker run`:

```bash
docker run -d --name eulerquest -p 8488:8488 \
  -v "$PWD/data:/data" \
  -e MATHQUEST_PORT=8488 \
  -e MATHQUEST_DB=/data/mathquest.db \
  -e MATHQUEST_NODE_NAME="My EulerQuest" \
  ghcr.io/kduchrow/eulerquest:latest
```

The image is published for `linux/amd64` and `linux/arm64`.

## Unraid

Import the template `unraid/eulerquest.xml` (Community Applications → *Template URL*:
`https://raw.githubusercontent.com/kduchrow/EulerQuest/main/unraid/eulerquest.xml`), or add the
container manually from the same image. Set the appdata path (default
`/mnt/user/appdata/eulerquest`), port `8488` and optionally `EULERQUEST_NODE_NAME` /
`EULERQUEST_NODE_URL`. The entrypoint chowns the appdata directory to `PUID`/`PGID` (99:100 on
Unraid) before dropping privileges.

### Unraid with Docker Compose (Compose Manager plugin)

A ready stack lives at [`unraid/docker-compose.yml`](../unraid/docker-compose.yml) — it uses the
published `ghcr.io/kduchrow/eulerquest:latest` image (multi-arch), the appdata path
`/mnt/user/appdata/eulerquest` and the public relay `wss://relay.eulerquest.de`:

1. Install **Compose Manager** (Community Applications), then **Add New Stack** → name `eulerquest`.
2. Open the **Compose** editor and paste the contents of `unraid/docker-compose.yml`
   (or copy it to `/boot/compose/eulerquest/compose.yml`).
3. Adjust `EULERQUEST_NODE_NAME`, `EULERQUEST_NODE_URL` and `EULERQUEST_ADMIN_USERS` (your Unraid
   usernames, comma separated), then **Compose Up**.
4. Open `http://<unraid-ip>:8488/` and register the first account. Updates: **Update** in Compose
   Manager (or `docker compose pull && docker compose up -d` in the stack directory).

To move an existing instance: stop the old container, copy `mathquest.db` (and `backups/`) from the
old appdata directory into `/mnt/user/appdata/eulerquest/`, then start the stack. Keep
`EULERQUEST_NODE_ID`/the database file so the server ID and federation stay the same.

## Plain Python

Requires Python 3.11+ (stdlib only; optional `websockets` for relays).

```bash
git clone https://github.com/kduchrow/EulerQuest.git
cd EulerQuest
python3 -m venv .venv && . .venv/bin/activate
pip install "websockets>=13,<16"   # optional, only needed for relays
MATHQUEST_PORT=8488 MATHQUEST_DB=./data/mathquest.db python3 run.py
```

To keep it running: `python3 scripts/start_daemon.py` (writes `logs/mathquest.pid`) or a systemd
unit of your choice. Open `http://localhost:8488/`.

## After installing: register, first user, admin, PWA, federation

1. **Register the first account** in the web UI (or `POST /api/v1/register` with
   `{"username": "...", "password": "..."}`). The first account owns the instance.
2. **Admins:** usernames listed in `MATHQUEST_ADMIN_USERS` (add-on option `admin_users`) see
   the admin page (`/static/admin.html`) and may manage users, friends, backups and federation.
   With OIDC enabled, a provider role can grant admin as well (`EULERQUEST_OIDC_ADMIN_ROLE`).
   For a protected admin account see `MATHQUEST_ADMIN_BOOTSTRAP` in the README.
3. **Install as an app (PWA):** open the instance over HTTPS (or `localhost`), then use the
   browser menu → "Add to home screen" / "Install app". Under Home Assistant ingress use the
   direct port `8488` for this step.
4. **Federation (optional):** add friend servers in **Konto → Freundeserver** or as an admin.
   Without a public IP, connect both sides to a relay: set a relay URL (add-on option
   `relay_url`, env `MATHQUEST_RELAY_URL`, or **Admin-Seite → Relais & Mesh**) and add
   friends by `relay://<server_id>?secret=<invite>`.
5. **Relay:** the project hosts a public default relay at `wss://relay.eulerquest.de` (set as the
   add-on default; for Docker/Unraid/plain Python set `MATHQUEST_RELAY_URL=wss://relay.eulerquest.de`).
   You can also run your own relay from `relay/` (see the relay section of the README) and point
   your instance(s) at it.
6. **XP validation:** receipts stay `pending` until peers confirm them; with a single server
   the instance confirms locally.

## Single sign-on (OIDC)

EulerQuest can delegate login to an OpenID Provider such as Zitadel or Keycloak. Off by default; set:

| Variable | Meaning |
|---|---|
| `EULERQUEST_OIDC_ISSUER` | issuer URL, e.g. `https://auth.example.org` |
| `EULERQUEST_OIDC_CLIENT_ID` | OIDC client id |
| `EULERQUEST_OIDC_CLIENT_SECRET` | optional; set for a confidential client (`client_secret_basic`), omit for a public PKCE-only client |
| `EULERQUEST_OIDC_LABEL` | optional button label, e.g. `Mit Zitadel anmelden` |
| `EULERQUEST_OIDC_SCOPES` | default `openid profile email` |
| `EULERQUEST_OIDC_REDIRECT_URI` | optional fixed callback URL (default derived from the request Host) |
| `EULERQUEST_OIDC_AUTO_PROVISION` | `0` = only already linked accounts may sign in |
| `EULERQUEST_OIDC_ADMIN_ROLE` | optional: provider role key(s) that grant admin, e.g. `eulerquest_admin` |
| `EULERQUEST_LOCAL_LOGIN` | default `1`; `0` = SSO-only (password login/registration off while OIDC is configured, `EULERQUEST_ADMIN_USERS` keep break-glass access) |

Register the callback URI `http://<host>:8488/auth/oidc/callback` at the provider; plain-HTTP
redirect URIs need `devMode=true` on the provider app (or put the instance behind HTTPS). The
login screen then shows an SSO button; first sign-in creates a local account from the provider
username. Existing password accounts can be linked from **Konto → Single Sign-on**. Admins can come
from `EULERQUEST_ADMIN_USERS` (usernames) or from a provider role (`EULERQUEST_OIDC_ADMIN_ROLE`,
e.g. the Zitadel project role `eulerquest_admin`). The admin page has a **Single Sign-on** section
to map existing accounts to provider identities (by subject or via a one-time link URL). Details,
flow and limits: [wiki: OpenID Connect login](wiki/oidc.md).

## Backups and updates

- The instance snapshots its SQLite database once a day into `<db dir>/backups` and keeps
  `MATHQUEST_BACKUP_KEEP` (default 14) copies. The admin page lists and downloads them.
- **Updating the add-on:** Settings → Add-ons → EulerQuest → **Update** (rebuilds the wrapper
  around the latest image). Your `/data` stays untouched.
- **Updating Docker:** `docker compose pull && docker compose up -d`.
- Before major updates: download a backup from the admin page or copy the `data/` directory.

## Troubleshooting

- **Blank panel in Home Assistant:** the add-on needs ingress headers (`X-Frame-Options:
  SAMEORIGIN`). This is built into 0.16.0+ — make sure the add-on is running and reload the
  panel; check the add-on log (Settings → Add-ons → EulerQuest → Log).
- **Port 8488 already in use:** change the host port in the add-on network settings or the
  compose mapping; ingress does not need the published port.
- **"readonly database" in Docker/Unraid:** the data directory is not writable by the container
  user — fix ownership or set `PUID`/`PGID` (Unraid: 99:100).
- **PWA install missing:** install requires a secure context. Use the HTTPS URL or `localhost`;
  under ingress use the direct port instead.
- **Leaderboard empty:** add friend servers or check **Admin-Seite → Relais & Mesh** for connection
  status; a federation error is stored per peer and never breaks the local page.
