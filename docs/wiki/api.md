# API (v1)

HTTP JSON API of an instance: auth, endpoints, parameters.

## API (v1)

All protected endpoints: `Authorization: Bearer <token>` (session token or
MCP API key `mqk_…`).

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/register` | `{username, password}` → `{token}` |
| POST | `/api/v1/login` | `{username, password}` → `{token}` |
| GET | `/api/v1/auth/providers` | enabled login providers: `{"oidc": {enabled, label}, "local_login": {enabled}}` (see [OIDC](oidc.md)) |
| GET | `/auth/oidc/login` | 302 to the configured OpenID Provider (see [OIDC](oidc.md)); `?link=<token>` links an existing account |
| POST | `/api/v1/oidc/exchange` | `{code}` → `{token}` (one-time code from the OIDC callback, 60 s) |
| GET | `/api/v1/account/oidc` | logged in: `{oidc: {enabled, linked, label}}` (admins from provider roles: see [OIDC](oidc.md)) |
| POST | `/api/v1/account/oidc/link` | logged in: `{url}` to start linking this account with the provider |
| POST | `/api/v1/account/oidc/unlink` | logged in: remove the provider link `{linked: false, removed}` |
| GET | `/api/v1/admin/oidc` | admin only: OIDC status + linked identities (see [OIDC](oidc.md)) |
| POST | `/api/v1/admin/oidc/link` | admin only: `{username, subject}` — map an existing account to a provider subject |
| POST | `/api/v1/admin/oidc/unlink` | admin only: `{username}` — remove a mapping |
| POST | `/api/v1/admin/oidc/link-url` | admin only: `{username}` → `{url}` single-use link for that user |
| GET | `/api/v1/me` | points, streak, levels, accuracy |
| GET | `/api/v1/daily` | today's 3 units incl. open tasks |
| POST | `/api/v1/answer` | `{lesson_id, answer}` or `{lesson_id, seq, answer}` |
| POST | `/api/v1/feedback` | `{lesson_id, feedback: easy\|ok\|hard}` |
| POST | `/api/v1/chat` | `{text}` → chat reply (commands as in the bot) |
| GET | `/api/v1/leaderboard?scope=global\|friends\|local` | own + friend servers / friend servers only / own server only |
| GET/POST | `/api/v1/friends` | list / add friend server (admin only) |
| POST | `/api/v1/friends/remove` | `{url}` → remove a friend server (admin only) |
| POST | `/api/v1/account/password` | `{current_password, new_password}` (keeps current session, ends others) |
| GET | `/api/v1/admin/backups` | admin only: list SQLite snapshots |
| GET | `/api/v1/admin/backups/{name}` | admin only: download a snapshot |
| POST | `/api/v1/admin/backup` | admin only: create a snapshot now |
| GET | `/api/v1/admin/audit` | admin only: maintenance audit log |
| GET/POST | `/api/v1/admin/federation` | admin only: read/set public export (`{enabled}`) |
| POST | `/api/v1/bridge/weekly` | `X-Bridge-Key` → weekly review text (cron bridge) |
| GET | `/api/v1/admin/backups` … | see “Operations & reliability” |
| GET | `/api/v1/federation/export` | public score export |
| GET | `/api/v1/node` | node identity, features |
| GET | `/api/v1/health` | health check |
| GET/POST | `/api/v1/keys` | list MCP API keys (masked) / create one (key shown only in this response) |
| GET | `/api/v1/relay` | this node's relay connection status (enabled, url, server_id, discoverable, connected, relay_id, max_hops, relays) |
| GET | `/api/v1/relay/directory?query=` | discoverable servers across the relay cluster (query matches name/caps/id); 503 when the relay is down |
| POST | `/api/v1/relay/discoverable` | admin only: `{discoverable: bool}` — opt this server in/out of the public directory |
| POST | `/api/v1/relay/config` | admin only: `{url: "ws://…"}` (empty = off) — persist and switch the main relay at runtime |
| POST | `/api/v1/relay/require-secret` | admin only: `{require: bool}` — private servers only accept relay tasks that carry the shared secret (creates one if missing) |
| POST | `/api/v1/relay/secret` | admin only: `{action: "rotate"\|"clear"}` — rotate/remove the private-access secret (invite link `relay://<id>?secret=…`) |
| GET | `/api/v1/growth` | current Geometrium run (run_seed, days, seed_count, ordered seed kinds), gallery of archived runs, unread seed count |
| POST | `/api/v1/growth/seen` | mark the current run's seeds as seen (stops the Euler “evolved” hint until the next seed) |
| GET/POST | `/api/v1/prefs` | per-user UI preferences (`whiteboard`: `mode` auto/fullscreen/inline, `pen_width` 1–12, `grid`, `palm`, `landscape_hint`); POST accepts a partial patch, unknown keys → 400 |
| POST | `/api/v1/keys/{id}/revoke` · `/rotate` | revoke / rotate a key |
| POST | `/mcp` · `/api/v1/mcp` | MCP endpoint (JSON-RPC 2.0), auth via `mqk_` key |
| POST | `/api/v1/verify/receipt` | public: recompute a receipt + evidence (peer verification) |
| GET | `/api/v1/ledger` | own receipts (hash chain, status, confirmations) |
| GET | `/api/v1/verify/attested` | public: what this node has attested |
| POST | `/api/v1/receipts/verify` | resubmit pending receipts to peers |
| GET | `/api/v1/validators` | server leaderboard: witness credits (own + friend servers) |
| GET/POST | `/api/v1/admin/users` (`/delete`, `/rename`, `/restore`, `/password`) | admin tools (see “Admin tools”) |
| POST | `/api/v1/ledger/reverify` | re-send every own receipt to all peers (catch-up audit) |
| GET/POST | `/api/v1/checkpoints` | local ledger checkpoints / create + publish one now |
| POST | `/api/v1/checkpoint` | public: a peer stores our checkpoint (notarisation) |
| GET | `/api/v1/checkpoints/notarised` | public: checkpoints this node notarised for others |
| POST | `/api/v1/bridge/tasks` | `X-Bridge-Key` → daily task text (cron bridge, no login) |
| POST | `/api/v1/bridge/answer` | `X-Bridge-Key` → chat text through `chat.handle_chat`, `ignored` on small talk |
| POST | `/api/v1/admin/announce` | `X-Admin-Key` → daily message to all Matrix users |


---

[← Wiki index](README.md) · [Installation](../INSTALL.md) · [Repository README](../../README.md)
