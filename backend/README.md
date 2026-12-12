# MizuAlert API backend

This directory is a self-contained Node.js backend. It can be copied or moved to another repository without importing files from the React app. It provides account registration, sign-in, session lookup, profile updates, and sign-out using SQLite, scrypt password hashes, and opaque `HttpOnly` session cookies.

## Run

Requires Node.js 20 or newer.

1. Copy `.env.example` to `.env` and set `FRONTEND_ORIGIN` to the exact origin serving the frontend.
2. Run `npm install` in this directory.
3. Run `npm start` (or `npm run dev` while developing).

The API listens on `http://127.0.0.1:8787` by default. SQLite data is stored in `data/mizualert.sqlite`; the directory is created automatically. Set `DB_PATH` to an absolute path if the database should stay outside this folder after moving it.

For production, set `COOKIE_SECURE=true`, use HTTPS, use a strong deployment-managed secret/configuration, and restrict `FRONTEND_ORIGIN` to the deployed frontend origin. If frontend and API are on different sites, use `COOKIE_SAME_SITE=none` together with HTTPS and secure cookies. This backend is a small application starter; add operational monitoring, backup, account recovery, and deployment-specific abuse controls before a public launch.

## API

All successful account responses have the shape `{ "account": { "id", "name", "email", "username", "profile" } }`. Authentication is maintained by a cookie; browser requests must use credentials.

| Method | Path | Purpose | Request body |
| --- | --- | --- | --- |
| `GET` | `/api/health` | Health check | — |
| `POST` | `/api/auth/register` | Create account and sign in | `{ "name", "username", "email", "password", "profile?", "remember?" }` |
| `POST` | `/api/auth/login` | Sign in by email or username | `{ "identifier", "password", "remember?" }` |
| `GET` | `/api/auth/me` | Read current account | — |
| `PATCH` | `/api/auth/profile` | Update profile | `{ "profile": "standard" | "accessibility" | "senior" | "kids" }` |
| `POST` | `/api/auth/logout` | Revoke current session | — |

Protected routes return `401` when there is no valid session. Errors use `{ "error": "..." }`. Set `remember` to `false` for a browser-session cookie; omitted or `true` creates a persistent cookie with the configured session lifetime. The `accessibility` profile is stored and returned as `senior`, matching the frontend's existing profile normalization.

## Frontend integration

The existing frontend currently authenticates entirely in browser storage, so this backend is intentionally standalone and does not silently change the demo flow. When integrating it, call the API with `credentials: "include"`, use `/api/auth/register` and `/api/auth/login` instead of local account creation/sign-in, restore accounts from `/api/auth/me`, and route profile changes/sign-out to their matching endpoints. Configure `FRONTEND_ORIGIN` to the frontend's actual origin.