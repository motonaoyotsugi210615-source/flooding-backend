# MizuAlert API backend

Node.js/Express API for the [MizuAlert frontend](https://github.com/motonaoyotsugi210615-source/flooding-frontend). It provides account registration, sign-in, sessions, profile and location updates, and per-account app data (offline map downloads, checklist progress, custom checklist items, notification preference). Data lives in Postgres on [Neon](https://neon.com); the service is set up to deploy on [Render](https://render.com).

Passwords are hashed with scrypt. Sessions are opaque random tokens; only their SHA-256 hash is stored.

## Run locally

Requires Node.js 20 or newer.

1. `cp .env.example .env`, then set `DATABASE_URL` to a Neon connection string (or a local Postgres URL) and `FRONTEND_ORIGIN` to the frontend's origin (`http://localhost:8443` for the Vite dev server).
2. `npm install`
3. `npm run dev`

### With the Neon CLI

This repo includes a `neon.ts` policy. If the project is linked on your machine (there's a `.neon` folder, created by `neon init` / `neon link`, and you're logged in to the Neon CLI or have `NEON_API_KEY` set), you can skip setting `DATABASE_URL` by hand:

```bash
npm run dev:neon       # fetches DATABASE_URL for the linked branch, then starts the dev server
npm run migrate:neon   # creates the tables on that branch
```

`neon.ts` turns on `auth: true` (Neon Auth). This API has its own accounts and sessions, so it doesn't use Neon Auth. You can leave the setting on or remove it.

The schema is created automatically at startup (`CREATE TABLE IF NOT EXISTS`). You can also run it on its own with `npm run migrate`. TLS is used for every host except `localhost`; override with `DATABASE_SSL=true|false`.

## Deploy

### Neon

1. Create a project at neon.com.
2. Open **Connect**, and copy the connection string. The pooled one (`-pooler` in the host) is recommended. It already includes `sslmode=require`.

### Render

The repo includes a `render.yaml` blueprint. Choose **New → Blueprint**, pick this repo, and fill in the two secret values when prompted:

| Variable | Value |
| --- | --- |
| `DATABASE_URL` | Neon connection string |
| `FRONTEND_ORIGIN` | Deployed frontend origin, e.g. `https://mizualert.example.com`. Separate several with commas, and leave off the trailing slash. |

The blueprint also sets `COOKIE_SECURE=true` and `COOKIE_SAME_SITE=none`, which cross-site cookies need. The health check is `/api/health`, which also pings the database. Render provides `PORT`, and the server binds to `0.0.0.0` when it runs on Render.

To set it up by hand instead, create a Web Service with build command `npm ci`, start command `npm start` and the environment variables above.

Render's free plan sleeps after inactivity, so the first request after a sleep can take around 30 seconds.

## API

Account responses have the same shape as the frontend's `Account` type:

```json
{ "id": "…", "name": "…", "email": "…", "username": "…", "profile": "standard|senior|kids",
  "locationConsent": "pending|granted|denied|skipped", "location": { "latitude": 0, "longitude": 0, "accuracy": 0, "capturedAt": "ISO" } }
```

`locationConsent` and `location` are left out when they have no value. New accounts start with `locationConsent: "pending"`, so the frontend shows its location prompt. Profile `accessibility` is stored and returned as `senior`, just as the frontend normalizes it.

| Method | Path | Auth | Body | Response |
| --- | --- | --- | --- | --- |
| `GET` | `/api/health` | — | — | `{ status, database }` |
| `POST` | `/api/auth/register` | — | `{ name, username, email, password, profile?, remember? }` | `201 { account, token, expiresAt }` |
| `POST` | `/api/auth/login` | — | `{ identifier, password, remember? }` (identifier is the email or username) | `{ account, token, expiresAt }` |
| `GET` | `/api/auth/me` | ✓ | — | `{ account }` |
| `PATCH` | `/api/auth/profile` | ✓ | `{ profile }` | `{ account }` |
| `PATCH` | `/api/auth/location` | ✓ | `{ locationConsent, location? }` (the previous location is kept when `location` is left out) | `{ account }` |
| `POST` | `/api/auth/logout` | — | — | `204` |
| `GET` | `/api/account/data` | ✓ | — | `{ data: { downloads, checked, customItems, notifications } }` |
| `PUT` | `/api/account/data` | ✓ | Any subset of `{ downloads: string[], checked: string[], customItems: Record<string, string[]>, notifications: boolean }` | `{ data }` |
| `DELETE` | `/api/account` | ✓ | — | `204` |

Errors are returned as `{ "error": "message" }`. Status codes: `400` for invalid input, `401` when the user isn't signed in or the session expired, `403` for an origin that isn't allowed, and `409` when the email or username is already taken.

### Authentication

Register and login both set an `HttpOnly` cookie called `mizu_session`. They also return the same session token in the response body. Authenticated routes accept either of these:

- **Cookie:** call `fetch` with `credentials: "include"`. This is the simplest option, but browsers that block third-party cookies (Safari, and Chrome with strict settings) won't send it when the frontend and the API are on different domains.
- **Bearer token:** store `token` and send `Authorization: Bearer <token>`. This works in every browser.

`remember: false` makes the cookie last only for the browser session. Either way, the server-side session expires after `SESSION_DAYS`.

## Hooking up the frontend

At the moment the frontend keeps accounts in `localStorage` (`src/auth.ts`). To switch it to this API:

- `createAccount` → `POST /api/auth/register`
- `signIn` → `POST /api/auth/login`
- `readSession` → `GET /api/auth/me`. This call is asynchronous, so the app must wait for it before rendering the signed-in view.
- `updateAccountProfile` → `PATCH /api/auth/profile`
- `updateAccountLocation` → `PATCH /api/auth/location`
- `signOut` → `POST /api/auth/logout`
- The `floodguard.offline.*`, `floodguard.checks.*`, `floodguard.custom-checks.*` and `mizualert.notifications.*` localStorage keys in `App.tsx` → `GET` / `PUT /api/account/data`

The demo account (`enterDemo`) can remain client-only.

## Production notes

Before a public launch, add rate limiting on `/api/auth/*`, a way to recover accounts or reset passwords, and monitoring. Neon includes point-in-time restore for backups.
