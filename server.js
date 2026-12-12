import "dotenv/config"
import { randomBytes, randomUUID, scrypt as scryptCallback, createHash, timingSafeEqual } from "node:crypto"
import { promisify } from "node:util"
import { resolve } from "node:path"
import { pathToFileURL } from "node:url"
import express from "express"
import { createPool, migrate } from "./db.js"

const scrypt = promisify(scryptCallback)
const SESSION_COOKIE = "mizu_session"
const PROFILES = new Set(["standard", "accessibility", "senior", "kids"])
const LOCATION_CONSENTS = new Set(["pending", "granted", "denied", "skipped"])
const PASSWORD_BYTES = 64
const SCRYPT_OPTIONS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }
const DAY_MS = 24 * 60 * 60 * 1000

// Mirrors normalizeProfile() in the frontend's src/auth.ts.
function normalizeProfile(profile) {
  if (profile === "kids") return "kids"
  if (profile === "senior" || profile === "accessibility") return "senior"
  return "standard"
}

// Matches the frontend's `Account` type. Optional fields are left out when unset.
function publicAccount(row) {
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    username: row.username,
    profile: normalizeProfile(row.profile),
    locationConsent: row.location_consent ?? undefined,
    location: row.location ?? undefined,
  }
}

function publicData(row) {
  return {
    downloads: row?.downloads ?? [],
    checked: row?.checked ?? [],
    customItems: row?.custom_items ?? {},
    notifications: row?.notifications ?? false,
  }
}

function readCookie(request, name) {
  const cookies = request.headers.cookie?.split(";") ?? []
  for (const cookie of cookies) {
    const separator = cookie.indexOf("=")
    if (separator < 0 || cookie.slice(0, separator).trim() !== name) continue
    try {
      return decodeURIComponent(cookie.slice(separator + 1).trim())
    } catch {
      return null
    }
  }
  return null
}

function readToken(request) {
  const header = request.headers.authorization
  if (header?.startsWith("Bearer ")) return header.slice(7).trim() || null
  return readCookie(request, SESSION_COOKIE)
}

function hashToken(token) {
  return createHash("sha256").update(token).digest("hex")
}

function sendError(response, status, message) {
  response.status(status).json({ error: message })
}

function validateRegistration(body) {
  const name = typeof body.name === "string" ? body.name.trim() : ""
  const username = typeof body.username === "string"
    ? body.username.trim().toLowerCase().replace(/^@/, "")
    : ""
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : ""
  const password = typeof body.password === "string" ? body.password : ""
  const profile = normalizeProfile(body.profile)

  if (name.length < 2 || name.length > 100) {
    return { error: "Please enter a name between 2 and 100 characters." }
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return { error: "Please enter a valid email address." }
  }
  if (!/^[a-z0-9][a-z0-9._-]{2,23}$/.test(username)) {
    return { error: "Choose a username with 3–24 letters, numbers, dots, dashes, or underscores." }
  }
  if (password.length < 8 || password.length > 128) {
    return { error: "Your password must be between 8 and 128 characters." }
  }
  return { name, username, email, password, profile }
}

function validateLogin(body) {
  const identifier = typeof body.identifier === "string"
    ? body.identifier.trim().toLowerCase().replace(/^@/, "")
    : ""
  const password = typeof body.password === "string" ? body.password : ""
  if (!identifier || identifier.length > 254 || !password || password.length > 128) {
    return { error: "Enter a valid email or username and password." }
  }
  return { identifier, password }
}

const isFiniteNumber = (value) => typeof value === "number" && Number.isFinite(value)

function validateLocation(body) {
  const { locationConsent, location } = body
  if (!LOCATION_CONSENTS.has(locationConsent)) {
    return { error: "locationConsent must be one of pending, granted, denied, skipped." }
  }
  if (location === undefined || location === null) return { locationConsent, location: undefined }
  if (
    typeof location !== "object" ||
    !isFiniteNumber(location.latitude) || Math.abs(location.latitude) > 90 ||
    !isFiniteNumber(location.longitude) || Math.abs(location.longitude) > 180 ||
    !isFiniteNumber(location.accuracy) || location.accuracy < 0 ||
    typeof location.capturedAt !== "string" || Number.isNaN(Date.parse(location.capturedAt))
  ) {
    return { error: "location must have numeric latitude, longitude, accuracy and an ISO capturedAt." }
  }
  return {
    locationConsent,
    location: {
      latitude: location.latitude,
      longitude: location.longitude,
      accuracy: location.accuracy,
      capturedAt: new Date(location.capturedAt).toISOString(),
    },
  }
}

const isStringList = (value, maxItems) =>
  Array.isArray(value) &&
  value.length <= maxItems &&
  value.every((item) => typeof item === "string" && item.length <= 300)

function validateAccountData(body) {
  const update = {}
  if ("downloads" in body) {
    if (!isStringList(body.downloads, 100)) return { error: "downloads must be a list of strings." }
    update.downloads = [...new Set(body.downloads)]
  }
  if ("checked" in body) {
    if (!isStringList(body.checked, 1000)) return { error: "checked must be a list of strings." }
    update.checked = [...new Set(body.checked)]
  }
  if ("customItems" in body) {
    const value = body.customItems
    if (
      !value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).length > 50 ||
      !Object.entries(value).every(([key, items]) => key.length <= 100 && isStringList(items, 200))
    ) {
      return { error: "customItems must map stage names to lists of strings." }
    }
    update.customItems = value
  }
  if ("notifications" in body) {
    if (typeof body.notifications !== "boolean") return { error: "notifications must be true or false." }
    update.notifications = body.notifications
  }
  if (Object.keys(update).length === 0) {
    return { error: "Send at least one of downloads, checked, customItems, notifications." }
  }
  return { update }
}

function parseOrigins(value) {
  return new Set(
    value.split(",").map((origin) => origin.trim().replace(/\/$/, "")).filter(Boolean),
  )
}

export function createApp({
  pool = createPool(),
  frontendOrigin = process.env.FRONTEND_ORIGIN || "http://localhost:8443",
  cookieSecure = process.env.COOKIE_SECURE === "true",
  cookieSameSite = (process.env.COOKIE_SAME_SITE || "lax").toLowerCase(),
  sessionDays = Number.parseInt(process.env.SESSION_DAYS || "7", 10),
} = {}) {
  const sameSite = ["lax", "strict", "none"].includes(cookieSameSite) ? cookieSameSite : "lax"
  const config = {
    allowedOrigins: parseOrigins(frontendOrigin),
    cookieSecure: sameSite === "none" ? true : cookieSecure,
    cookieSameSite: sameSite,
    sessionMs: (Number.isInteger(sessionDays) && sessionDays > 0 ? sessionDays : 7) * DAY_MS,
  }
  const cookieOptions = {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: config.cookieSameSite,
    path: "/api",
  }

  const app = express()
  app.disable("x-powered-by")
  app.set("trust proxy", 1)

  app.use((request, response, next) => {
    const origin = request.headers.origin
    response.vary("Origin")
    if (origin && !config.allowedOrigins.has(origin)) {
      return sendError(response, 403, "This origin is not allowed.")
    }
    if (origin) {
      response.setHeader("Access-Control-Allow-Origin", origin)
      response.setHeader("Access-Control-Allow-Credentials", "true")
      response.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization")
      response.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
      response.setHeader("Access-Control-Max-Age", "600")
    }
    if (request.method === "OPTIONS") return response.sendStatus(204)
    next()
  })
  app.use(express.json({ limit: "64kb" }))

  async function createSession(accountId, response, remember = true) {
    const token = randomBytes(32).toString("base64url")
    const expiresAt = new Date(Date.now() + config.sessionMs)
    await pool.query("DELETE FROM sessions WHERE expires_at <= now()")
    await pool.query(
      "INSERT INTO sessions (token_hash, account_id, expires_at) VALUES ($1, $2, $3)",
      [hashToken(token), accountId, expiresAt],
    )
    response.cookie(SESSION_COOKIE, token, {
      ...cookieOptions,
      ...(remember ? { maxAge: config.sessionMs } : {}),
    })
    return { token, expiresAt: expiresAt.toISOString() }
  }

  async function requireSession(request, response, next) {
    const token = readToken(request)
    if (!token) return sendError(response, 401, "Please sign in to continue.")
    const tokenHash = hashToken(token)
    const { rows } = await pool.query(
      `SELECT accounts.* FROM sessions
       JOIN accounts ON accounts.id = sessions.account_id
       WHERE sessions.token_hash = $1 AND sessions.expires_at > now()`,
      [tokenHash],
    )
    if (!rows[0]) {
      await pool.query("DELETE FROM sessions WHERE token_hash = $1", [tokenHash])
      return sendError(response, 401, "Your session has expired. Please sign in again.")
    }
    request.account = rows[0]
    request.sessionTokenHash = tokenHash
    next()
  }

  app.get("/", (_request, response) => response.json({ name: "MizuAlert API", status: "ok" }))

  app.get("/api/health", async (_request, response) => {
    try {
      await pool.query("SELECT 1")
      response.json({ status: "ok", database: "ok" })
    } catch {
      response.status(503).json({ status: "degraded", database: "unreachable" })
    }
  })

  app.post("/api/auth/register", async (request, response) => {
    const registration = validateRegistration(request.body ?? {})
    if (registration.error) return sendError(response, 400, registration.error)
    const { name, username, email, password, profile } = registration
    const id = randomUUID()
    const salt = randomBytes(16)
    const passwordHash = await scrypt(password, salt, PASSWORD_BYTES, SCRYPT_OPTIONS)
    let account
    try {
      const { rows } = await pool.query(
        `INSERT INTO accounts (id, name, email, username, profile, location_consent, password_salt, password_hash)
         VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7) RETURNING *`,
        [id, name, email, username, profile, salt.toString("hex"), passwordHash.toString("hex")],
      )
      account = rows[0]
    } catch (error) {
      if (error?.code === "23505") {
        const field = error.constraint?.includes("username") ? "username" : "email"
        return sendError(
          response,
          409,
          field === "username"
            ? "This username is already in use. Please choose another."
            : "An account with this email already exists. Please sign in instead.",
        )
      }
      throw error
    }
    const session = await createSession(id, response, request.body?.remember !== false)
    response.status(201).json({ account: publicAccount(account), ...session })
  })

  app.post("/api/auth/login", async (request, response) => {
    const credentials = validateLogin(request.body ?? {})
    if (credentials.error) return sendError(response, 400, credentials.error)
    const { rows } = await pool.query(
      "SELECT * FROM accounts WHERE lower(email) = $1 OR lower(username) = $1 LIMIT 1",
      [credentials.identifier],
    )
    const account = rows[0]
    const mismatch = "Email, username, or password doesn’t match."
    if (!account) {
      // Spend comparable time so response timing doesn't reveal which accounts exist.
      await scrypt(credentials.password, randomBytes(16), PASSWORD_BYTES, SCRYPT_OPTIONS)
      return sendError(response, 401, mismatch)
    }
    const salt = Buffer.from(account.password_salt, "hex")
    const storedHash = Buffer.from(account.password_hash, "hex")
    const candidate = await scrypt(credentials.password, salt, storedHash.length, SCRYPT_OPTIONS)
    if (storedHash.length !== candidate.length || !timingSafeEqual(storedHash, candidate)) {
      return sendError(response, 401, mismatch)
    }
    const session = await createSession(account.id, response, request.body?.remember !== false)
    response.json({ account: publicAccount(account), ...session })
  })

  app.get("/api/auth/me", requireSession, (request, response) => {
    response.json({ account: publicAccount(request.account) })
  })

  app.patch("/api/auth/profile", requireSession, async (request, response) => {
    const { profile } = request.body ?? {}
    if (!PROFILES.has(profile)) return sendError(response, 400, "Choose a valid profile.")
    const { rows } = await pool.query(
      "UPDATE accounts SET profile = $1 WHERE id = $2 RETURNING *",
      [normalizeProfile(profile), request.account.id],
    )
    response.json({ account: publicAccount(rows[0]) })
  })

  app.patch("/api/auth/location", requireSession, async (request, response) => {
    const result = validateLocation(request.body ?? {})
    if (result.error) return sendError(response, 400, result.error)
    // Like the frontend, keep the previous location when none is sent.
    const { rows } = await pool.query(
      `UPDATE accounts SET location_consent = $1, location = COALESCE($2::jsonb, location)
       WHERE id = $3 RETURNING *`,
      [result.locationConsent, result.location ? JSON.stringify(result.location) : null, request.account.id],
    )
    response.json({ account: publicAccount(rows[0]) })
  })

  app.post("/api/auth/logout", async (request, response) => {
    const token = readToken(request)
    if (token) await pool.query("DELETE FROM sessions WHERE token_hash = $1", [hashToken(token)])
    response.clearCookie(SESSION_COOKIE, cookieOptions)
    response.status(204).end()
  })

  app.get("/api/account/data", requireSession, async (request, response) => {
    const { rows } = await pool.query("SELECT * FROM account_data WHERE account_id = $1", [request.account.id])
    response.json({ data: publicData(rows[0]) })
  })

  app.put("/api/account/data", requireSession, async (request, response) => {
    const result = validateAccountData(request.body ?? {})
    if (result.error) return sendError(response, 400, result.error)
    const { update } = result
    const json = (value) => (value === undefined ? null : JSON.stringify(value))
    const { rows } = await pool.query(
      `INSERT INTO account_data (account_id, downloads, checked, custom_items, notifications)
       VALUES ($1, COALESCE($2::jsonb, '[]'), COALESCE($3::jsonb, '[]'), COALESCE($4::jsonb, '{}'), COALESCE($5, false))
       ON CONFLICT (account_id) DO UPDATE SET
         downloads = COALESCE($2::jsonb, account_data.downloads),
         checked = COALESCE($3::jsonb, account_data.checked),
         custom_items = COALESCE($4::jsonb, account_data.custom_items),
         notifications = COALESCE($5, account_data.notifications),
         updated_at = now()
       RETURNING *`,
      [
        request.account.id,
        json(update.downloads),
        json(update.checked),
        json(update.customItems),
        update.notifications ?? null,
      ],
    )
    response.json({ data: publicData(rows[0]) })
  })

  app.delete("/api/account", requireSession, async (request, response) => {
    await pool.query("DELETE FROM accounts WHERE id = $1", [request.account.id])
    response.clearCookie(SESSION_COOKIE, cookieOptions)
    response.status(204).end()
  })

  app.use("/api", (_request, response) => sendError(response, 404, "Not found."))

  app.use((error, _request, response, _next) => {
    if (error?.type === "entity.parse.failed") {
      return sendError(response, 400, "Request body must contain valid JSON.")
    }
    if (error?.type === "entity.too.large") {
      return sendError(response, 413, "Request body is too large.")
    }
    console.error("Unhandled API error:", error)
    return sendError(response, 500, "An unexpected server error occurred.")
  })

  app.locals.close = () => pool.end()
  return app
}

export async function startServer() {
  const pool = createPool()
  await migrate(pool)
  const app = createApp({ pool })
  const port = Number.parseInt(process.env.PORT || "8787", 10)
  // Render routes traffic to 0.0.0.0; stay on loopback locally unless told otherwise.
  const host = process.env.HOST || (process.env.RENDER ? "0.0.0.0" : "127.0.0.1")
  const server = app.listen(port, host, () => {
    console.log(`MizuAlert API listening on http://${host}:${port}`)
  })
  const shutdown = () => server.close(async () => {
    await app.locals.close()
    process.exit(0)
  })
  process.once("SIGINT", shutdown)
  process.once("SIGTERM", shutdown)
  return server
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  startServer().catch((error) => {
    console.error("Failed to start MizuAlert API:", error.message)
    process.exit(1)
  })
}
