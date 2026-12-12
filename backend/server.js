import "dotenv/config"
import { randomBytes, scrypt as scryptCallback, createHash, timingSafeEqual } from "node:crypto"
import { promisify } from "node:util"
import { mkdirSync } from "node:fs"
import { dirname, resolve } from "node:path"
import { pathToFileURL } from "node:url"
import Database from "better-sqlite3"
import express from "express"

const scrypt = promisify(scryptCallback)
const SESSION_COOKIE = "mizu_session"
const PROFILES = new Set(["standard", "accessibility", "senior", "kids"])
const PASSWORD_BYTES = 64
const SCRYPT_OPTIONS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }

function normalizeProfile(profile) {
  if (!PROFILES.has(profile)) return "standard"
  return profile === "accessibility" ? "senior" : profile
}

function publicAccount(account) {
  return {
    id: account.id,
    name: account.name,
    email: account.email,
    username: account.username,
    profile: normalizeProfile(account.profile),
  }
}

function createDatabase(dbPath) {
  const absolutePath = resolve(dbPath)
  mkdirSync(dirname(absolutePath), { recursive: true })
  const db = new Database(absolutePath)
  db.pragma("journal_mode = WAL")
  db.pragma("foreign_keys = ON")
  db.exec(`
    CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL COLLATE NOCASE UNIQUE,
      username TEXT NOT NULL COLLATE NOCASE UNIQUE,
      profile TEXT NOT NULL DEFAULT 'standard',
      password_salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS sessions_account_id_idx ON sessions(account_id);
    CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON sessions(expires_at);
  `)
  return db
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

function hashToken(token) {
  return createHash("sha256").update(token).digest("hex")
}

function cookieOptions(config) {
  return {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: config.cookieSameSite,
    path: "/api",
  }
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

export function createApp({
  dbPath = process.env.DB_PATH || "./data/mizualert.sqlite",
  frontendOrigin = process.env.FRONTEND_ORIGIN || "http://localhost:8443",
  cookieSecure = process.env.COOKIE_SECURE === "true",
  cookieSameSite = (process.env.COOKIE_SAME_SITE || "lax").toLowerCase(),
  sessionDays = Number.parseInt(process.env.SESSION_DAYS || "7", 10),
} = {}) {
  const config = {
    frontendOrigin: frontendOrigin.replace(/\/$/, ""),
    cookieSecure,
    cookieSameSite: ["lax", "strict", "none"].includes(cookieSameSite) ? cookieSameSite : "lax",
    sessionDays: Number.isInteger(sessionDays) && sessionDays > 0 ? sessionDays : 7,
  }
  const db = createDatabase(dbPath)
  const app = express()

  app.disable("x-powered-by")
  app.use((request, response, next) => {
    const origin = request.headers.origin
    response.vary("Origin")
    if (origin && origin !== config.frontendOrigin) {
      return sendError(response, 403, "This origin is not allowed.")
    }
    if (origin) {
      response.setHeader("Access-Control-Allow-Origin", origin)
      response.setHeader("Access-Control-Allow-Credentials", "true")
      response.setHeader("Access-Control-Allow-Headers", "Content-Type")
      response.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
    }
    if (request.method === "OPTIONS") return response.sendStatus(204)
    next()
  })
  app.use(express.json({ limit: "16kb" }))

  function createSession(accountId, response, remember = true) {
    const token = randomBytes(32).toString("base64url")
    const now = Date.now()
    const expiresAt = now + config.sessionDays * 24 * 60 * 60 * 1000
    db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(now)
    db.prepare("INSERT INTO sessions (token_hash, account_id, expires_at, created_at) VALUES (?, ?, ?, ?)")
      .run(hashToken(token), accountId, expiresAt, now)
    response.cookie(SESSION_COOKIE, token, {
      ...cookieOptions(config),
      ...(remember ? { maxAge: config.sessionDays * 24 * 60 * 60 * 1000 } : {}),
    })
  }

  function requireSession(request, response, next) {
    const token = readCookie(request, SESSION_COOKIE)
    if (!token) return sendError(response, 401, "Please sign in to continue.")
    const tokenHash = hashToken(token)
    const row = db.prepare(`
      SELECT accounts.* FROM sessions
      JOIN accounts ON accounts.id = sessions.account_id
      WHERE sessions.token_hash = ? AND sessions.expires_at > ?
    `).get(tokenHash, Date.now())
    if (!row) {
      db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash)
      return sendError(response, 401, "Your session has expired. Please sign in again.")
    }
    request.account = row
    request.sessionTokenHash = tokenHash
    next()
  }

  app.get("/api/health", (_request, response) => response.json({ status: "ok" }))

  app.post("/api/auth/register", async (request, response, next) => {
    const registration = validateRegistration(request.body ?? {})
    if (registration.error) return sendError(response, 400, registration.error)
    try {
      const { name, username, email, password, profile } = registration
      const id = randomBytes(16).toString("hex")
      const salt = randomBytes(16)
      const passwordHash = await scrypt(password, salt, PASSWORD_BYTES, SCRYPT_OPTIONS)
      db.prepare(`
        INSERT INTO accounts (id, name, email, username, profile, password_salt, password_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `).run(id, name, email, username, profile, salt.toString("hex"), passwordHash.toString("hex"), Date.now())
      const account = db.prepare("SELECT * FROM accounts WHERE id = ?").get(id)
      createSession(id, response, request.body?.remember !== false)
      return response.status(201).json({ account: publicAccount(account) })
    } catch (error) {
      if (error?.code === "SQLITE_CONSTRAINT_UNIQUE") {
        return sendError(response, 409, "An account with this email or username already exists.")
      }
      next(error)
    }
  })

  app.post("/api/auth/login", async (request, response, next) => {
    const credentials = validateLogin(request.body ?? {})
    if (credentials.error) return sendError(response, 400, credentials.error)
    try {
      const account = db.prepare(`
        SELECT * FROM accounts WHERE email = ? COLLATE NOCASE OR username = ? COLLATE NOCASE
      `).get(credentials.identifier, credentials.identifier)
      if (!account) return sendError(response, 401, "Email, username, or password doesn’t match.")
      const salt = Buffer.from(account.password_salt, "hex")
      const storedHash = Buffer.from(account.password_hash, "hex")
      const candidate = await scrypt(credentials.password, salt, storedHash.length, SCRYPT_OPTIONS)
      if (storedHash.length !== candidate.length || !timingSafeEqual(storedHash, candidate)) {
        return sendError(response, 401, "Email, username, or password doesn’t match.")
      }
      createSession(account.id, response, request.body?.remember !== false)
      return response.json({ account: publicAccount(account) })
    } catch (error) {
      next(error)
    }
  })

  app.get("/api/auth/me", requireSession, (request, response) => {
    response.json({ account: publicAccount(request.account) })
  })

  app.patch("/api/auth/profile", requireSession, (request, response) => {
    const { profile } = request.body ?? {}
    if (!PROFILES.has(profile)) return sendError(response, 400, "Choose a valid profile.")
    const normalized = normalizeProfile(profile)
    db.prepare("UPDATE accounts SET profile = ? WHERE id = ?").run(normalized, request.account.id)
    response.json({ account: publicAccount({ ...request.account, profile: normalized }) })
  })

  app.post("/api/auth/logout", (request, response) => {
    const token = readCookie(request, SESSION_COOKIE)
    if (token) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashToken(token))
    response.clearCookie(SESSION_COOKIE, cookieOptions(config))
    response.status(204).end()
  })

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

  app.locals.close = () => db.close()
  return app
}

export function startServer() {
  const app = createApp()
  const port = Number.parseInt(process.env.PORT || "8787", 10)
  const host = process.env.HOST || "127.0.0.1"
  const server = app.listen(port, host, () => {
    console.log(`MizuAlert API listening on http://${host}:${port}`)
  })
  const shutdown = () => server.close(() => {
    app.locals.close()
    process.exit(0)
  })
  process.once("SIGINT", shutdown)
  process.once("SIGTERM", shutdown)
  return server
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  startServer()
}