import pg from "pg"

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    username TEXT NOT NULL,
    profile TEXT NOT NULL DEFAULT 'standard',
    location_consent TEXT,
    location JSONB,
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  );

  CREATE UNIQUE INDEX IF NOT EXISTS accounts_email_lower_idx ON accounts (lower(email));
  CREATE UNIQUE INDEX IF NOT EXISTS accounts_username_lower_idx ON accounts (lower(username));

  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  );

  CREATE INDEX IF NOT EXISTS sessions_account_id_idx ON sessions (account_id);
  CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON sessions (expires_at);

  CREATE TABLE IF NOT EXISTS account_data (
    account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    downloads JSONB NOT NULL DEFAULT '[]'::jsonb,
    checked JSONB NOT NULL DEFAULT '[]'::jsonb,
    custom_items JSONB NOT NULL DEFAULT '{}'::jsonb,
    notifications BOOLEAN NOT NULL DEFAULT false,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  );
`

function sslFor(connectionString) {
  if (process.env.DATABASE_SSL === "false") return false
  if (process.env.DATABASE_SSL === "true") return { rejectUnauthorized: true }
  // Neon (and most hosted Postgres) require TLS; local databases usually don't.
  const host = (() => {
    try {
      return new URL(connectionString).hostname
    } catch {
      return ""
    }
  })()
  return ["localhost", "127.0.0.1", "::1", ""].includes(host) ? false : { rejectUnauthorized: true }
}

export function createPool(connectionString = process.env.DATABASE_URL) {
  if (!connectionString) {
    throw new Error("DATABASE_URL is not set. Use your Neon connection string (Dashboard → Connect).")
  }
  const pool = new pg.Pool({
    connectionString,
    ssl: sslFor(connectionString),
    max: Number.parseInt(process.env.DATABASE_POOL_MAX || "5", 10),
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000,
  })
  // Neon closes idle connections; don't crash the process when that happens.
  pool.on("error", (error) => console.error("Postgres pool error:", error.message))
  return pool
}

export async function migrate(pool) {
  await pool.query(SCHEMA)
}
