-- Cloudflare D1 (SQLite) schema for viraj-gurjar-portfolio backend
-- Apply locally:   npx wrangler d1 migrations apply portfolio-db --local
-- Apply staging:   npx wrangler d1 migrations apply portfolio-db-staging --remote --env staging
-- Apply prod:      npx wrangler d1 migrations apply portfolio-db --remote --env production

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 120),
  description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 800),
  category TEXT NOT NULL DEFAULT 'featured' CHECK (category IN ('featured', 'reel', 'youtube', 'client')),
  video_url TEXT,
  thumbnail_url TEXT,
  external_url TEXT,
  published INTEGER NOT NULL DEFAULT 0 CHECK (published IN (0, 1)),
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_projects_public_order
  ON projects (published, sort_order ASC, created_at DESC);

CREATE TABLE IF NOT EXISTS portfolio_settings (
  id TEXT PRIMARY KEY CHECK (id = 'main'),
  content TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  user_agent TEXT
);

CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires
  ON admin_sessions (expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0,
  window_start TEXT NOT NULL,
  locked_until TEXT
);

CREATE TABLE IF NOT EXISTS media_uploads (
  object_key TEXT PRIMARY KEY,
  expected_content_type TEXT NOT NULL,
  expected_size INTEGER NOT NULL,
  extension TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'confirmed', 'deleted')),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  confirmed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_media_uploads_status
  ON media_uploads (status, expires_at);
