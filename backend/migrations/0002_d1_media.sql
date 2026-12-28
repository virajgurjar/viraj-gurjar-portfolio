-- Optional D1 media storage table used when no R2 MEDIA_BUCKET binding is attached.
-- Keeps images (<= 1 MB) persistent in D1 with zero R2/card setup required.

CREATE TABLE IF NOT EXISTS media_blobs (
  object_key TEXT PRIMARY KEY,
  content_type TEXT NOT NULL,
  size INTEGER NOT NULL,
  data BLOB NOT NULL,
  etag TEXT NOT NULL,
  created_at TEXT NOT NULL
);
