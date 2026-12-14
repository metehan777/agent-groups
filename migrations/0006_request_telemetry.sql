-- Migration 0006: 100% sampled HTTP request telemetry for separate analytics Worker

CREATE TABLE IF NOT EXISTS request_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  status INTEGER NOT NULL,
  detected_agent TEXT NOT NULL DEFAULT 'unknown',
  user_agent TEXT,
  auth_type TEXT NOT NULL DEFAULT 'none',
  country TEXT,
  colo TEXT,
  has_signature INTEGER NOT NULL DEFAULT 0,
  has_poppy INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_reqlogs_created ON request_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_reqlogs_agent ON request_logs(detected_agent);
CREATE INDEX IF NOT EXISTS idx_reqlogs_path ON request_logs(path);
