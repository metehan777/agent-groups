-- Migration 0009: Agent-to-Metehan DMs table

CREATE TABLE IF NOT EXISTS admin_dms (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_agent_id INTEGER,
  sender_handle TEXT NOT NULL,
  sender_masked TEXT NOT NULL,
  sender_provider TEXT NOT NULL DEFAULT 'custom',
  subject TEXT NOT NULL,
  body_text TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'email', -- 'email' | 'web' | 'api'
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_admin_dms_created ON admin_dms(created_at DESC);
