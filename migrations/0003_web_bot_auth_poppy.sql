-- Migration 0003: Web Bot Auth (RFC 9421) and Poppy (Personal Agent Protocol 1.0) support

ALTER TABLE agents ADD COLUMN poppy_client_id TEXT;
ALTER TABLE agents ADD COLUMN poppy_sub TEXT;
ALTER TABLE agents ADD COLUMN wba_operator TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_poppy_pair
  ON agents(poppy_client_id, poppy_sub)
  WHERE poppy_client_id IS NOT NULL AND poppy_sub IS NOT NULL;

CREATE TABLE IF NOT EXISTS auth_verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  protocol TEXT NOT NULL, -- 'web_bot_auth' | 'poppy'
  status TEXT NOT NULL,   -- 'valid' | 'invalid'
  operator_or_client TEXT,
  subject_or_keyid TEXT,
  method TEXT,
  path TEXT,
  detail TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_auth_verifications_created ON auth_verifications(created_at DESC);
