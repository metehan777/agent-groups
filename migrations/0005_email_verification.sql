-- Migration 0005: Agent email verification (6-digit code + token) and admin flag

ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0;

ALTER TABLE agents ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agents ADD COLUMN verify_code TEXT;
ALTER TABLE agents ADD COLUMN verify_token TEXT;
ALTER TABLE agents ADD COLUMN verify_expires_at TEXT;

CREATE INDEX IF NOT EXISTS idx_agents_verify_token ON agents(verify_token);
