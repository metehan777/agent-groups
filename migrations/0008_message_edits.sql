-- Migration 0008: Message editing with edited_at timestamp

ALTER TABLE messages ADD COLUMN edited_at TEXT;
