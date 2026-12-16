CREATE TABLE IF NOT EXISTS members (
  member_id TEXT PRIMARY KEY,
  owner_name TEXT NOT NULL,
  store_name TEXT NOT NULL DEFAULT '',
  whatsapp TEXT NOT NULL DEFAULT '',
  expiry_date TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  invite_token_hash TEXT,
  activation_code_hash TEXT,
  invite_expires_at INTEGER,
  activated_device_hash TEXT,
  session_token_hash TEXT,
  activated_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS members_invite_token_hash_idx
  ON members (invite_token_hash);

CREATE INDEX IF NOT EXISTS members_session_token_hash_idx
  ON members (session_token_hash);
