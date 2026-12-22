-- TG Assistant: multi-user registration
CREATE TABLE IF NOT EXISTS bot_users (
  telegram_user_id TEXT PRIMARY KEY,
  private_chat_id TEXT NOT NULL,
  username TEXT,
  first_name TEXT,
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bot_users_private_chat_id ON bot_users(private_chat_id);
