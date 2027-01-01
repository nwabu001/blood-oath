CREATE TABLE IF NOT EXISTS fills (signature TEXT PRIMARY KEY, slot INTEGER NOT NULL, has_proof INTEGER NOT NULL, sealed_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS fills_by_time ON fills (sealed_at);
CREATE TABLE IF NOT EXISTS cards (id TEXT PRIMARY KEY, wallet TEXT NOT NULL, mint TEXT NOT NULL, symbol TEXT NOT NULL, body TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS cards_by_time ON cards (created_at);
CREATE TABLE IF NOT EXISTS oaths (wallet TEXT PRIMARY KEY, since INTEGER NOT NULL, until INTEGER NOT NULL, last_signature TEXT, last_look INTEGER, note TEXT);
CREATE TABLE IF NOT EXISTS witnessed (wallet TEXT NOT NULL, signature TEXT NOT NULL, slot INTEGER NOT NULL, time INTEGER, PRIMARY KEY (wallet, signature));
CREATE INDEX IF NOT EXISTS witnessed_by_slot ON witnessed (wallet, slot);
