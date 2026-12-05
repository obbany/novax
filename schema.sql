-- NovaX — SQLite schema (WAL mode is enabled at runtime)

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    country_iso   TEXT NOT NULL DEFAULT '',
    country_code  TEXT NOT NULL DEFAULT '',
    phone         TEXT NOT NULL UNIQUE,          -- full international digits, e.g. 8801XXXXXXXXX
    password_hash TEXT NOT NULL,
    balance       REAL NOT NULL DEFAULT 0,
    total_earned  REAL NOT NULL DEFAULT 0,
    referral_code TEXT UNIQUE,
    referred_by   INTEGER,
    is_admin      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    last_login    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_users_ref ON users (referred_by);

CREATE TABLE IF NOT EXISTS tasks (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    title  TEXT NOT NULL,
    desc   TEXT NOT NULL DEFAULT '',
    icon   TEXT NOT NULL DEFAULT 'star',
    reward REAL NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS task_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL,
    task_id    INTEGER NOT NULL,
    reward     REAL NOT NULL,
    day        TEXT NOT NULL,                  -- YYYY-MM-DD (server date)
    created_at INTEGER NOT NULL,
    UNIQUE (user_id, task_id, day)
);

CREATE TABLE IF NOT EXISTS vips (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    name   TEXT NOT NULL,
    price  REAL NOT NULL,
    daily  REAL NOT NULL,                      -- reward per claim
    days   INTEGER NOT NULL,                   -- total claims allowed
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS user_vips (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL,
    vip_id     INTEGER NOT NULL,
    name       TEXT NOT NULL,
    price      REAL NOT NULL,
    daily      REAL NOT NULL,
    days       INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    last_claim INTEGER NOT NULL DEFAULT 0,
    active     INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_uv_user ON user_vips (user_id, active);

CREATE TABLE IF NOT EXISTS txns (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL,
    type       TEXT NOT NULL,                  -- signup|referral|task|vip_buy|vip_claim|deposit|withdraw|refund
    amount     REAL NOT NULL,
    status     TEXT NOT NULL DEFAULT 'approved', -- pending|approved|rejected
    method     TEXT DEFAULT '',
    account    TEXT DEFAULT '',
    note       TEXT DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tx_user ON txns (user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_tx_status ON txns (status, type);

CREATE TABLE IF NOT EXISTS settings (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);
