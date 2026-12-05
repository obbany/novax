# -*- coding: utf-8 -*-
"""SQLite data layer — zero ORM overhead, WAL mode, per-request connections."""
import os
import sqlite3
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "app.db")

DEFAULT_SETTINGS = {
    "app_name":        "NovaX",
    "currency":        "৳",
    "signup_bonus":    "100",
    "referral_bonus":  "50",
    "min_deposit":     "100",
    "min_withdraw":    "500",
    "deposit_bkash":   "01XXXXXXXXX",
    "deposit_nagad":   "01XXXXXXXXX",
    "deposit_usdt":    "TRC20-ADDRESS-HERE",
}

DEFAULT_TASKS = [
    ("Daily Check-in",   "Open the app and check in once a day.",      "calendar", 10),
    ("Watch Video Ad",   "Watch a short video ad till the end.",       "play",     15),
    ("Share & Earn",     "Share your invite link with friends.",       "share",    20),
    ("Complete Survey",  "Answer a quick 3-question survey.",          "list",     30),
]

DEFAULT_VIPS = [
    ("Bronze",   500,    50,   30),
    ("Silver",   1500,   175,  30),
    ("Gold",     5000,   620,  30),
    ("Platinum", 15000,  2000, 30),
]


def connect() -> sqlite3.Connection:
    os.makedirs(DATA_DIR, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=5000")
    return con


def init_db() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    con = connect()
    with open(os.path.join(BASE_DIR, "schema.sql"), encoding="utf-8") as fh:
        con.executescript(fh.read())

    if con.execute("SELECT COUNT(*) c FROM settings").fetchone()["c"] == 0:
        con.executemany(
            "INSERT OR REPLACE INTO settings (k, v) VALUES (?, ?)",
            list(DEFAULT_SETTINGS.items()),
        )
    if con.execute("SELECT COUNT(*) c FROM tasks").fetchone()["c"] == 0:
        con.executemany(
            "INSERT INTO tasks (title, desc, icon, reward) VALUES (?,?,?,?)",
            DEFAULT_TASKS,
        )
    if con.execute("SELECT COUNT(*) c FROM vips").fetchone()["c"] == 0:
        con.executemany(
            "INSERT INTO vips (name, price, daily, days) VALUES (?,?,?,?)",
            DEFAULT_VIPS,
        )
    con.commit()
    con.close()


def get_setting(con: sqlite3.Connection, key: str, default: str = "") -> str:
    row = con.execute("SELECT v FROM settings WHERE k=?", (key,)).fetchone()
    return row["v"] if row else default


def txn(con: sqlite3.Connection, user_id: int, ttype: str, amount: float,
        status: str = "approved", method: str = "", account: str = "", note: str = "") -> None:
    con.execute(
        "INSERT INTO txns (user_id, type, amount, status, method, account, note, created_at)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (user_id, ttype, amount, status, method, account, note, int(time.time())),
    )
