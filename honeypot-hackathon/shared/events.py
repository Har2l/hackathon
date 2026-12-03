"""Event log: the single contract between the honeypot site and the dashboard.

Every row in `events` is one thing that happened. Both apps only talk to each
other through this table, so they can be developed (and run) independently.
"""
import json
import sqlite3
from datetime import datetime, timezone

import config

# The five attacks we detect
ATTACK_TYPES = ("brute_force", "sqli", "path_traversal", "idor", "cookie_tampering")

# Everything else we log
OTHER_TYPES = ("login_failed", "login_success", "decoy_action", "beacon")

SEVERITY = {
    "login_failed": "info",
    "login_success": "info",
    "brute_force": "medium",
    "sqli": "high",
    "path_traversal": "high",
    "idor": "high",
    "cookie_tampering": "high",
    "decoy_action": "critical",   # attacker is inside the decoy
    "beacon": "critical",         # bait file phoned home (recv.py)
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,          -- ISO 8601, UTC
    event_type  TEXT NOT NULL,          -- see ATTACK_TYPES / OTHER_TYPES
    severity    TEXT NOT NULL,
    ip          TEXT,
    method      TEXT,
    path        TEXT,
    user_agent  TEXT,
    session_id  TEXT,
    username    TEXT,
    password    TEXT,
    evidence    TEXT                    -- JSON: what triggered the detection
);
CREATE INDEX IF NOT EXISTS idx_events_ip   ON events(ip);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
"""


def connect(readonly=False):
    if readonly:
        conn = sqlite3.connect(f"file:{config.DB_PATH}?mode=ro", uri=True, timeout=5)
    else:
        conn = sqlite3.connect(config.DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect() as conn:
        conn.execute("PRAGMA journal_mode=WAL")  # dashboard can read while site writes
        conn.executescript(SCHEMA)


def _clip(value):
    if value is None:
        return None
    value = str(value)
    return value[: config.MAX_FIELD_LEN]


def log_event(event_type, *, ip=None, method=None, path=None, user_agent=None,
              session_id=None, username=None, password=None, evidence=None):
    """Insert one event. Always parameterized: attacker input never touches SQL text."""
    row = (
        datetime.now(timezone.utc).isoformat(timespec="seconds"),
        event_type,
        SEVERITY.get(event_type, "info"),
        _clip(ip), _clip(method), _clip(path), _clip(user_agent), _clip(session_id),
        _clip(username), _clip(password),
        _clip(json.dumps(evidence or {}, ensure_ascii=False)),
    )
    with connect() as conn:
        conn.execute(
            "INSERT INTO events (ts, event_type, severity, ip, method, path, user_agent,"
            " session_id, username, password, evidence)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            row,
        )
