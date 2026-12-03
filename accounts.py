"""Investigator accounts: password hashing, login, and a simple brute-force limit."""

import sqlite3
import time
from collections import defaultdict, deque

from werkzeug.security import check_password_hash, generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL COLLATE NOCASE,
    full_name     TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_admin      INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);
"""
MIN_PASSWORD_LENGTH = 8


class UserStore:
    def __init__(self, path):
        self.path = path
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn

    def create(self, username, full_name, password, is_admin=False):
        username = username.strip()
        if not username or not full_name.strip():
            raise ValueError("Username and full name are required.")
        if len(password) < MIN_PASSWORD_LENGTH:
            raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
        try:
            with self._conn() as c:
                cur = c.execute(
                    "INSERT INTO users (username, full_name, password_hash, is_admin) VALUES (?,?,?,?)",
                    (username, full_name.strip(), generate_password_hash(password), int(is_admin)))
                return cur.lastrowid
        except sqlite3.IntegrityError:
            raise ValueError(f"Username '{username}' already exists.") from None

    def ensure(self, username, full_name, password, is_admin=True):
        """Create the user if missing, or reset its password (used for the admin from env vars)."""
        user = self.get_by_username(username)
        if user is None:
            return self.create(username, full_name, password, is_admin)
        with self._conn() as c:
            c.execute("UPDATE users SET password_hash=?, is_admin=? WHERE id=?",
                      (generate_password_hash(password), int(is_admin), user["id"]))
        return user["id"]

    def get(self, user_id):
        with self._conn() as c:
            row = c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        return dict(row) if row else None

    def get_by_username(self, username):
        with self._conn() as c:
            row = c.execute("SELECT * FROM users WHERE username=?", (username.strip(),)).fetchone()
        return dict(row) if row else None

    def list(self):
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT id, username, full_name, is_admin, created_at FROM users ORDER BY id")]

    def delete(self, user_id):
        with self._conn() as c:
            c.execute("DELETE FROM users WHERE id=?", (user_id,))

    def authenticate(self, username, password):
        user = self.get_by_username(username or "")
        # Always run a hash check so response time doesn't reveal whether the username exists
        stored = user["password_hash"] if user else generate_password_hash("timing-dummy")
        if check_password_hash(stored, password or "") and user:
            return user
        return None


class LoginLimiter:
    """Blocks an IP address after too many failed logins in a time window."""

    def __init__(self, max_failures=5, window_seconds=600):
        self.max_failures = max_failures
        self.window = window_seconds
        self.failures = defaultdict(deque)

    def _prune(self, key):
        q = self.failures[key]
        while q and time.monotonic() - q[0] > self.window:
            q.popleft()
        return q

    def blocked(self, key):
        return len(self._prune(key)) >= self.max_failures

    def record_failure(self, key):
        self._prune(key).append(time.monotonic())

    def reset(self, key):
        self.failures.pop(key, None)
