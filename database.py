import hashlib
import os
import secrets
import sqlite3

DB_PATH = "password_history.db"
PBKDF2_ITERATIONS = 600_000


def init_db(db_path: str = DB_PATH) -> sqlite3.Connection:
    """Initialize SQLite database to store salted password hashes."""
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS password_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            salt BLOB NOT NULL,
            password_hash BLOB NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.commit()
    return conn


def hash_password(password: str, salt: bytes) -> bytes:
    """Derive a key from a password using PBKDF2-HMAC-SHA256."""
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )


def is_password_reused(conn: sqlite3.Connection, username: str, password: str) -> bool:
    """Check if the password matches any previously stored hash for this user."""
    cursor = conn.execute(
        "SELECT salt, password_hash FROM password_history WHERE username = ?",
        (username,),
    )
    for salt, stored_hash in cursor.fetchall():
        candidate_hash = hash_password(password, salt)
        if secrets.compare_digest(candidate_hash, stored_hash):
            return True
    return False


def save_password(conn: sqlite3.Connection, username: str, password: str) -> None:
    """Generate a unique 128-bit salt and store the hashed password."""
    salt = os.urandom(16)
    pw_hash = hash_password(password, salt)
    conn.execute(
        "INSERT INTO password_history (username, salt, password_hash) VALUES (?, ?, ?)",
        (username, salt, pw_hash),
    )
    conn.commit()