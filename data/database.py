"""
data/database.py
----------------
DatabaseManager: all SQLite3 database operations for PhishGuard.
Implements the Repository pattern — no other module writes SQL directly.
All user-supplied data uses parameterised queries (? placeholders) to prevent SQL injection.
URL and feature data is encrypted via EncryptionManager before storage.
Schema created automatically on first run (CREATE TABLE IF NOT EXISTS — idempotent).
"""

import sqlite3
import json
import csv
from datetime import datetime


class DatabaseManager:
    """
    Manages all SQLite3 database operations.
    Single point of SQL — makes security auditing and schema changes straightforward.
    """

    def __init__(self, db_path: str, enc, logger):
        """
        Initialise the database manager and create schema if needed.

        Args:
            db_path: Path to the SQLite3 database file.
                     Use ':memory:' for in-memory databases in tests.
            enc:     EncryptionManager instance for field-level encryption.
            logger:  Audit logger for recording database events.
        """
        self.db_path = db_path
        self.enc     = enc
        self.logger  = logger
        self._conn   = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row    # Rows accessible by column name
        self._conn.execute("PRAGMA journal_mode=WAL")   # Better concurrent read performance
        self._create_schema()

    def _create_schema(self) -> None:
        """
        Create database tables if they do not already exist.
        Idempotent: safe to call on an existing database with correct schema.
        CHECK constraints enforce data integrity at the database level.
        ON DELETE CASCADE removes scan_records when a user is deleted.
        """
        self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                username       TEXT    NOT NULL UNIQUE,
                password_hash  BLOB    NOT NULL,
                created_at     TEXT    NOT NULL DEFAULT (datetime('now')),
                failed_logins  INTEGER NOT NULL DEFAULT 0
                               CHECK (failed_logins >= 0),
                locked         INTEGER NOT NULL DEFAULT 0
                               CHECK (locked IN (0, 1))
            );

            CREATE TABLE IF NOT EXISTS scan_records (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                url_encrypted  TEXT    NOT NULL,
                score          REAL    NOT NULL CHECK (score >= 0 AND score <= 100),
                classification TEXT    NOT NULL
                               CHECK (classification IN ('Safe', 'Suspicious', 'Phishing')),
                features_json  TEXT    NOT NULL,
                scanned_at     TEXT    NOT NULL DEFAULT (datetime('now'))
            );

            CREATE INDEX IF NOT EXISTS idx_scan_user    ON scan_records(user_id);
            CREATE INDEX IF NOT EXISTS idx_scan_score   ON scan_records(score DESC);
            CREATE INDEX IF NOT EXISTS idx_scan_date    ON scan_records(scanned_at DESC);
        """)
        self._conn.commit()

    # ── User operations ────────────────────────────────────────────────────────

    def create_user(self, username: str, password_hash: bytes) -> int:
        """
        Insert a new user record.

        Args:
            username:      Validated username string.
            password_hash: bcrypt hash bytes.

        Returns:
            Integer ID of the newly inserted row.
        """
        cur = self._conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )
        self._conn.commit()
        return cur.lastrowid

    def get_user_by_username(self, username: str) -> dict | None:
        """
        Look up a user by username.

        Args:
            username: Username string to search.

        Returns:
            Dict with user fields, or None if not found.
        """
        row = self._conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        return dict(row) if row else None

    def get_user_by_id(self, user_id: int) -> dict | None:
        """
        Look up a user by their integer ID.

        Args:
            user_id: Integer primary key.

        Returns:
            Dict with user fields, or None if not found.
        """
        row = self._conn.execute(
            "SELECT * FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        return dict(row) if row else None

    def increment_failed_logins(self, user_id: int) -> None:
        """Increment failed login counter by 1 for a user."""
        self._conn.execute(
            "UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?",
            (user_id,),
        )
        self._conn.commit()

    def reset_failed_logins(self, user_id: int) -> None:
        """Reset failed login counter to 0 after a successful login."""
        self._conn.execute(
            "UPDATE users SET failed_logins = 0 WHERE id = ?", (user_id,)
        )
        self._conn.commit()

    def lock_account(self, user_id: int) -> None:
        """Set the locked flag to 1 for a user after MAX_FAILURES failed logins."""
        self._conn.execute(
            "UPDATE users SET locked = 1 WHERE id = ?", (user_id,)
        )
        self._conn.commit()

    def unlock_account(self, user_id: int) -> None:
        """Reset locked flag and failed_logins counter (admin action)."""
        self._conn.execute(
            "UPDATE users SET locked = 0, failed_logins = 0 WHERE id = ?", (user_id,)
        )
        self._conn.commit()

    def update_password(self, user_id: int, new_hash: bytes) -> None:
        """Update a user's stored password hash."""
        self._conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (new_hash, user_id),
        )
        self._conn.commit()

    # ── Scan record operations ─────────────────────────────────────────────────

    def save_scan(self, user_id: int, url: str, score: float,
                  classification: str, features: list) -> int:
        """
        Save a scan result to the database.
        URL is encrypted with Fernet before storage.
        Features JSON is encrypted before storage.

        Args:
            user_id:        Authenticated user's ID.
            url:            Plain URL string (will be encrypted).
            score:          Normalised risk score 0-100.
            classification: 'Safe', 'Suspicious', or 'Phishing'.
            features:       List of triggered feature dicts from the linked list.

        Returns:
            Integer ID of the new scan_record row.
        """
        url_enc      = self.enc.encrypt(url)
        features_enc = self.enc.encrypt(json.dumps(features))

        cur = self._conn.execute(
            """INSERT INTO scan_records
               (user_id, url_encrypted, score, classification, features_json)
               VALUES (?, ?, ?, ?, ?)""",
            (user_id, url_enc, score, classification, features_enc),
        )
        self._conn.commit()
        return cur.lastrowid

    def get_scans_for_user(self, user_id: int) -> list:
        """
        Retrieve all scan records for a user, ordered newest first.
        Decrypts URL and features on retrieval.

        Args:
            user_id: Authenticated user's ID.

        Returns:
            List of dicts with: id, url, score, classification, features, scanned_at.
        """
        rows = self._conn.execute(
            """SELECT id, url_encrypted, score, classification, features_json, scanned_at
               FROM scan_records WHERE user_id = ?
               ORDER BY scanned_at DESC""",
            (user_id,),
        ).fetchall()

        results = []
        for row in rows:
            try:
                url      = self.enc.decrypt(row["url_encrypted"])
                features = json.loads(self.enc.decrypt(row["features_json"]))
            except Exception:
                url      = "[decryption error]"
                features = []
            results.append({
                "id":             row["id"],
                "url":            url,
                "score":          row["score"],
                "classification": row["classification"],
                "features":       features,
                "scanned_at":     row["scanned_at"],
            })
        return results

    def delete_scan(self, scan_id: int, user_id: int) -> None:
        """
        Delete a scan record. user_id ensures users can only delete their own records.

        Args:
            scan_id: Scan record primary key.
            user_id: Owner user ID (security check — cannot delete other users' scans).
        """
        self._conn.execute(
            "DELETE FROM scan_records WHERE id = ? AND user_id = ?",
            (scan_id, user_id),
        )
        self._conn.commit()

    def export_to_csv(self, user_id: int, file_path: str) -> None:
        """
        Export all scan records for a user to a plain-text CSV file.
        URLs are decrypted before writing — the CSV is human-readable plaintext.
        This is the THIRD persistence format (database + log file + CSV).

        Args:
            user_id:   Authenticated user's ID.
            file_path: Destination CSV file path chosen by the user.
        """
        records = self.get_scans_for_user(user_id)
        with open(file_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f, fieldnames=["id", "url", "score", "classification", "scanned_at"]
            )
            writer.writeheader()
            for r in records:
                writer.writerow({
                    "id":             r["id"],
                    "url":            r["url"],
                    "score":          r["score"],
                    "classification": r["classification"],
                    "scanned_at":     r["scanned_at"],
                })

    def close(self) -> None:
        """Close the database connection cleanly."""
        self._conn.close()
