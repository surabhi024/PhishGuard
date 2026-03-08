"""
tests/test_database.py
----------------------
Unit tests for DatabaseManager using an in-memory SQLite database.
Tests cover: user CRUD, scan save/retrieve/delete, CSV export,
encryption round-trip, and lockout persistence.
"""

import unittest
import os
import tempfile

from data.database    import DatabaseManager
from data.encryption  import EncryptionManager
from data.logger      import create_audit_logger


def _make_db():
    """Helper: create a fresh in-memory DatabaseManager with test encryption."""
    logger = create_audit_logger("phishguard_test.log")
    enc    = EncryptionManager(secret=b"test_secret_key_32byteslong12345")
    return DatabaseManager(":memory:", enc, logger)


class TestDatabaseManager(unittest.TestCase):
    """
    Unit tests for DatabaseManager.
    Uses :memory: database — no files created on disk during tests.
    """

    def setUp(self):
        """Create a fresh in-memory database before each test."""
        self.db = _make_db()

    def test_create_user_and_retrieve_by_username(self):
        """Creating a user and retrieving by username returns the correct record."""
        uid = self.db.create_user("alice", b"hashed_password_bytes")
        self.assertIsInstance(uid, int)
        user = self.db.get_user_by_username("alice")
        self.assertIsNotNone(user)
        self.assertEqual(user["username"], "alice")

    def test_get_user_by_username_missing_returns_none(self):
        """Querying for a username that does not exist returns None."""
        result = self.db.get_user_by_username("nobody")
        self.assertIsNone(result)

    def test_increment_and_reset_failed_logins(self):
        """incrementing and resetting failed_logins counter works correctly."""
        uid = self.db.create_user("bob", b"hash")
        self.db.increment_failed_logins(uid)
        self.db.increment_failed_logins(uid)
        user = self.db.get_user_by_id(uid)
        self.assertEqual(user["failed_logins"], 2)
        self.db.reset_failed_logins(uid)
        user = self.db.get_user_by_id(uid)
        self.assertEqual(user["failed_logins"], 0)

    def test_lock_and_confirm_locked_state(self):
        """lock_account sets locked=1 and it is persisted correctly."""
        uid = self.db.create_user("carol", b"hash")
        self.db.lock_account(uid)
        user = self.db.get_user_by_id(uid)
        self.assertTrue(bool(user["locked"]))

    def test_save_scan_and_retrieve_decrypts_correctly(self):
        """Saving a scan and retrieving it returns the original decrypted URL."""
        uid = self.db.create_user("alice", b"hash")
        features = [{"name": "ip_as_host", "weight": 3.0, "contribution": 3.0, "value": 1}]
        scan_id = self.db.save_scan(uid, "http://evil.tk/login", 85.0, "Phishing", features)
        self.assertIsInstance(scan_id, int)

        records = self.db.get_scans_for_user(uid)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["url"], "http://evil.tk/login")
        self.assertEqual(records[0]["classification"], "Phishing")

    def test_delete_scan_removes_record(self):
        """Deleting a scan record means it no longer appears in get_scans_for_user."""
        uid = self.db.create_user("alice", b"hash")
        scan_id = self.db.save_scan(uid, "http://test.com", 20.0, "Safe", [])
        self.db.delete_scan(scan_id, uid)
        records = self.db.get_scans_for_user(uid)
        self.assertEqual(len(records), 0)

    def test_delete_scan_wrong_user_does_not_delete(self):
        """Attempting to delete another user's scan does nothing (security check)."""
        uid1 = self.db.create_user("alice", b"hash")
        uid2 = self.db.create_user("bob", b"hash")
        scan_id = self.db.save_scan(uid1, "http://test.com", 20.0, "Safe", [])
        self.db.delete_scan(scan_id, uid2)   # Wrong user_id — should be ignored
        records = self.db.get_scans_for_user(uid1)
        self.assertEqual(len(records), 1)    # Still there

    def test_export_to_csv_creates_readable_file(self):
        """Exporting to CSV creates a file with correct headers and decrypted URLs."""
        uid = self.db.create_user("alice", b"hash")
        self.db.save_scan(uid, "http://phishing.tk", 75.0, "Phishing", [])
        self.db.save_scan(uid, "https://google.com", 10.0, "Safe", [])

        with tempfile.NamedTemporaryFile(suffix=".csv", delete=False, mode="w") as f:
            csv_path = f.name

        try:
            self.db.export_to_csv(uid, csv_path)
            with open(csv_path, "r", encoding="utf-8") as f:
                content = f.read()
            self.assertIn("url", content)
            self.assertIn("phishing.tk", content)
            self.assertIn("google.com", content)
        finally:
            os.unlink(csv_path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
