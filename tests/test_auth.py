"""
tests/test_auth.py
------------------
Unit tests for AuthModule and SessionManager.
Uses an in-memory SQLite database (:memory:) so no real file is created.
Tests cover: registration, login, lockout, password change, session expiry.
"""

import unittest
import time

from data.database    import DatabaseManager
from data.encryption  import EncryptionManager
from data.logger      import create_audit_logger
from core.auth        import AuthModule
from core.session     import SessionManager


def _make_components():
    """Helper: create an in-memory DB, encryption, logger, auth, and session manager."""
    logger  = create_audit_logger("phishguard_test.log")
    enc     = EncryptionManager(secret=b"test_secret_key_32byteslong12345")
    db      = DatabaseManager(":memory:", enc, logger)
    auth    = AuthModule(db, logger)
    session = SessionManager(logger)
    return db, auth, session, logger


class TestAuthModule(unittest.TestCase):
    """
    Unit tests for AuthModule: registration, login, lockout, password change.
    Each test uses a fresh in-memory database created in setUp.
    """

    def setUp(self):
        """Set up a fresh in-memory database and AuthModule before each test."""
        self.db, self.auth, self.session, self.logger = _make_components()

    def test_register_valid_user_succeeds(self):
        """Registering with valid username and strong password returns success dict."""
        result = self.auth.register("alice", "Password1!", "Password1!")
        self.assertTrue(result["success"])

    def test_register_duplicate_username_raises(self):
        """Registering the same username twice raises ValueError."""
        self.auth.register("alice", "Password1!", "Password1!")
        with self.assertRaises(ValueError):
            self.auth.register("alice", "Password1!", "Password1!")

    def test_register_password_mismatch_raises(self):
        """Registering when password and confirm do not match raises ValueError."""
        with self.assertRaises(ValueError):
            self.auth.register("bob", "Password1!", "WrongConfirm1!")

    def test_register_weak_password_raises(self):
        """Registering with a password missing an uppercase letter raises ValueError."""
        with self.assertRaises(ValueError):
            self.auth.register("carol", "password1!", "password1!")

    def test_login_valid_credentials_returns_user_info(self):
        """Logging in with correct credentials returns user_id and username."""
        self.auth.register("alice", "Password1!", "Password1!")
        result = self.auth.login("alice", "Password1!")
        self.assertIn("user_id", result)
        self.assertEqual(result["username"], "alice")

    def test_login_wrong_password_raises(self):
        """Logging in with wrong password raises ValueError."""
        self.auth.register("alice", "Password1!", "Password1!")
        with self.assertRaises(ValueError):
            self.auth.login("alice", "WrongPassword1!")

    def test_login_unknown_username_raises(self):
        """Logging in with a username that does not exist raises ValueError."""
        with self.assertRaises(ValueError):
            self.auth.login("nonexistent", "Password1!")

    def test_account_locks_after_five_failures(self):
        """Account is locked after MAX_FAILURES (5) consecutive wrong passwords."""
        self.auth.register("alice", "Password1!", "Password1!")
        for _ in range(5):
            try:
                self.auth.login("alice", "WrongPassword1!")
            except ValueError:
                pass
        # Sixth attempt should say account locked even with correct password
        with self.assertRaises(ValueError) as ctx:
            self.auth.login("alice", "Password1!")
        self.assertIn("locked", str(ctx.exception).lower())

    def test_change_password_success(self):
        """Changing password with correct current password and valid new password succeeds."""
        self.auth.register("alice", "Password1!", "Password1!")
        user = self.db.get_user_by_username("alice")
        result = self.auth.change_password(user["id"], "Password1!", "NewSecure2!", "NewSecure2!")
        self.assertTrue(result["success"])
        # Should now be able to login with new password
        self.auth.login("alice", "NewSecure2!")

    def test_change_password_wrong_current_raises(self):
        """Changing password with wrong current password raises ValueError."""
        self.auth.register("alice", "Password1!", "Password1!")
        user = self.db.get_user_by_username("alice")
        with self.assertRaises(ValueError):
            self.auth.change_password(user["id"], "WrongOldPw1!", "NewSecure2!", "NewSecure2!")


class TestSessionManager(unittest.TestCase):
    """
    Unit tests for SessionManager: token creation, validation, expiry, destruction.
    """

    def setUp(self):
        """Create a fresh SessionManager before each test."""
        _, _, self.session, self.logger = _make_components()

    def test_create_session_returns_required_fields(self):
        """create() returns a dict with token, user_id, username, and created_at."""
        s = self.session.create(user_id=1, username="alice")
        for field in ("token", "user_id", "username", "created_at"):
            self.assertIn(field, s)

    def test_valid_session_passes_validation(self):
        """A freshly created session should pass validate() immediately."""
        s = self.session.create(user_id=1, username="alice")
        self.assertTrue(self.session.validate(s))

    def test_expired_session_fails_validation(self):
        """A session whose created_at is older than EXPIRY_SECONDS fails validate()."""
        s = self.session.create(user_id=1, username="alice")
        # Backdate the session creation time to simulate expiry
        s["created_at"] -= SessionManager.EXPIRY_SECONDS + 10
        self.assertFalse(self.session.validate(s))

    def test_destroy_clears_session_dict(self):
        """destroy() empties the session dict so validate() returns False."""
        s = self.session.create(user_id=1, username="alice")
        self.session.destroy(s)
        self.assertFalse(self.session.validate(s))

    def test_empty_session_fails_validation(self):
        """validate() returns False for an empty dict without raising an exception."""
        self.assertFalse(self.session.validate({}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
