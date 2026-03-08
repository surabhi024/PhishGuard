"""
tests/test_integration.py
-------------------------
Integration tests for complete PhishGuard user workflows.
Uses AppController with an in-memory SQLite database.
Tests verify that all components (auth, session, detector, database, rate limiter)
work correctly together in realistic end-to-end scenarios.
Each test starts with a fresh AppController — no state leaks between tests.
"""

import unittest

from core.controller  import AppController


def _make_controller() -> AppController:
    """Create an AppController with in-memory DB and test log path."""
    ctrl = AppController(db_path=":memory:", log_path="phishguard_test.log")
    return ctrl


class TestFullWorkflowIntegration(unittest.TestCase):
    """
    Integration tests for complete user workflows.
    Each test creates its own controller to ensure full isolation.
    """

    def test_register_login_scan_save_retrieve(self):
        """
        Full happy-path workflow: register → login → scan URL → save result → retrieve history.
        Verifies all components work together end-to-end.
        """
        ctrl = _make_controller()

        # Register
        ctrl.register("alice", "Password1!", "Password1!")

        # Login
        result = ctrl.login("alice", "Password1!")
        self.assertTrue(result["success"])

        # Scan a phishing URL
        scan = ctrl.scan_url("http://paypal.secure-verify.tk/webscr/login")
        self.assertIn("score", scan)
        self.assertIn("classification", scan)
        self.assertGreater(scan["score"], 0)

        # Save the result
        save_result = ctrl.save_scan(scan)
        self.assertTrue(save_result["success"])
        self.assertIn("scan_id", save_result)

        # Retrieve history — should have exactly one record
        history = ctrl.get_history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["classification"], scan["classification"])

    def test_login_with_wrong_password_fails(self):
        """
        Logging in with an incorrect password raises ValueError.
        Verifies the authentication layer correctly rejects bad credentials.
        """
        ctrl = _make_controller()
        ctrl.register("bob", "Password1!", "Password1!")
        with self.assertRaises(ValueError):
            ctrl.login("bob", "WrongPassword!")

    def test_duplicate_registration_raises_valueerror(self):
        """
        Attempting to register the same username twice raises ValueError.
        Verifies uniqueness constraint propagates correctly from DB to controller.
        """
        ctrl = _make_controller()
        ctrl.register("carol", "Password1!", "Password1!")
        with self.assertRaises(ValueError):
            ctrl.register("carol", "Password1!", "Password1!")

    def test_account_locks_after_five_failed_logins(self):
        """
        After 5 consecutive failed logins the account is locked.
        Even the correct password should then be rejected.
        """
        ctrl = _make_controller()
        ctrl.register("dave", "Password1!", "Password1!")

        for _ in range(5):
            try:
                ctrl.login("dave", "WrongPassword!")
            except ValueError:
                pass

        with self.assertRaises(ValueError) as ctx:
            ctrl.login("dave", "Password1!")
        self.assertIn("locked", str(ctx.exception).lower())

    def test_rate_limiter_blocks_excessive_scans(self):
        """
        After MAX_REQUESTS scans in a single window, the next scan raises RateLimitError.
        Verifies the sliding window rate limiter integrates correctly with the controller.
        """
        from core.rate_limiter import RateLimitError
        ctrl = _make_controller()
        ctrl.register("eve", "Password1!", "Password1!")
        ctrl.login("eve", "Password1!")

        # Exhaust the rate limit
        for _ in range(ctrl.limiter.MAX_REQUESTS):
            ctrl.scan_url("https://google.com")

        # Next scan should be blocked
        with self.assertRaises(RateLimitError):
            ctrl.scan_url("https://google.com")

    def test_scan_without_valid_session_raises_runtime_error(self):
        """
        Calling scan_url() before logging in raises RuntimeError.
        Verifies the session gate in AppController works correctly.
        """
        ctrl = _make_controller()
        with self.assertRaises(RuntimeError):
            ctrl.scan_url("https://google.com")


if __name__ == "__main__":
    unittest.main(verbosity=2)
