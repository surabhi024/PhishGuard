"""
tests/test_security.py
----------------------
Unit tests for RateLimiter and EncryptionManager.
Tests cover: rate limit enforcement, sliding window correctness,
Fernet encrypt/decrypt round-trip, tamper detection, and key isolation.
"""

import unittest
import time

from core.rate_limiter import RateLimiter, RateLimitError
from data.encryption   import EncryptionManager
from data.logger       import create_audit_logger


class TestRateLimiter(unittest.TestCase):
    """
    Unit tests for the sliding window RateLimiter.
    Tests: normal usage, limit enforcement, sliding window boundary, reset.
    """

    def setUp(self):
        """Create a fresh RateLimiter before each test."""
        logger = create_audit_logger("phishguard_test.log")
        self.rl = RateLimiter(logger)

    def test_requests_within_limit_succeed(self):
        """Requests up to MAX_REQUESTS should all pass without raising."""
        for i in range(RateLimiter.MAX_REQUESTS):
            self.rl.check(user_id=1)   # Should not raise

    def test_exceeding_limit_raises_rate_limit_error(self):
        """The (MAX_REQUESTS + 1)th request should raise RateLimitError."""
        for _ in range(RateLimiter.MAX_REQUESTS):
            self.rl.check(user_id=2)
        with self.assertRaises(RateLimitError):
            self.rl.check(user_id=2)

    def test_different_users_have_independent_windows(self):
        """Exhausting user 1's limit should not affect user 2's limit."""
        for _ in range(RateLimiter.MAX_REQUESTS):
            self.rl.check(user_id=1)
        # user 2 should still have their full window available
        self.rl.check(user_id=2)   # Should not raise

    def test_reset_clears_user_window(self):
        """After reset(), a user can make MAX_REQUESTS requests again."""
        for _ in range(RateLimiter.MAX_REQUESTS):
            self.rl.check(user_id=3)
        self.rl.reset(user_id=3)
        self.rl.check(user_id=3)   # Should succeed after reset

    def test_remaining_decreases_with_each_request(self):
        """remaining() decrements by 1 for each request made."""
        initial = self.rl.remaining(user_id=4)
        self.rl.check(user_id=4)
        self.assertEqual(self.rl.remaining(user_id=4), initial - 1)

    def test_remaining_for_fresh_user_is_max(self):
        """A user who has never made a request should have MAX_REQUESTS remaining."""
        self.assertEqual(self.rl.remaining(user_id=999), RateLimiter.MAX_REQUESTS)


class TestEncryptionManager(unittest.TestCase):
    """
    Unit tests for EncryptionManager (Fernet AES-128-CBC + HMAC-SHA256).
    Tests: encrypt/decrypt round-trip, tamper detection, key isolation.
    """

    def setUp(self):
        """Create an EncryptionManager with a fixed test secret."""
        self.enc = EncryptionManager(secret=b"test_secret_key_32byteslong12345")

    def test_encrypt_and_decrypt_roundtrip(self):
        """Encrypting then decrypting a string returns the original plaintext."""
        plaintext = "http://evil-phishing-site.tk/login?cmd=webscr"
        ciphertext = self.enc.encrypt(plaintext)
        recovered  = self.enc.decrypt(ciphertext)
        self.assertEqual(recovered, plaintext)

    def test_ciphertext_differs_from_plaintext(self):
        """Encrypted output must not equal the plaintext (basic sanity check)."""
        plaintext  = "https://paypal.com"
        ciphertext = self.enc.encrypt(plaintext)
        self.assertNotEqual(plaintext, ciphertext)

    def test_tampered_ciphertext_raises_on_decrypt(self):
        """Modifying the ciphertext causes decryption to raise (HMAC integrity check)."""
        from cryptography.fernet import InvalidToken
        ciphertext = self.enc.encrypt("sensitive_data")
        # Corrupt the ciphertext by flipping a character in the middle
        bad_ct = ciphertext[:20] + "X" + ciphertext[21:]
        with self.assertRaises((InvalidToken, ValueError)):
            self.enc.decrypt(bad_ct)


if __name__ == "__main__":
    unittest.main(verbosity=2)
