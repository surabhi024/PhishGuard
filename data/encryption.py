"""
data/encryption.py
------------------
EncryptionManager: Fernet symmetric encryption for database field encryption.
Uses cryptography third-party library (pip install cryptography==42.0.5).
Fernet = AES-128-CBC + HMAC-SHA256 (authenticated encryption).
Key derivation: PBKDF2-HMAC-SHA256, 100,000 iterations from master secret in .env.
The HMAC component means any modification to encrypted bytes raises InvalidToken —
provides both confidentiality AND integrity (MITM tamper detection).
"""

import os
import base64
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


class EncryptionManager:
    """
    Provides encrypt() and decrypt() for database field-level encryption.
    Initialised once by AppController and shared across all database operations.
    """

    # Fixed application-level salt (not secret — the master secret provides the entropy)
    _SALT = b"PhishGuard_v1_salt_2024"

    def __init__(self, secret: bytes = None):
        """
        Derive or load the Fernet encryption key.
        If no secret is provided, reads PHISHGUARD_SECRET from the environment
        (set by loading .env on startup) or generates a new one on first run.

        Args:
            secret: Optional raw secret bytes. If None, loaded from environment.
        """
        if secret is None:
            raw_secret = os.environ.get("PHISHGUARD_SECRET")
            if raw_secret:
                secret = raw_secret.encode("utf-8")
            else:
                # First run: generate and export to environment for this process
                secret = os.urandom(32)
                os.environ["PHISHGUARD_SECRET"] = secret.hex()

        self._fernet = self._build_fernet(secret)

    def _build_fernet(self, secret: bytes) -> Fernet:
        """
        Derive a Fernet key from the master secret using PBKDF2-HMAC-SHA256.
        100,000 iterations makes key derivation slow for offline attackers.

        Args:
            secret: Master secret bytes.

        Returns:
            Fernet instance ready for encrypt/decrypt operations.
        """
        kdf = PBKDF2HMAC(
            algorithm  = hashes.SHA256(),
            length     = 32,
            salt       = self._SALT,
            iterations = 100_000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(secret))
        return Fernet(key)

    def encrypt(self, plaintext: str) -> str:
        """
        Encrypt a plaintext string and return ciphertext as a UTF-8 string.
        Stores as string so it fits in TEXT database columns.

        Args:
            plaintext: String to encrypt (e.g. a URL or feature JSON).

        Returns:
            Base64-encoded ciphertext string.
        """
        token = self._fernet.encrypt(plaintext.encode("utf-8"))
        return token.decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        """
        Decrypt a ciphertext string produced by encrypt().
        HMAC-SHA256 verification happens automatically — any modification
        to the ciphertext raises InvalidToken (MITM tamper detection).

        Args:
            ciphertext: Base64-encoded ciphertext string from encrypt().

        Returns:
            Original plaintext string.

        Raises:
            InvalidToken: If ciphertext has been modified or key is wrong.
            ValueError:   If ciphertext is malformed.
        """
        try:
            return self._fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
        except InvalidToken:
            raise InvalidToken("Decryption failed: data may have been tampered with")
        except Exception as e:
            raise ValueError(f"Decryption error: {e}")
