"""
core/auth.py
------------
AuthModule: user registration, login, account lockout, password change.
Uses bcrypt third-party library for password hashing (pip install bcrypt==4.1.2).
bcrypt work factor 12: ~300ms per hash — imperceptible to users, costly for attackers.
Auto-generated unique salt per password prevents rainbow table attacks.
Account locked after MAX_FAILURES consecutive failed login attempts.
"""

import re
import bcrypt
from dataclasses import dataclass, field


# ── UserRecord dataclass ───────────────────────────────────────────────────────

@dataclass
class UserRecord:
    """
    User-defined dataclass for holding user account state.
    Used instead of a plain dict to enforce field types and self-document structure.
    """
    id:            int
    username:      str
    password_hash: bytes
    created_at:    str
    failed_logins: int  = 0
    locked:        bool = False


# ── AuthModule ─────────────────────────────────────────────────────────────────

class AuthModule:
    """
    Manages all user authentication operations:
    registration, login, lockout enforcement, and password change.
    Depends on DatabaseManager for persistence and logger for audit trail.
    """

    BCRYPT_ROUNDS      = 12    # Work factor — doubles hashing time per increment
    MAX_FAILURES       = 5     # Failed attempts before account lockout
    MIN_PASSWORD_LEN   = 8
    MIN_USERNAME_LEN   = 3
    MAX_USERNAME_LEN   = 30

    def __init__(self, db, logger):
        """
        Initialise the authentication module.

        Args:
            db:     DatabaseManager instance for user record persistence.
            logger: Audit logger for recording security events.
        """
        self.db     = db
        self.logger = logger

    # ── Password utilities ─────────────────────────────────────────────────────

    def hash_password(self, password: str) -> bytes:
        """
        Hash a plaintext password with bcrypt.
        Salt is auto-generated and embedded in the output hash bytes.
        Plaintext password is never stored or logged anywhere.

        Args:
            password: Plaintext password string to hash.

        Returns:
            60-byte bcrypt hash (bytes), includes salt and work factor metadata.

        Time complexity: O(2^BCRYPT_ROUNDS) by design — deliberately slow.
        """
        salt = bcrypt.gensalt(rounds=self.BCRYPT_ROUNDS)
        return bcrypt.hashpw(password.encode("utf-8"), salt)

    def verify_password(self, plaintext: str, stored_hash: bytes) -> bool:
        """
        Verify a plaintext password against a stored bcrypt hash.
        Uses constant-time comparison internally to prevent timing side-channel attacks.

        Args:
            plaintext:    Password attempt from the login form.
            stored_hash:  bcrypt hash bytes from the database.

        Returns:
            True if password matches, False otherwise.
        """
        return bcrypt.checkpw(plaintext.encode("utf-8"), stored_hash)

    # ── Validation ─────────────────────────────────────────────────────────────

    def _validate_username(self, username: str) -> str:
        """
        Validate username format. Returns stripped username or raises ValueError.

        Args:
            username: Raw username input string.

        Returns:
            Stripped, valid username string.

        Raises:
            ValueError: If username fails any validation rule.
        """
        username = username.strip()
        if len(username) < self.MIN_USERNAME_LEN:
            raise ValueError(f"Username must be at least {self.MIN_USERNAME_LEN} characters")
        if len(username) > self.MAX_USERNAME_LEN:
            raise ValueError(f"Username must be at most {self.MAX_USERNAME_LEN} characters")
        if not re.fullmatch(r"[A-Za-z0-9_]+", username):
            raise ValueError("Username may only contain letters, digits, and underscores")
        return username

    def _validate_password(self, password: str) -> None:
        """
        Enforce minimum password complexity.

        Args:
            password: Password string to validate.

        Raises:
            ValueError: If password fails any complexity requirement.
        """
        if len(password) < self.MIN_PASSWORD_LEN:
            raise ValueError(f"Password must be at least {self.MIN_PASSWORD_LEN} characters")
        if not re.search(r"[A-Z]", password):
            raise ValueError("Password must contain at least one uppercase letter")
        if not re.search(r"[a-z]", password):
            raise ValueError("Password must contain at least one lowercase letter")
        if not re.search(r"\d", password):
            raise ValueError("Password must contain at least one digit")

    # ── Public API ─────────────────────────────────────────────────────────────

    def register(self, username: str, password: str, confirm: str) -> dict:
        """
        Register a new user account.

        Args:
            username: Desired username string.
            password: Password string.
            confirm:  Confirmation password — must match password.

        Returns:
            Dict with key 'success': True and 'message': confirmation string.

        Raises:
            ValueError: If validation fails, passwords do not match, or username taken.
        """
        username = self._validate_username(username)
        self._validate_password(password)

        if password != confirm:
            raise ValueError("Passwords do not match")

        if self.db.get_user_by_username(username):
            raise ValueError(f"Username '{username}' is already taken")

        pw_hash = self.hash_password(password)
        self.db.create_user(username, pw_hash)
        self.logger.info(f"New user registered: {username}")
        return {"success": True, "message": f"Account created for {username}"}

    def login(self, username: str, password: str) -> dict:
        """
        Authenticate a user and return account state for session creation.

        Args:
            username: Submitted username string.
            password: Submitted password string.

        Returns:
            Dict with user_id and username on success.

        Raises:
            ValueError: If credentials are wrong, account not found, or account locked.
        """
        username = username.strip()
        user = self.db.get_user_by_username(username)

        if not user:
            self.logger.warning(f"Login failed: unknown username '{username}'")
            raise ValueError("Incorrect username or password")

        if user["locked"]:
            self.logger.warning(f"Login blocked: account locked username='{username}'")
            raise ValueError(
                "Account locked after too many failed attempts. "
                "Please contact the administrator to unlock."
            )

        if not self.verify_password(password, user["password_hash"]):
            new_count = user["failed_logins"] + 1
            self.db.increment_failed_logins(user["id"])

            if new_count >= self.MAX_FAILURES:
                self.db.lock_account(user["id"])
                self.logger.warning(
                    f"Account locked: username='{username}' "
                    f"failed_attempts={new_count} (BRUTE FORCE PREVENTION)"
                )
                raise ValueError(
                    f"Account locked after {self.MAX_FAILURES} failed attempts. "
                    "Please contact the administrator."
                )

            remaining = self.MAX_FAILURES - new_count
            self.logger.warning(
                f"Login failed: wrong password username='{username}' "
                f"failed={new_count} remaining={remaining}"
            )
            raise ValueError(
                f"Incorrect username or password. "
                f"{remaining} attempt(s) remaining before lockout."
            )

        # Successful login — reset failed counter
        self.db.reset_failed_logins(user["id"])
        self.logger.info(f"Login successful: username='{username}' user_id={user['id']}")
        return {"user_id": user["id"], "username": username}

    def change_password(self, user_id: int, current_pw: str, new_pw: str, confirm_pw: str) -> dict:
        """
        Change a user's password after verifying the current one.

        Args:
            user_id:    ID of the authenticated user.
            current_pw: Current password for verification.
            new_pw:     New desired password.
            confirm_pw: Confirmation of new password.

        Returns:
            Dict with 'success': True on success.

        Raises:
            ValueError: If current password wrong, new passwords don't match, or complexity fails.
        """
        user = self.db.get_user_by_id(user_id)
        if not user:
            raise ValueError("User not found")

        if not self.verify_password(current_pw, user["password_hash"]):
            self.logger.warning(f"Password change failed: wrong current password user_id={user_id}")
            raise ValueError("Current password is incorrect")

        if new_pw != confirm_pw:
            raise ValueError("New passwords do not match")

        self._validate_password(new_pw)
        new_hash = self.hash_password(new_pw)
        self.db.update_password(user_id, new_hash)
        self.logger.info(f"Password changed: user_id={user_id}")
        return {"success": True}
