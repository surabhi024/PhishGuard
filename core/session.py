"""
core/session.py
---------------
SessionManager: creates, validates, and destroys authenticated sessions.
Replay attack prevention: tokens expire after EXPIRY_SECONDS (default 1800s / 30 min).
Token entropy: 256 bits via secrets.token_hex(32) — brute-force computationally infeasible.
"""

import secrets
import time


class SessionManager:
    """
    Manages session token lifecycle for authenticated PhishGuard users.
    All session state is held in memory — nothing written to disk.
    """

    EXPIRY_SECONDS = 1800   # 30 minutes

    def __init__(self, logger):
        """
        Initialise the session manager.

        Args:
            logger: Audit logger for recording session events.
        """
        self.logger = logger

    def create(self, user_id: int, username: str) -> dict:
        """
        Create a new authenticated session with a cryptographically secure token.

        Args:
            user_id:  Database user ID from the users table.
            username: Username string for display in the GUI header.

        Returns:
            Session dict containing token, user_id, username, created_at timestamp.
        """
        session = {
            "user_id":    user_id,
            "username":   username,
            "token":      secrets.token_hex(32),   # 256-bit cryptographic token
            "created_at": time.time(),              # Unix timestamp for expiry check
        }
        self.logger.info(f"Session created: user_id={user_id} username={username}")
        return session

    def validate(self, session: dict) -> bool:
        """
        Validate a session: check structure and enforce token expiry.
        An expired token is REJECTED even if its value is correct.
        This is the core replay attack prevention mechanism:
        a captured token is useless after EXPIRY_SECONDS seconds.

        Args:
            session: Session dict to validate.

        Returns:
            True if session is valid and unexpired. False otherwise.

        Side effect:
            Clears expired session dict in-place to prevent further use.
        """
        if not session or "token" not in session or "created_at" not in session:
            self.logger.warning("Session validation failed: missing required fields")
            return False

        age_seconds = time.time() - session["created_at"]
        if age_seconds > self.EXPIRY_SECONDS:
            uid = session.get("user_id", "?")
            self.logger.warning(
                f"Expired session rejected: user_id={uid} "
                f"age={age_seconds:.0f}s limit={self.EXPIRY_SECONDS}s (REPLAY PREVENTION)"
            )
            session.clear()    # Invalidate in-place — prevents further use anywhere
            return False

        return True

    def destroy(self, session: dict) -> None:
        """
        Explicitly destroy a session on user logout.
        Clears the dict in-place so any references held elsewhere are also invalidated.

        Args:
            session: Session dict to destroy.
        """
        uid = session.get("user_id", "?")
        session.clear()
        self.logger.info(f"Session destroyed: user_id={uid} (logout)")
