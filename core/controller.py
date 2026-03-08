"""
core/controller.py
------------------
AppController: single gateway between the presentation layer (GUI) and all
business logic and data layer components.
The GUI calls controller methods only — it never imports from core or data directly.
This ensures the three-layer architecture boundary is enforced.
"""

from core.auth        import AuthModule
from core.session     import SessionManager
from core.rate_limiter import RateLimiter, RateLimitError
from core.detector    import PhishingDetector
from data.database    import DatabaseManager
from data.encryption  import EncryptionManager
from data.logger      import create_audit_logger


class AppController:
    """
    Application controller: creates and wires all components, exposes
    high-level methods to the GUI layer.
    """

    def __init__(self, db_path: str = "phishguard.db", log_path: str = "phishguard.log"):
        """
        Initialise all application components.

        Args:
            db_path:  Path to SQLite database file.
            log_path: Path to audit log file.
        """
        self.logger     = create_audit_logger(log_path)
        self.enc        = EncryptionManager()
        self.db         = DatabaseManager(db_path, self.enc, self.logger)
        self.auth       = AuthModule(self.db, self.logger)
        self.sessions   = SessionManager(self.logger)
        self.limiter    = RateLimiter(self.logger)
        self.detector   = PhishingDetector()
        self._session   = {}    # Current active session dict

    # ── Session helpers ────────────────────────────────────────────────────────

    def _require_valid_session(self) -> dict:
        """
        Validate current session. Raises RuntimeError if invalid or expired.
        Called at the start of every authenticated operation.

        Returns:
            Current session dict if valid.

        Raises:
            RuntimeError: If session is invalid or has expired (replay prevention).
        """
        if not self.sessions.validate(self._session):
            raise RuntimeError("Session expired. Please log in again.")
        return self._session

    def get_current_user(self) -> dict:
        """
        Return username and user_id of currently logged-in user, or empty dict.

        Returns:
            Dict with 'username' and 'user_id', or empty dict if not logged in.
        """
        if self._session:
            return {
                "username": self._session.get("username", ""),
                "user_id":  self._session.get("user_id"),
            }
        return {}

    # ── Authentication ─────────────────────────────────────────────────────────

    def register(self, username: str, password: str, confirm: str) -> dict:
        """
        Register a new user account.

        Args:
            username: Desired username.
            password: Password.
            confirm:  Password confirmation.

        Returns:
            Dict with 'success': True on success.

        Raises:
            ValueError: If registration fails (username taken, weak password, etc.).
        """
        return self.auth.register(username, password, confirm)

    def login(self, username: str, password: str) -> dict:
        """
        Authenticate user and create a new session.

        Args:
            username: Username string.
            password: Password string.

        Returns:
            Dict with 'success': True and 'username' on success.

        Raises:
            ValueError: If login fails (wrong credentials, locked, etc.).
        """
        user_info = self.auth.login(username, password)
        self._session = self.sessions.create(user_info["user_id"], user_info["username"])
        return {"success": True, "username": user_info["username"]}

    def logout(self) -> None:
        """Log out the current user by destroying their session."""
        self.sessions.destroy(self._session)

    def change_password(self, current_pw: str, new_pw: str, confirm_pw: str) -> dict:
        """
        Change the current user's password.

        Args:
            current_pw: Current password for verification.
            new_pw:     New password.
            confirm_pw: New password confirmation.

        Returns:
            Dict with 'success': True on success.

        Raises:
            RuntimeError: If session is invalid.
            ValueError: If current password is wrong or new password is weak.
        """
        session = self._require_valid_session()
        return self.auth.change_password(
            session["user_id"], current_pw, new_pw, confirm_pw
        )

    # ── URL Scanning ───────────────────────────────────────────────────────────

    def scan_url(self, url: str) -> dict:
        """
        Analyse a URL and return the risk assessment.
        Enforces session validity and rate limiting before scanning.

        Args:
            url: URL string to analyse.

        Returns:
            Dict with: score (float), classification (str), features (list of dicts),
            url (str), user_id (int).

        Raises:
            RuntimeError:    If session invalid/expired.
            RateLimitError:  If user has exceeded scan rate limit.
            ValueError:      If URL fails validation.
        """
        session = self._require_valid_session()
        self.limiter.check(session["user_id"])    # Raises RateLimitError if exceeded

        result = self.detector.analyse(url)
        return {
            "url":            url,
            "score":          round(result.score, 1),
            "classification": result.classification,
            "features":       result.scores.to_list(),
            "user_id":        session["user_id"],
        }

    def save_scan(self, scan_result: dict) -> dict:
        """
        Persist a scan result to the database and audit log.
        Called only when the user explicitly clicks Save in the GUI.

        Args:
            scan_result: Dict as returned by scan_url().

        Returns:
            Dict with 'success': True and 'scan_id' on success.

        Raises:
            RuntimeError: If session is invalid.
        """
        session = self._require_valid_session()
        scan_id = self.db.save_scan(
            user_id        = session["user_id"],
            url            = scan_result["url"],
            score          = scan_result["score"],
            classification = scan_result["classification"],
            features       = scan_result["features"],
        )
        self.logger.info(
            f"Scan saved: user_id={session['user_id']} "
            f"score={scan_result['score']} "
            f"classification={scan_result['classification']}"
        )
        return {"success": True, "scan_id": scan_id}

    # ── History ────────────────────────────────────────────────────────────────

    def get_history(self) -> list:
        """
        Retrieve all scan records for the current user, newest first.

        Returns:
            List of scan record dicts with keys: id, url, score, classification, scanned_at.

        Raises:
            RuntimeError: If session is invalid.
        """
        session = self._require_valid_session()
        return self.db.get_scans_for_user(session["user_id"])

    def delete_scan(self, scan_id: int) -> dict:
        """
        Delete a specific scan record.

        Args:
            scan_id: ID of the scan record to delete.

        Returns:
            Dict with 'success': True.

        Raises:
            RuntimeError: If session is invalid.
        """
        session = self._require_valid_session()
        self.db.delete_scan(scan_id, session["user_id"])
        self.logger.info(f"Scan deleted: scan_id={scan_id} user_id={session['user_id']}")
        return {"success": True}

    def export_csv(self, file_path: str) -> dict:
        """
        Export the current user's scan history to a CSV file.

        Args:
            file_path: Destination file path chosen by the user.

        Returns:
            Dict with 'success': True and 'path': file_path.

        Raises:
            RuntimeError: If session is invalid.
        """
        session = self._require_valid_session()
        self.db.export_to_csv(session["user_id"], file_path)
        self.logger.info(f"CSV exported: user_id={session['user_id']} path={file_path}")
        return {"success": True, "path": file_path}

    # ── Misc ───────────────────────────────────────────────────────────────────

    def scans_remaining(self) -> int:
        """Return how many scans the current user has left in this window."""
        session = self._session
        if not session:
            return 0
        return self.limiter.remaining(session.get("user_id"))
