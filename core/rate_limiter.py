"""
core/rate_limiter.py
--------------------
RateLimiter: per-user sliding window rate limiter for DoS prevention.
Limits each user to MAX_REQUESTS requests within any WINDOW_SECONDS period.
Sliding window removes timestamps older than WINDOW_SECONDS on every check,
preventing burst attacks at window boundaries (unlike fixed-window counters).
"""

import time


class RateLimitError(Exception):
    """Raised when a user exceeds their request rate limit."""
    pass


class RateLimiter:
    """
    Per-user sliding window rate limiter.
    Each user has their own timestamp queue stored in a plain dict keyed by user_id.
    No external libraries required.
    """

    MAX_REQUESTS   = 20    # Maximum requests allowed per user per window
    WINDOW_SECONDS = 60    # Sliding window size in seconds

    def __init__(self, logger):
        """
        Initialise the rate limiter.

        Args:
            logger: Audit logger for recording rate limit violations.
        """
        self.logger  = logger
        self._windows = {}   # {user_id: [timestamp, timestamp, ...]}

    def check(self, user_id: int) -> None:
        """
        Check if a user is within their rate limit and record the request.
        Removes timestamps outside the sliding window before checking.

        Args:
            user_id: Integer user ID to check and record.

        Raises:
            RateLimitError: If the user has exceeded MAX_REQUESTS in the last WINDOW_SECONDS.

        Time complexity: O(r) where r = requests in window (bounded by MAX_REQUESTS).
        """
        now = time.time()
        window_start = now - self.WINDOW_SECONDS

        # Initialise queue for new users
        if user_id not in self._windows:
            self._windows[user_id] = []

        # Remove timestamps that have slid out of the current window
        # This is what makes it a sliding window rather than fixed-window
        self._windows[user_id] = [
            ts for ts in self._windows[user_id] if ts > window_start
        ]

        # Enforce limit
        if len(self._windows[user_id]) >= self.MAX_REQUESTS:
            self.logger.warning(
                f"Rate limit exceeded: user_id={user_id} "
                f"requests={len(self._windows[user_id])} "
                f"limit={self.MAX_REQUESTS}/{self.WINDOW_SECONDS}s (DOS PREVENTION)"
            )
            raise RateLimitError(
                f"Rate limit reached: maximum {self.MAX_REQUESTS} scans "
                f"per {self.WINDOW_SECONDS} seconds. Please wait before scanning again."
            )

        # Record this request
        self._windows[user_id].append(now)

    def remaining(self, user_id: int) -> int:
        """
        Return how many requests the user has left in the current window.
        Useful for displaying a remaining-scans counter in the GUI.

        Args:
            user_id: Integer user ID to check.

        Returns:
            Integer number of remaining allowed requests.
        """
        now = time.time()
        window_start = now - self.WINDOW_SECONDS
        if user_id not in self._windows:
            return self.MAX_REQUESTS
        recent = [ts for ts in self._windows[user_id] if ts > window_start]
        return max(0, self.MAX_REQUESTS - len(recent))

    def reset(self, user_id: int) -> None:
        """
        Clear rate limit history for a user. Used in tests and admin resets.

        Args:
            user_id: Integer user ID to reset.
        """
        self._windows.pop(user_id, None)
