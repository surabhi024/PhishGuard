"""
data/logger.py
--------------
Audit logger configuration for PhishGuard.
Creates a Python logging.Logger that writes to a plain-text append-only log file.
This is the SECOND persistence mechanism (alongside the SQLite database).
Logs every security-relevant event with timestamp, level, and message.
The log file cannot be modified without leaving visible gaps — useful for forensics.
"""

import logging
import os


def create_audit_logger(log_path: str = "phishguard.log") -> logging.Logger:
    """
    Create and return a configured audit logger that writes to a file.
    FileHandler is opened in append mode ('a') — nothing is ever overwritten.
    If the log file does not exist it is created automatically.

    Log format example:
        2024-11-15 14:32:01,452 | INFO     | Login successful: username='alice' user_id=1
        2024-11-15 14:32:45,102 | WARNING  | Rate limit exceeded: user_id=1 requests=20

    Args:
        log_path: Filesystem path for the audit log file.

    Returns:
        logging.Logger instance named 'phishguard.audit'.
    """
    logger = logging.getLogger("phishguard.audit")

    # Prevent adding duplicate handlers if called more than once
    if logger.handlers:
        return logger

    logger.setLevel(logging.DEBUG)

    # ── File handler — the file persistence mechanism ──────────────────────────
    os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
    file_handler = logging.FileHandler(log_path, mode="a", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)

    formatter = logging.Formatter(
        fmt     = "%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt = "%Y-%m-%d %H:%M:%S",
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    # ── Console handler — for development visibility ───────────────────────────
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.WARNING)    # Only warnings+ to console
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    logger.info("PhishGuard audit logger initialised")
    return logger
