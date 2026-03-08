# 🛡 PhishGuard — Phishing URL Detector

ST5062CEM Programming and Algorithm 2 — Coursework 2

## Setup

```bash
pip install -r requirements.txt
python main.py
```

## Run Tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

## Run Tests with Coverage

```bash
pip install coverage
coverage run -m unittest discover -s tests -p "test_*.py"
coverage report --include="core/*,data/*" --show-missing
```

## Project Structure

```
PhishGuard/
├── main.py              # Entry point
├── requirements.txt     # bcrypt + cryptography
├── core/                # Business logic layer
│   ├── hash_map.py      # PatternHashMap (user-defined hash map)
│   ├── score_list.py    # WeightedScoreLinkedList (user-defined linked list)
│   ├── detector.py      # PhishingDetector (four-phase URL analysis)
│   ├── auth.py          # AuthModule (bcrypt, lockout)
│   ├── session.py       # SessionManager (replay prevention)
│   ├── rate_limiter.py  # RateLimiter (DoS prevention)
│   └── controller.py    # AppController (single gateway)
├── data/                # Data layer
│   ├── database.py      # DatabaseManager (SQLite3 + parameterised queries)
│   ├── encryption.py    # EncryptionManager (Fernet AES-128 + HMAC-SHA256)
│   └── logger.py        # Audit logger (file persistence)
├── gui/                 # Presentation layer (Tkinter)
│   ├── app_window.py    # Root window + navigation
│   ├── login_screen.py  # Login/registration form
│   ├── scan_screen.py   # URL analysis screen
│   ├── history_screen.py# Sortable history table
│   └── settings_screen.py # Account + preferences
└── tests/               # Test suite (45 tests)
    ├── test_detector.py
    ├── test_auth.py
    ├── test_database.py
    ├── test_security.py
    └── test_integration.py
```

## Security Features

| Threat | Mitigation |
|--------|-----------|
| Password theft | bcrypt work factor 12, auto-generated salt |
| Replay attacks | 30-minute session token expiry |
| DoS flooding | Sliding window rate limiter (20 req/60s) |
| Data exposure | Fernet AES-128-CBC + HMAC-SHA256 encryption |
| Brute force | Account lockout after 5 failed logins |
| SQL injection | Parameterised queries throughout |
