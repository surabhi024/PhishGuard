"""
gui/app_window.py
-----------------
AppWindow: root Tkinter window managing navigation and screen switching.
Controls which screen (Login, Scan, History, Settings) is currently shown.
Navigation bar is only visible after login — hidden on the login screen.
Session expiry warning shown 2 minutes before timeout via root.after() polling.
"""

import tkinter as tk
from tkinter import messagebox

from gui import STYLES
from gui.login_screen    import LoginScreen
from gui.scan_screen     import ScanScreen
from gui.history_screen  import HistoryScreen
from gui.settings_screen import SettingsScreen


class AppWindow(tk.Tk):
    """Root application window. Owns the navigation bar and all screen frames."""

    WINDOW_TITLE  = "PhishGuard — Phishing URL Detector"
    WINDOW_WIDTH  = 920
    WINDOW_HEIGHT = 680
    SESSION_POLL_MS = 30_000    # Poll session expiry every 30 seconds

    def __init__(self, controller):
        """
        Initialise the application window.

        Args:
            controller: AppController — single gateway to all business logic.
        """
        super().__init__()
        self.controller = controller
        self.title(self.WINDOW_TITLE)
        self.geometry(f"{self.WINDOW_WIDTH}x{self.WINDOW_HEIGHT}")
        self.minsize(800, 550)
        self.configure(bg=STYLES["bg"])
        self._build_layout()
        self._show_screen("login")
        self._poll_session()

    def _build_layout(self):
        """Create root grid, navigation bar, and all screen frames."""
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        # ── Navigation bar (hidden on login screen) ─────────────────────────────
        self._nav = tk.Frame(self, bg=STYLES["accent"], height=46)
        self._nav.grid(row=0, column=0, sticky="ew")
        self._nav.columnconfigure(3, weight=1)
        self._nav.grid_propagate(False)

        tk.Label(self._nav, text="🛡 PhishGuard",
                 font=("Arial", 12, "bold"),
                 bg=STYLES["accent"], fg="white").grid(
            row=0, column=0, padx=16, pady=10)

        self._nav_buttons = {}
        nav_items = [("Scan", "scan"), ("History", "history"), ("Settings", "settings")]
        for i, (label, screen) in enumerate(nav_items, start=1):
            btn = tk.Button(
                self._nav, text=label,
                font=STYLES["font_body"],
                bg=STYLES["accent"], fg="white",
                activebackground=STYLES["accent_light"],
                activeforeground="white",
                relief="flat", cursor="hand2",
                command=lambda s=screen: self._show_screen(s),
                padx=12, pady=8,
            )
            btn.grid(row=0, column=i, padx=2)
            self._nav_buttons[screen] = btn

        # User label and logout
        self._user_var = tk.StringVar()
        tk.Label(self._nav, textvariable=self._user_var,
                 font=STYLES["font_small"],
                 bg=STYLES["accent"], fg="#CCDDFF").grid(
            row=0, column=4, sticky="e", padx=8)

        tk.Button(
            self._nav, text="Logout",
            font=STYLES["font_small"],
            bg="#B03020", fg="white",
            activebackground="#C04030",
            relief="flat", cursor="hand2",
            command=self._logout,
            padx=10, pady=6,
        ).grid(row=0, column=5, padx=(0, 12))

        # ── Screen container ────────────────────────────────────────────────────
        self._container = tk.Frame(self, bg=STYLES["bg"])
        self._container.grid(row=1, column=0, sticky="nsew")
        self._container.columnconfigure(0, weight=1)
        self._container.rowconfigure(0, weight=1)

        # Instantiate all screens — only one visible at a time
        self._screens = {
            "login":    LoginScreen(self._container, self.controller, self._on_login_success),
            "scan":     ScanScreen(self._container, self.controller),
            "history":  HistoryScreen(self._container, self.controller),
            "settings": SettingsScreen(self._container, self.controller),
        }
        for screen in self._screens.values():
            screen.grid(row=0, column=0, sticky="nsew")

        self._current_screen = None

    def _show_screen(self, name: str):
        """
        Bring the named screen to the front and hide others.
        Shows/hides navigation bar based on whether user is logged in.

        Args:
            name: Screen key — 'login', 'scan', 'history', or 'settings'.
        """
        self._current_screen = name

        # Hide nav on login, show on authenticated screens
        if name == "login":
            self._nav.grid_remove()
        else:
            self._nav.grid()
            # Highlight active nav button
            for key, btn in self._nav_buttons.items():
                btn.config(bg=STYLES["accent_light"] if key == name else STYLES["accent"])

        # Call refresh() on screens that need fresh data
        screen = self._screens[name]
        if hasattr(screen, "refresh"):
            screen.refresh()

        screen.tkraise()

    def _on_login_success(self, username: str):
        """Callback invoked by LoginScreen after successful authentication."""
        self._user_var.set(f"👤 {username}")
        self._show_screen("scan")

    def _logout(self):
        """Log out current user, destroy session, return to login screen."""
        self.controller.logout()
        self._user_var.set("")
        self._screens["login"].reset()
        self._show_screen("login")

    def _poll_session(self):
        """
        Periodically check session validity.
        If session is expired, warn the user and return to login.
        Scheduled with root.after() — runs on main thread safely.
        """
        if self._current_screen and self._current_screen != "login":
            user = self.controller.get_current_user()
            if not user:
                messagebox.showwarning(
                    "Session Expired",
                    "Your session has expired. Please log in again."
                )
                self._show_screen("login")

        self.after(self.SESSION_POLL_MS, self._poll_session)
