"""
gui/login_screen.py
-------------------
LoginScreen: form-based login and registration screen.
First screen shown when the application launches.
Handles both login and registration through the same form — Register mode
adds a Confirm Password field and swaps the button text.
All user actions pass through AppController — no direct calls to core or data.
"""

import tkinter as tk
from tkinter import ttk
from gui import STYLES


class LoginScreen(tk.Frame):
    """Login and registration form. Presented on app launch and after session expiry."""

    def __init__(self, parent, controller, on_success):
        """
        Initialise the login screen frame.

        Args:
            parent:     Parent Tkinter widget (root window).
            controller: AppController instance — single gateway to business logic.
            on_success: Callback called with username string after successful login.
        """
        super().__init__(parent, bg=STYLES["bg"])
        self.controller  = controller
        self.on_success  = on_success
        self._mode       = "login"    # 'login' or 'register'
        self._build_ui()

    def _build_ui(self):
        """Construct all widgets for the login/register form."""
        self.columnconfigure(0, weight=1)

        # ── Title ──────────────────────────────────────────────────────────────
        tk.Label(
            self, text="🛡 PhishGuard",
            font=("Arial", 22, "bold"),
            bg=STYLES["bg"], fg=STYLES["accent"],
        ).grid(row=0, column=0, pady=(40, 4))

        tk.Label(
            self, text="Phishing URL Detection System",
            font=STYLES["font_body"],
            bg=STYLES["bg"], fg=STYLES["fg"],
        ).grid(row=1, column=0, pady=(0, 24))

        # ── Card frame ─────────────────────────────────────────────────────────
        card = tk.Frame(self, bg=STYLES["card_bg"],
                        relief="flat", bd=1,
                        highlightbackground=STYLES["border"],
                        highlightthickness=1)
        card.grid(row=2, column=0, padx=60, sticky="ew")
        card.columnconfigure(0, weight=1)

        # Username
        tk.Label(card, text="Username", font=STYLES["font_sub"],
                 bg=STYLES["card_bg"], fg=STYLES["fg"]).grid(
            row=0, column=0, sticky="w", padx=24, pady=(20, 2))
        self._username_var = tk.StringVar()
        self._username_entry = ttk.Entry(card, textvariable=self._username_var, width=32)
        self._username_entry.grid(row=1, column=0, padx=24, pady=(0, 12), sticky="ew")

        # Password
        tk.Label(card, text="Password", font=STYLES["font_sub"],
                 bg=STYLES["card_bg"], fg=STYLES["fg"]).grid(
            row=2, column=0, sticky="w", padx=24, pady=(0, 2))
        self._password_var = tk.StringVar()
        self._password_entry = ttk.Entry(card, textvariable=self._password_var,
                                         show="*", width=32)
        self._password_entry.grid(row=3, column=0, padx=24, pady=(0, 12), sticky="ew")

        # Confirm Password (hidden in login mode)
        self._confirm_label = tk.Label(card, text="Confirm Password",
                                       font=STYLES["font_sub"],
                                       bg=STYLES["card_bg"], fg=STYLES["fg"])
        self._confirm_var = tk.StringVar()
        self._confirm_entry = ttk.Entry(card, textvariable=self._confirm_var,
                                        show="*", width=32)

        # Error message label
        self._error_var = tk.StringVar()
        self._error_label = tk.Label(card, textvariable=self._error_var,
                                     font=STYLES["font_small"],
                                     bg=STYLES["card_bg"], fg=STYLES["danger"],
                                     wraplength=280)
        self._error_label.grid(row=5, column=0, padx=24, pady=(0, 4))

        # Primary action button
        self._btn_text = tk.StringVar(value="Login")
        self._action_btn = tk.Button(
            card, textvariable=self._btn_text,
            font=STYLES["font_sub"],
            bg=STYLES["accent"], fg="white",
            activebackground=STYLES["accent_light"],
            relief="flat", cursor="hand2",
            command=self._on_action,
            **STYLES["btn_pad"],
        )
        self._action_btn.grid(row=6, column=0, padx=24, pady=(4, 8), sticky="ew")

        # Toggle link
        self._link_text = tk.StringVar(value="Don't have an account? Register")
        tk.Label(card, textvariable=self._link_text,
                 font=STYLES["font_small"],
                 bg=STYLES["card_bg"], fg=STYLES["accent_light"],
                 cursor="hand2").grid(row=7, column=0, pady=(0, 20))
        card.grid_slaves(row=7, column=0)[0].bind("<Button-1>", self._toggle_mode)

        # Bind Enter key
        self._username_entry.bind("<Return>", lambda e: self._password_entry.focus())
        self._password_entry.bind("<Return>", lambda e: self._on_action())
        self._confirm_entry.bind("<Return>", lambda e: self._on_action())

        self._username_entry.focus_set()

    def _toggle_mode(self, event=None):
        """Switch between login mode and register mode."""
        if self._mode == "login":
            self._mode = "register"
            self._btn_text.set("Create Account")
            self._link_text.set("Already have an account? Login")
            self._confirm_label.grid(row=4, column=0, sticky="w", padx=24, pady=(0, 2))
            self._confirm_entry.grid(row=4, column=0, padx=24, pady=(0, 12), sticky="ew",
                                     after=self._confirm_label)
        else:
            self._mode = "login"
            self._btn_text.set("Login")
            self._link_text.set("Don't have an account? Register")
            self._confirm_label.grid_forget()
            self._confirm_entry.grid_forget()
        self._error_var.set("")

    def _on_action(self):
        """Handle Login or Register button click."""
        self._error_var.set("")
        username = self._username_var.get()
        password = self._password_var.get()

        try:
            if self._mode == "login":
                result = self.controller.login(username, password)
                self.on_success(result["username"])
            else:
                confirm = self._confirm_var.get()
                self.controller.register(username, password, confirm)
                # Auto-login after successful registration
                result = self.controller.login(username, password)
                self.on_success(result["username"])
        except (ValueError, RuntimeError) as e:
            self._error_var.set(str(e))

    def reset(self):
        """Clear form fields and error message. Called after logout."""
        self._username_var.set("")
        self._password_var.set("")
        self._confirm_var.set("")
        self._error_var.set("")
        if self._mode == "register":
            self._toggle_mode()
        self._username_entry.focus_set()
