"""
gui/login_screen.py
-------------------
LoginScreen: form-based login and registration screen.
"""

import tkinter as tk
from tkinter import ttk
from gui import STYLES


class LoginScreen(tk.Frame):
    """Login and registration form."""

    def __init__(self, parent, controller, on_success):
        super().__init__(parent, bg=STYLES["bg"])
        self.controller = controller
        self.on_success = on_success
        self._mode = "login"
        self._build_ui()

    def _build_ui(self):
        self.columnconfigure(0, weight=1)

        tk.Label(
            self,
            text="🛡 PhishGuard",
            font=("Arial", 22, "bold"),
            bg=STYLES["bg"],
            fg=STYLES["accent"],
        ).grid(row=0, column=0, pady=(40, 4))

        tk.Label(
            self,
            text="Phishing URL Detection System",
            font=STYLES["font_body"],
            bg=STYLES["bg"],
            fg=STYLES["fg"],
        ).grid(row=1, column=0, pady=(0, 24))

        self.card = tk.Frame(
            self,
            bg=STYLES["card_bg"],
            relief="flat",
            bd=1,
            highlightbackground=STYLES["border"],
            highlightthickness=1,
        )

        self.card.grid(row=2, column=0, padx=60, sticky="ew")
        self.card.columnconfigure(0, weight=1)

        self._build_form()

    def _build_form(self):
        for w in self.card.winfo_children():
            w.destroy()

        row_index = 0

        # Username
        tk.Label(
            self.card,
            text="Username",
            font=STYLES["font_sub"],
            bg=STYLES["card_bg"],
            fg=STYLES["fg"],
        ).grid(row=row_index, column=0, sticky="w", padx=24, pady=(20, 2))

        row_index += 1

        self._username_var = tk.StringVar()
        self._username_entry = ttk.Entry(
            self.card, textvariable=self._username_var, width=32
        )

        self._username_entry.grid(row=row_index, column=0, padx=24, pady=(0, 12), sticky="ew")

        row_index += 1

        # Password
        tk.Label(
            self.card,
            text="Password",
            font=STYLES["font_sub"],
            bg=STYLES["card_bg"],
            fg=STYLES["fg"],
        ).grid(row=row_index, column=0, sticky="w", padx=24, pady=(0, 2))

        row_index += 1

        self._password_var = tk.StringVar()
        self._password_entry = ttk.Entry(
            self.card, textvariable=self._password_var, show="*", width=32
        )

        self._password_entry.grid(row=row_index, column=0, padx=24, pady=(0, 12), sticky="ew")

        row_index += 1

        # Confirm Password (only for register mode)
        if self._mode == "register":

            tk.Label(
                self.card,
                text="Confirm Password",
                font=STYLES["font_sub"],
                bg=STYLES["card_bg"],
                fg=STYLES["fg"],
            ).grid(row=row_index, column=0, sticky="w", padx=24, pady=(0, 2))

            row_index += 1

            self._confirm_var = tk.StringVar()
            self._confirm_entry = ttk.Entry(
                self.card, textvariable=self._confirm_var, show="*", width=32
            )

            self._confirm_entry.grid(
                row=row_index, column=0, padx=24, pady=(0, 12), sticky="ew"
            )

            row_index += 1

        else:
            self._confirm_var = tk.StringVar()

        # Button
        btn_text = "Create Account" if self._mode == "register" else "Login"

        tk.Button(
            self.card,
            text=btn_text,
            font=STYLES["font_sub"],
            bg=STYLES["accent"],
            fg="white",
            activebackground=STYLES["accent_light"],
            relief="flat",
            cursor="hand2",
            command=self._on_action,
            **STYLES["btn_pad"],
        ).grid(row=row_index, column=0, padx=24, pady=(4, 8), sticky="ew")

        row_index += 1

        # Error message
        self._error_var = tk.StringVar()

        tk.Label(
            self.card,
            textvariable=self._error_var,
            font=STYLES["font_small"],
            bg=STYLES["card_bg"],
            fg=STYLES["danger"],
            wraplength=280,
        ).grid(row=row_index, column=0, padx=24, pady=(4, 4))

        row_index += 1

        # Toggle link
        link_text = (
            "Already have an account? Login"
            if self._mode == "register"
            else "Don't have an account? Register"
        )

        link = tk.Label(
            self.card,
            text=link_text,
            font=STYLES["font_small"],
            bg=STYLES["card_bg"],
            fg=STYLES["accent_light"],
            cursor="hand2",
        )

        link.grid(row=row_index, column=0, pady=(0, 20))
        link.bind("<Button-1>", self._toggle_mode)

        self._username_entry.focus_set()

    def _toggle_mode(self, event=None):
        self._mode = "register" if self._mode == "login" else "login"
        self._build_form()

    def _on_action(self):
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

                result = self.controller.login(username, password)
                self.on_success(result["username"])

        except (ValueError, RuntimeError) as e:
            self._error_var.set(str(e))

    def reset(self):
        self._mode = "login"
        self._build_form()