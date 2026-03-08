"""
gui/settings_screen.py
----------------------
SettingsScreen: account management, preferences, and about information.
Three clearly separated sections divided by horizontal lines:
  1. Account — shows username, creation date, change-password form.
  2. Preferences — session timeout slider, auto-save checkbox.
  3. About — version, Python version, database and log file paths.
User-controlled: no settings are changed without an explicit Save action.
"""

import tkinter as tk
from tkinter import ttk, messagebox
import sys
import os
from gui import STYLES


class SettingsScreen(tk.Frame):
    """Settings screen with account, preferences, and about sections."""

    APP_VERSION = "1.0.0"

    def __init__(self, parent, controller):
        """
        Initialise the settings screen.

        Args:
            parent:     Parent Tkinter widget.
            controller: AppController instance.
        """
        super().__init__(parent, bg=STYLES["bg"])
        self.controller = controller
        self.columnconfigure(0, weight=1)
        self._build_ui()

    def _build_ui(self):
        """Construct the three-section settings layout."""
        # Scrollable container
        canvas = tk.Canvas(self, bg=STYLES["bg"], highlightthickness=0)
        scrollbar = ttk.Scrollbar(self, orient="vertical", command=canvas.yview)
        self._scroll_frame = tk.Frame(canvas, bg=STYLES["bg"])

        self._scroll_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        canvas.create_window((0, 0), window=self._scroll_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.rowconfigure(0, weight=1)

        sf = self._scroll_frame
        sf.columnconfigure(0, weight=1)

        # ── Section 1: Account ─────────────────────────────────────────────────
        self._add_section_header(sf, "Account", row=0)

        info_card = self._make_card(sf, row=1)

        tk.Label(info_card, text="Logged in as:", font=STYLES["font_sub"],
                 bg=STYLES["card_bg"], fg=STYLES["fg"]).grid(
            row=0, column=0, sticky="w", padx=16, pady=(14, 2))
        self._username_var = tk.StringVar()
        tk.Label(info_card, textvariable=self._username_var,
                 font=STYLES["font_body"], bg=STYLES["card_bg"],
                 fg=STYLES["accent"]).grid(row=1, column=0, sticky="w", padx=16, pady=(0, 12))

        # Divider
        tk.Frame(info_card, height=1, bg=STYLES["border"]).grid(
            row=2, column=0, sticky="ew", padx=16)

        # Change password form
        tk.Label(info_card, text="Change Password", font=STYLES["font_sub"],
                 bg=STYLES["card_bg"], fg=STYLES["fg"]).grid(
            row=3, column=0, sticky="w", padx=16, pady=(12, 4))

        self._cur_pw_var  = tk.StringVar()
        self._new_pw_var  = tk.StringVar()
        self._conf_pw_var = tk.StringVar()

        for label_text, var, row_num in [
            ("Current Password", self._cur_pw_var, 4),
            ("New Password",     self._new_pw_var, 6),
            ("Confirm New",      self._conf_pw_var, 8),
        ]:
            tk.Label(info_card, text=label_text, font=STYLES["font_small"],
                     bg=STYLES["card_bg"], fg=STYLES["fg"]).grid(
                row=row_num, column=0, sticky="w", padx=16, pady=(0, 2))
            ttk.Entry(info_card, textvariable=var, show="*", width=28).grid(
                row=row_num + 1, column=0, sticky="w", padx=16, pady=(0, 8))

        self._pw_status_var = tk.StringVar()
        tk.Label(info_card, textvariable=self._pw_status_var,
                 font=STYLES["font_small"], bg=STYLES["card_bg"],
                 fg=STYLES["danger"], wraplength=320).grid(
            row=10, column=0, sticky="w", padx=16)

        tk.Button(
            info_card, text="Save Changes",
            font=STYLES["font_sub"], bg=STYLES["accent"], fg="white",
            relief="flat", cursor="hand2", command=self._change_password,
            **STYLES["btn_pad"],
        ).grid(row=11, column=0, sticky="w", padx=16, pady=(4, 16))

        # ── Section 2: Preferences ─────────────────────────────────────────────
        self._add_section_header(sf, "Preferences", row=2)

        pref_card = self._make_card(sf, row=3)

        tk.Label(pref_card, text="Session Timeout (minutes):",
                 font=STYLES["font_sub"], bg=STYLES["card_bg"],
                 fg=STYLES["fg"]).grid(row=0, column=0, sticky="w", padx=16, pady=(14, 4))

        self._timeout_var = tk.IntVar(value=30)
        tk.Scale(pref_card, variable=self._timeout_var,
                 from_=10, to=120, orient="horizontal",
                 bg=STYLES["card_bg"], fg=STYLES["fg"],
                 highlightthickness=0, troughcolor=STYLES["border"],
                 activebackground=STYLES["accent"], length=260).grid(
            row=1, column=0, sticky="w", padx=16, pady=(0, 12))

        self._autosave_var = tk.BooleanVar(value=False)
        tk.Checkbutton(pref_card, text="Auto-save scan results",
                       variable=self._autosave_var,
                       font=STYLES["font_body"],
                       bg=STYLES["card_bg"], fg=STYLES["fg"],
                       activebackground=STYLES["card_bg"],
                       selectcolor=STYLES["card_bg"]).grid(
            row=2, column=0, sticky="w", padx=16, pady=(0, 14))

        # ── Section 3: About ───────────────────────────────────────────────────
        self._add_section_header(sf, "About", row=4)

        about_card = self._make_card(sf, row=5)

        about_lines = [
            ("Application",  f"PhishGuard v{self.APP_VERSION}"),
            ("Python",       sys.version.split()[0]),
            ("Database",     os.path.abspath("phishguard.db")),
            ("Log File",     os.path.abspath("phishguard.log")),
            ("Module",       "ST5062CEM Programming and Algorithm 2"),
        ]
        for i, (label, value) in enumerate(about_lines):
            tk.Label(about_card, text=f"{label}:",
                     font=STYLES["font_sub"], bg=STYLES["card_bg"],
                     fg=STYLES["fg"]).grid(row=i*2, column=0, sticky="w", padx=16, pady=(10 if i == 0 else 4, 0))
            tk.Label(about_card, text=value,
                     font=STYLES["font_code"], bg=STYLES["card_bg"],
                     fg=STYLES["accent"]).grid(row=i*2+1, column=0, sticky="w", padx=16, pady=(0, 4))

        tk.Label(about_card, text="", bg=STYLES["card_bg"]).grid(row=20, column=0, pady=6)

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _add_section_header(self, parent: tk.Frame, text: str, row: int):
        """Add a section header label with top padding."""
        tk.Label(parent, text=text, font=STYLES["font_head"],
                 bg=STYLES["bg"], fg=STYLES["fg"]).grid(
            row=row, column=0, sticky="w", padx=24, pady=(20, 6))

    def _make_card(self, parent: tk.Frame, row: int) -> tk.Frame:
        """Create and grid a white card frame, return it for adding children."""
        card = tk.Frame(parent, bg=STYLES["card_bg"],
                        highlightbackground=STYLES["border"], highlightthickness=1)
        card.grid(row=row, column=0, padx=24, sticky="ew")
        card.columnconfigure(0, weight=1)
        return card

    # ── Actions ────────────────────────────────────────────────────────────────

    def _change_password(self):
        """Submit change-password form to AppController."""
        self._pw_status_var.set("")
        try:
            self.controller.change_password(
                self._cur_pw_var.get(),
                self._new_pw_var.get(),
                self._conf_pw_var.get(),
            )
            self._cur_pw_var.set("")
            self._new_pw_var.set("")
            self._conf_pw_var.set("")
            self._pw_status_var.set("Password changed successfully.")
            self._scroll_frame.nametowidget(
                self._scroll_frame.winfo_children()[-1].winfo_name()
            )
            messagebox.showinfo("Success", "Password changed successfully.")
        except (ValueError, RuntimeError) as e:
            self._pw_status_var.set(str(e))

    def refresh(self):
        """Update account info when the screen is shown."""
        user = self.controller.get_current_user()
        self._username_var.set(user.get("username", "—"))

    def get_autosave(self) -> bool:
        """Return current auto-save preference. Used by ScanScreen if needed."""
        return self._autosave_var.get()
