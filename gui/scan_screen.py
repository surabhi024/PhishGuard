"""
gui/scan_screen.py
------------------
ScanScreen: primary URL analysis screen with form input and results panel.
The Scan operation runs in a background thread (threading.Thread) to keep
the GUI responsive during analysis. Tkinter's root.after() is used to
safely update widgets from the main thread once the worker thread finishes
(Tkinter is not thread-safe: widgets must only be updated from the main thread).
"""

import tkinter as tk
from tkinter import ttk, messagebox
import threading
from gui import STYLES


class ScanScreen(tk.Frame):
    """URL input form and results display panel."""

    def __init__(self, parent, controller):
        """
        Initialise the scan screen.

        Args:
            parent:     Parent Tkinter widget.
            controller: AppController instance.
        """
        super().__init__(parent, bg=STYLES["bg"])
        self.controller   = controller
        self._last_result = None    # Last scan result dict — for save action
        self.columnconfigure(0, weight=1)
        self._build_ui()

    def _build_ui(self):
        """Construct the URL input form and results panel."""
        # ── Header ─────────────────────────────────────────────────────────────
        tk.Label(self, text="Scan URL", font=STYLES["font_head"],
                 bg=STYLES["bg"], fg=STYLES["fg"]).grid(
            row=0, column=0, sticky="w", padx=24, pady=(20, 4))

        # ── Input card ─────────────────────────────────────────────────────────
        input_card = tk.Frame(self, bg=STYLES["card_bg"],
                              highlightbackground=STYLES["border"],
                              highlightthickness=1)
        input_card.grid(row=1, column=0, padx=24, pady=(0, 16), sticky="ew")
        input_card.columnconfigure(0, weight=1)

        tk.Label(input_card, text="URL to Analyse", font=STYLES["font_sub"],
                 bg=STYLES["card_bg"], fg=STYLES["fg"]).grid(
            row=0, column=0, columnspan=3, sticky="w", padx=16, pady=(14, 4))

        self._url_var = tk.StringVar()
        self._url_entry = ttk.Entry(input_card, textvariable=self._url_var, font=STYLES["font_body"])
        self._url_entry.grid(row=1, column=0, padx=(16, 6), pady=(0, 12), sticky="ew")

        tk.Button(
            input_card, text="Paste",
            font=STYLES["font_small"], bg=STYLES["border"], fg=STYLES["fg"],
            relief="flat", cursor="hand2", command=self._paste_url,
        ).grid(row=1, column=1, padx=(0, 6), pady=(0, 12))

        self._scan_btn = tk.Button(
            input_card, text="Scan ▶",
            font=STYLES["font_sub"], bg=STYLES["accent"], fg="white",
            activebackground=STYLES["accent_light"],
            relief="flat", cursor="hand2", command=self._start_scan,
            **STYLES["btn_pad"],
        )
        self._scan_btn.grid(row=1, column=2, padx=(0, 16), pady=(0, 12))

        self._url_entry.bind("<Return>", lambda e: self._start_scan())

        # Remaining scans indicator
        self._remaining_var = tk.StringVar(value="")
        tk.Label(input_card, textvariable=self._remaining_var,
                 font=STYLES["font_small"], bg=STYLES["card_bg"],
                 fg=STYLES["fg"]).grid(row=2, column=0, columnspan=3, sticky="w", padx=16, pady=(0, 8))

        # Status / error message
        self._status_var = tk.StringVar()
        self._status_label = tk.Label(self, textvariable=self._status_var,
                                      font=STYLES["font_small"],
                                      bg=STYLES["bg"], fg=STYLES["danger"],
                                      wraplength=560)
        self._status_label.grid(row=2, column=0, padx=24, pady=(0, 8), sticky="w")

        # ── Results panel (hidden until scan runs) ─────────────────────────────
        self._results_frame = tk.Frame(self, bg=STYLES["bg"])
        self._results_frame.grid(row=3, column=0, padx=24, sticky="nsew")
        self._results_frame.columnconfigure(1, weight=1)
        self._results_frame.grid_remove()    # Hidden initially

        # Score gauge (Canvas circle)
        self._canvas = tk.Canvas(self._results_frame, width=130, height=130,
                                  bg=STYLES["bg"], highlightthickness=0)
        self._canvas.grid(row=0, column=0, padx=(0, 20), pady=8, sticky="n")

        # Classification and summary
        info_frame = tk.Frame(self._results_frame, bg=STYLES["bg"])
        info_frame.grid(row=0, column=1, sticky="nw", pady=8)

        self._class_var = tk.StringVar()
        self._class_label = tk.Label(info_frame, textvariable=self._class_var,
                                     font=("Arial", 13, "bold"),
                                     bg=STYLES["bg"])
        self._class_label.pack(anchor="w")

        self._summary_var = tk.StringVar()
        tk.Label(info_frame, textvariable=self._summary_var,
                 font=STYLES["font_body"], bg=STYLES["bg"],
                 fg=STYLES["fg"], wraplength=380).pack(anchor="w", pady=(4, 8))

        # Features breakdown list
        tk.Label(info_frame, text="Triggered Features:",
                 font=STYLES["font_sub"], bg=STYLES["bg"],
                 fg=STYLES["fg"]).pack(anchor="w")
        self._features_frame = tk.Frame(info_frame, bg=STYLES["bg"])
        self._features_frame.pack(anchor="w", fill="x")

        # Save / Clear buttons
        btn_row = tk.Frame(self._results_frame, bg=STYLES["bg"])
        btn_row.grid(row=1, column=0, columnspan=2, pady=(8, 0), sticky="w")

        self._save_btn = tk.Button(
            btn_row, text="💾  Save Result",
            font=STYLES["font_sub"], bg=STYLES["success"], fg="white",
            relief="flat", cursor="hand2", command=self._save_result,
            **STYLES["btn_pad"],
        )
        self._save_btn.pack(side="left", padx=(0, 10))

        tk.Button(
            btn_row, text="✕  Clear",
            font=STYLES["font_body"], bg=STYLES["border"], fg=STYLES["fg"],
            relief="flat", cursor="hand2", command=self._clear,
        ).pack(side="left")

    # ── Actions ────────────────────────────────────────────────────────────────

    def _paste_url(self):
        """Read clipboard and populate the URL entry field."""
        try:
            text = self.clipboard_get()
            self._url_var.set(text.strip())
            self._url_entry.focus_set()
        except tk.TclError:
            self._status_var.set("Clipboard is empty or unavailable.")

    def _start_scan(self):
        """
        Trigger URL analysis in a background thread.
        Prevents GUI freeze — Tkinter event loop stays responsive during analysis.
        root.after(0, callback) safely hands the result back to the main thread.
        """
        url = self._url_var.get().strip()
        if not url:
            self._status_var.set("Please enter a URL to scan.")
            return

        self._status_var.set("")
        self._scan_btn.config(state="disabled", text="Scanning…")
        self._results_frame.grid_remove()

        def worker():
            """Background thread: run analysis, then schedule GUI update."""
            try:
                result = self.controller.scan_url(url)
                self.after(0, lambda: self._show_result(result))
            except Exception as e:
                self.after(0, lambda err=str(e): self._show_error(err))

        threading.Thread(target=worker, daemon=True).start()

    def _show_result(self, result: dict):
        """Update all result widgets on the main thread after scan completes."""
        self._scan_btn.config(state="normal", text="Scan ▶")
        self._last_result = result

        score  = result["score"]
        cls    = result["classification"]
        feats  = result["features"]

        # Colour mapping
        colour_map = {"Safe": STYLES["success"], "Suspicious": STYLES["warning"],
                      "Phishing": STYLES["danger"]}
        colour = colour_map.get(cls, STYLES["fg"])

        # ── Gauge ──────────────────────────────────────────────────────────────
        self._canvas.delete("all")
        self._canvas.create_oval(10, 10, 120, 120, fill=colour, outline="")
        self._canvas.create_text(65, 65, text=f"{score:.0f}",
                                  fill="white", font=("Arial", 28, "bold"))

        # ── Classification badge ────────────────────────────────────────────────
        self._class_var.set(f"● {cls}")
        self._class_label.config(fg=colour)

        # ── Summary sentence ───────────────────────────────────────────────────
        summaries = {
            "Safe":       "No significant phishing indicators detected. URL appears legitimate.",
            "Suspicious": "Some phishing indicators found. Investigate before clicking.",
            "Phishing":   "Multiple strong phishing indicators detected. Do NOT visit this URL.",
        }
        self._summary_var.set(summaries.get(cls, ""))

        # ── Features list ──────────────────────────────────────────────────────
        for widget in self._features_frame.winfo_children():
            widget.destroy()

        if feats:
            for feat in feats:
                row_text = (f"  • {feat['name'].replace('kw_', '').replace('_', ' ').title()}"
                            f"  (weight: {feat['weight']:.1f})")
                tk.Label(self._features_frame, text=row_text,
                         font=STYLES["font_small"], bg=STYLES["bg"],
                         fg=STYLES["fg"], anchor="w").pack(fill="x")
        else:
            tk.Label(self._features_frame, text="  No phishing features triggered.",
                     font=STYLES["font_small"], bg=STYLES["bg"],
                     fg=STYLES["success"]).pack(anchor="w")

        # Update remaining scans counter
        rem = self.controller.scans_remaining()
        self._remaining_var.set(f"Scans remaining this minute: {rem}")

        self._results_frame.grid()
        self._save_btn.config(state="normal")

    def _show_error(self, message: str):
        """Display an error after a failed scan attempt."""
        self._scan_btn.config(state="normal", text="Scan ▶")
        self._status_var.set(f"Error: {message}")

    def _save_result(self):
        """Save last scan result to database. User-initiated — not automatic."""
        if not self._last_result:
            return
        try:
            self.controller.save_scan(self._last_result)
            self._save_btn.config(state="disabled", text="✓ Saved")
            self._status_var.set("")
        except Exception as e:
            self._status_var.set(f"Save failed: {e}")

    def _clear(self):
        """Clear the URL field, status, and results panel."""
        self._url_var.set("")
        self._status_var.set("")
        self._last_result = None
        self._results_frame.grid_remove()
        self._url_entry.focus_set()

    def refresh(self):
        """Called when screen is shown — update remaining scans counter."""
        rem = self.controller.scans_remaining()
        self._remaining_var.set(f"Scans remaining this minute: {rem}")
