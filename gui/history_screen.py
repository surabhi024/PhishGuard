"""
gui/history_screen.py
---------------------
HistoryScreen: sortable scan history table with search, detail panel, and CSV export.
Uses Tkinter's Treeview widget as a table component.
Columns: ID, URL (truncated), Score, Classification, Date.
Clicking column headers sorts the table. Search bar filters rows in real time.
Selecting a row shows full URL and feature breakdown in the detail panel below.
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from gui import STYLES


class HistoryScreen(tk.Frame):
    """Scan history table with search, sort, detail view, and CSV export."""

    def __init__(self, parent, controller):
        """
        Initialise the history screen.

        Args:
            parent:     Parent Tkinter widget.
            controller: AppController instance.
        """
        super().__init__(parent, bg=STYLES["bg"])
        self.controller  = controller
        self._records    = []         # Full record list from DB
        self._sort_col   = "scanned_at"
        self._sort_rev   = True
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)
        self._build_ui()

    def _build_ui(self):
        """Construct header, toolbar, table, and detail panel."""
        # ── Header row ─────────────────────────────────────────────────────────
        hdr = tk.Frame(self, bg=STYLES["bg"])
        hdr.grid(row=0, column=0, sticky="ew", padx=24, pady=(20, 8))
        hdr.columnconfigure(0, weight=1)

        tk.Label(hdr, text="Scan History", font=STYLES["font_head"],
                 bg=STYLES["bg"], fg=STYLES["fg"]).grid(row=0, column=0, sticky="w")

        # Search bar
        tk.Label(hdr, text="Search:", font=STYLES["font_small"],
                 bg=STYLES["bg"], fg=STYLES["fg"]).grid(row=0, column=1, padx=(0, 4))
        self._search_var = tk.StringVar()
        self._search_var.trace_add("write", lambda *_: self._filter_table())
        ttk.Entry(hdr, textvariable=self._search_var, width=24).grid(row=0, column=2, padx=(0, 12))

        # Export and Delete buttons
        tk.Button(
            hdr, text="Export CSV",
            font=STYLES["font_small"], bg=STYLES["accent"], fg="white",
            relief="flat", cursor="hand2", command=self._export_csv,
        ).grid(row=0, column=3, padx=(0, 8))

        self._del_btn = tk.Button(
            hdr, text="Delete Record",
            font=STYLES["font_small"], bg=STYLES["danger"], fg="white",
            relief="flat", cursor="hand2", command=self._delete_record, state="disabled",
        )
        self._del_btn.grid(row=0, column=4)

        # ── Treeview table ─────────────────────────────────────────────────────
        table_frame = tk.Frame(self, bg=STYLES["bg"])
        table_frame.grid(row=1, column=0, padx=24, sticky="nsew")
        table_frame.columnconfigure(0, weight=1)
        table_frame.rowconfigure(0, weight=1)

        cols = ("id", "url", "score", "classification", "scanned_at")
        self._tree = ttk.Treeview(table_frame, columns=cols, show="headings",
                                   selectmode="browse")

        col_config = [
            ("id",             "ID",             50,  False),
            ("url",            "URL",            340, False),
            ("score",          "Score",          60,  True),
            ("classification", "Classification", 110, True),
            ("scanned_at",     "Date",           140, True),
        ]
        for col, heading, width, sortable in col_config:
            if sortable:
                self._tree.heading(col, text=heading, command=lambda c=col: self._sort_by(c))
            else:
                self._tree.heading(col, text=heading)
            self._tree.column(col, width=width, minwidth=40)

        # Colour tags for classifications
        self._tree.tag_configure("Safe",       foreground=STYLES["success"])
        self._tree.tag_configure("Suspicious", foreground=STYLES["warning"])
        self._tree.tag_configure("Phishing",   foreground=STYLES["danger"])

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=vsb.set)
        self._tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")

        self._tree.bind("<<TreeviewSelect>>", self._on_select)

        # ── Detail panel ───────────────────────────────────────────────────────
        self._detail_frame = tk.Frame(self, bg=STYLES["card_bg"],
                                       highlightbackground=STYLES["border"],
                                       highlightthickness=1)
        self._detail_frame.grid(row=2, column=0, padx=24, pady=(8, 16), sticky="ew")
        self._detail_frame.columnconfigure(0, weight=1)

        tk.Label(self._detail_frame, text="Selected Record Detail",
                 font=STYLES["font_sub"], bg=STYLES["card_bg"],
                 fg=STYLES["fg"]).grid(row=0, column=0, sticky="w", padx=14, pady=(10, 4))

        self._detail_url_var = tk.StringVar(value="Select a row to view details.")
        tk.Label(self._detail_frame, textvariable=self._detail_url_var,
                 font=STYLES["font_code"], bg=STYLES["card_bg"],
                 fg=STYLES["fg"], wraplength=680, justify="left").grid(
            row=1, column=0, sticky="w", padx=14, pady=(0, 8))

        self._detail_feats_var = tk.StringVar()
        tk.Label(self._detail_frame, textvariable=self._detail_feats_var,
                 font=STYLES["font_small"], bg=STYLES["card_bg"],
                 fg=STYLES["fg"], justify="left").grid(
            row=2, column=0, sticky="w", padx=14, pady=(0, 10))

    # ── Data loading ───────────────────────────────────────────────────────────

    def refresh(self):
        """Load (or reload) scan history from database. Called on screen switch."""
        try:
            self._records = self.controller.get_history()
        except Exception as e:
            self._records = []
        self._filter_table()

    def _filter_table(self):
        """Filter table rows by search string and reload the Treeview."""
        query = self._search_var.get().lower()
        for item in self._tree.get_children():
            self._tree.delete(item)

        filtered = [
            r for r in self._records
            if query in r["url"].lower()
            or query in r["classification"].lower()
            or query in str(r["score"])
        ]

        for r in filtered:
            url_display = r["url"] if len(r["url"]) <= 60 else r["url"][:57] + "…"
            tag = r["classification"]
            self._tree.insert("", "end", iid=str(r["id"]),
                               values=(r["id"], url_display, r["score"],
                                       r["classification"], r["scanned_at"]),
                               tags=(tag,))

    # ── Interactions ───────────────────────────────────────────────────────────

    def _sort_by(self, col: str):
        """Toggle sort order and re-filter with sorted records."""
        if self._sort_col == col:
            self._sort_rev = not self._sort_rev
        else:
            self._sort_col = col
            self._sort_rev = (col == "score")

        reverse = self._sort_rev
        self._records.sort(key=lambda r: r.get(col, ""), reverse=reverse)
        self._filter_table()

    def _on_select(self, event=None):
        """Show full URL and features for the selected row in the detail panel."""
        selection = self._tree.selection()
        if not selection:
            return
        scan_id = int(selection[0])
        record = next((r for r in self._records if r["id"] == scan_id), None)
        if not record:
            return

        self._detail_url_var.set(f"URL: {record['url']}")
        self._del_btn.config(state="normal")

        feats = record.get("features", [])
        if feats:
            feat_text = "  " + "   ".join(
                f"{f['name'].replace('kw_','').replace('_',' ').title()} ({f['weight']:.1f})"
                for f in feats
            )
        else:
            feat_text = "  No features triggered."
        self._detail_feats_var.set(feat_text)

    def _delete_record(self):
        """Delete selected scan record after user confirmation."""
        selection = self._tree.selection()
        if not selection:
            return
        scan_id = int(selection[0])
        if messagebox.askyesno("Confirm Delete",
                               f"Delete scan record #{scan_id}? This cannot be undone."):
            try:
                self.controller.delete_scan(scan_id)
                self.refresh()
                self._detail_url_var.set("Select a row to view details.")
                self._detail_feats_var.set("")
                self._del_btn.config(state="disabled")
            except Exception as e:
                messagebox.showerror("Delete Failed", str(e))

    def _export_csv(self):
        """Open file dialog and export scan history to CSV."""
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            title="Export Scan History",
        )
        if not path:
            return
        try:
            self.controller.export_csv(path)
            messagebox.showinfo("Export Complete", f"History exported to:\n{path}")
        except Exception as e:
            messagebox.showerror("Export Failed", str(e))
