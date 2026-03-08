"""
gui/__init__.py
---------------
Shared style constants imported by all four GUI screen modules.
Centralising styles here ensures visual consistency across every screen.
Changing the primary colour or font here affects all screens simultaneously.
"""

STYLES = {
    "bg":           "#F5F7FA",
    "fg":           "#1A1A2E",
    "accent":       "#2E5496",
    "accent_light": "#4A7FCC",
    "danger":       "#C0392B",
    "success":      "#27AE60",
    "warning":      "#E67E22",
    "card_bg":      "#FFFFFF",
    "border":       "#D0D7DE",
    "font_head":    ("Arial", 14, "bold"),
    "font_sub":     ("Arial", 11, "bold"),
    "font_body":    ("Arial", 10),
    "font_small":   ("Arial", 9),
    "font_code":    ("Courier", 9),
    "btn_pad":      {"padx": 14, "pady": 6},
    "entry_pad":    {"padx": 8, "pady": 6},
}
