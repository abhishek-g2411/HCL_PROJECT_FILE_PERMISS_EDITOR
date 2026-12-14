"""Shared cybersecurity dark-theme palette, fonts, and reusable UI widgets."""

from __future__ import annotations

from tkinter import ttk
import customtkinter as ctk


COLORS = {
    "bg_root": "#0B1120",
    "bg_sidebar": "#111827",
    "bg_card": "#162032",
    "bg_card_alt": "#1E293B",
    "border": "#263449",
    "accent": "#0EA5E9",
    "accent_hover": "#0284C7",
    "accent_teal": "#14B8A6",
    "danger": "#EF4444",
    "danger_hover": "#DC2626",
    "warning": "#F97316",
    "medium": "#EAB308",
    "low": "#38BDF8",
    "success": "#22C55E",
    "text_primary": "#F8FAFC",
    "text_secondary": "#94A3B8",
    "text_muted": "#64748B",
}

FONTS = {
    "h1": ("Segoe UI", 22, "bold"),
    "h2": ("Segoe UI", 16, "bold"),
    "h3": ("Segoe UI", 13, "bold"),
    "body": ("Segoe UI", 12),
    "small": ("Segoe UI", 11),
    "kpi_val": ("Segoe UI", 26, "bold"),
    "mono": ("Consolas", 11),
}


def format_bytes(size: int) -> str:
    """Format byte size into human-readable units."""
    if size < 1024:
        return f"{size} B"
    size_f = float(size)
    for unit in ("KB", "MB", "GB", "TB"):
        size_f /= 1024.0
        if size_f < 1024.0 or unit == "TB":
            return f"{size_f:.1f} {unit}"
    return f"{size} B"


def configure_treeview_style() -> None:
    """Configure dark cybersecurity styling for ttk.Treeview widgets."""
    style = ttk.Style()
    style.theme_use("clam")

    style.configure(
        "Cyber.Treeview",
        background=COLORS["bg_card"],
        foreground=COLORS["text_primary"],
        fieldbackground=COLORS["bg_card"],
        bordercolor=COLORS["border"],
        borderwidth=0,
        rowheight=30,
        font=("Segoe UI", 10),
    )
    style.map(
        "Cyber.Treeview",
        background=[("selected", "#1D4ED8")],
        foreground=[("selected", "#FFFFFF")],
    )
    style.configure(
        "Cyber.Treeview.Heading",
        background=COLORS["bg_card_alt"],
        foreground=COLORS["text_primary"],
        relief="flat",
        font=("Segoe UI", 10, "bold"),
        padding=(6, 6),
    )
    style.map(
        "Cyber.Treeview.Heading",
        background=[("active", "#283548")],
    )


class KPICard(ctk.CTkFrame):
    """Dark metric card with colored accent strip, label, and live value."""

    def __init__(
        self,
        master,
        title: str,
        value: str = "0",
        accent_color: str = COLORS["accent"],
        subtitle: str = "",
        **kwargs,
    ) -> None:
        super().__init__(
            master,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
            **kwargs,
        )
        self.grid_columnconfigure(1, weight=1)

        strip = ctk.CTkFrame(self, width=5, fg_color=accent_color, corner_radius=4)
        strip.grid(row=0, column=0, rowspan=3, sticky="ns", padx=(10, 12), pady=12)

        self.title_lbl = ctk.CTkLabel(
            self,
            text=title,
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        )
        self.title_lbl.grid(row=0, column=1, sticky="ew", padx=(0, 12), pady=(12, 2))

        self.value_lbl = ctk.CTkLabel(
            self,
            text=value,
            font=FONTS["kpi_val"],
            text_color=COLORS["text_primary"],
            anchor="w",
        )
        self.value_lbl.grid(row=1, column=1, sticky="ew", padx=(0, 12), pady=0)

        self.sub_lbl = ctk.CTkLabel(
            self,
            text=subtitle,
            font=("Segoe UI", 10),
            text_color=COLORS["text_muted"],
            anchor="w",
        )
        self.sub_lbl.grid(row=2, column=1, sticky="ew", padx=(0, 12), pady=(2, 10))

    def set_value(self, value: str, subtitle: str | None = None) -> None:
        self.value_lbl.configure(text=value)
        if subtitle is not None:
            self.sub_lbl.configure(text=subtitle)
