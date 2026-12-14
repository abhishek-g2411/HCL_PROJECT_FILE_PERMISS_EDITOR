"""Permission Details Page: Deep inspection view for a selected file or folder."""

from __future__ import annotations

from tkinter import ttk
from typing import Optional
import customtkinter as ctk

from gui.theme import COLORS, FONTS, format_bytes
from modules.models import RISK_COLORS, ScanFinding


class DetailsPage(ctk.CTkFrame):
    """Displays metadata, full ACL/POSIX entries, risk score, and 4-part risk explanations."""

    def __init__(self, master, app_controller) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app_controller
        self._current_finding: Optional[ScanFinding] = None

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._build_header()

        self.scroll = ctk.CTkScrollableFrame(
            self,
            fg_color="transparent",
            scrollbar_button_color=COLORS["bg_card_alt"],
        )
        self.scroll.grid(row=1, column=0, sticky="nsew")
        self.scroll.grid_columnconfigure(0, weight=1)

        self._render_empty()

    def _build_header(self) -> None:
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr,
            text="File & Permission Details",
            font=FONTS["h1"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        btn_box = ctk.CTkFrame(hdr, fg_color="transparent")
        btn_box.grid(row=0, column=1, sticky="e")

        ctk.CTkButton(
            btn_box,
            text="Back to Scan Results",
            fg_color=COLORS["bg_card_alt"],
            hover_color="#334155",
            command=lambda: self.app.show_page("results"),
        ).pack(side="left", padx=(0, 8))

        self.rem_btn = ctk.CTkButton(
            btn_box,
            text="Open in Remediation",
            fg_color=COLORS["warning"],
            hover_color="#EA580C",
            state="disabled",
            command=self._open_remediation,
        )
        self.rem_btn.pack(side="left")

    def _clear_scroll(self) -> None:
        for child in self.scroll.winfo_children():
            child.destroy()

    def _render_empty(self) -> None:
        self._clear_scroll()
        card = ctk.CTkFrame(
            self.scroll,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        card.grid(row=0, column=0, sticky="ew", pady=10)
        ctk.CTkLabel(
            card,
            text="No file selected yet.\nGo to 'Scan Results' and double-click any row (or click 'Inspect Permission Details') to view its full analysis.",
            font=FONTS["body"],
            text_color=COLORS["text_secondary"],
            justify="center",
        ).pack(padx=24, pady=40)

    def show_finding(self, finding: Optional[ScanFinding]) -> None:
        self._current_finding = finding
        if finding is None:
            self.rem_btn.configure(state="disabled")
            self._render_empty()
            return

        self.rem_btn.configure(state="normal" if finding.risk_level != "Secure" else "disabled")
        self._clear_scroll()

        risk_color = RISK_COLORS.get(finding.risk_level, COLORS["accent"])

        # 1. File Overview Card
        meta_card = ctk.CTkFrame(
            self.scroll,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        meta_card.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        meta_card.grid_columnconfigure(1, weight=1)

        top = ctk.CTkFrame(meta_card, fg_color="transparent")
        top.grid(row=0, column=0, columnspan=2, sticky="ew", padx=16, pady=(14, 8))
        top.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top,
            text=finding.name,
            font=FONTS["h2"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        badge = ctk.CTkLabel(
            top,
            text=f"  {finding.risk_level.upper()}  •  Score: {finding.risk_score}/100  ",
            fg_color=risk_color,
            text_color="#0F172A" if finding.risk_level in ("Medium", "Low") else "#FFFFFF",
            font=("Segoe UI", 11, "bold"),
            corner_radius=6,
            height=28,
        )
        badge.grid(row=0, column=1, sticky="e")

        meta_rows = [
            ("Full Path", finding.full_path),
            ("File Type", f"{finding.file_type} ({'Directory' if finding.is_dir else 'File'})"),
            ("File Size", "Directory" if finding.is_dir else f"{format_bytes(finding.size_bytes)} ({finding.size_bytes:,} bytes)"),
            ("Owner", finding.owner),
            ("Created Date", finding.created_at),
            ("Modified Date", finding.modified_at),
            ("Summary", finding.current_permissions),
            ("Recommended Config", finding.recommended_config),
        ]
        for idx, (label, val) in enumerate(meta_rows, start=1):
            ctk.CTkLabel(
                meta_card,
                text=f"{label}:",
                font=FONTS["h3"],
                text_color=COLORS["text_secondary"],
                anchor="w",
                width=165,
            ).grid(row=idx, column=0, padx=(16, 10), pady=4, sticky="nw")

            ctk.CTkLabel(
                meta_card,
                text=str(val),
                font=FONTS["body"],
                text_color=COLORS["text_primary"],
                anchor="w",
                wraplength=760,
                justify="left",
            ).grid(row=idx, column=1, padx=(0, 16), pady=4, sticky="ew")

        if finding.permission_info and finding.permission_info.limitations_note:
            ctk.CTkLabel(
                meta_card,
                text=f"Platform Note ({finding.permission_info.platform_name}): {finding.permission_info.limitations_note}",
                font=FONTS["small"],
                text_color=COLORS["accent_teal"],
                anchor="w",
                wraplength=920,
                justify="left",
            ).grid(row=len(meta_rows) + 1, column=0, columnspan=2, padx=16, pady=(8, 14), sticky="ew")

        # 2. ACL / Permission Entries Table
        acl_card = ctk.CTkFrame(
            self.scroll,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        acl_card.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        acl_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            acl_card,
            text="Permission Entries (NTFS ACEs / POSIX Subjects)",
            font=FONTS["h2"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, padx=16, pady=(12, 6), sticky="w")

        aces = finding.permission_info.aces if finding.permission_info else []
        if aces:
            tree = ttk.Treeview(
                acl_card,
                columns=("principal", "type", "rights", "inherited", "sid"),
                show="headings",
                style="Cyber.Treeview",
                height=min(8, max(3, len(aces))),
            )
            for cid, title, w in (
                ("principal", "Principal / Subject", 220),
                ("type", "Type", 70),
                ("rights", "Rights", 240),
                ("inherited", "Inherited", 90),
                ("sid", "SID / UID", 220),
            ):
                tree.heading(cid, text=title)
                tree.column(cid, width=w, stretch=True)

            for ace in aces:
                tree.insert(
                    "",
                    "end",
                    values=(
                        ace.principal,
                        ace.access_type,
                        ace.rights_summary,
                        "Yes" if ace.is_inherited else "Explicit",
                        ace.sid,
                    ),
                )
            tree.grid(row=1, column=0, padx=16, pady=(0, 14), sticky="ew")
        else:
            ctk.CTkLabel(
                acl_card,
                text="No detailed ACE entries available.",
                font=FONTS["body"],
                text_color=COLORS["text_secondary"],
            ).grid(row=1, column=0, padx=16, pady=(0, 14), sticky="w")

        # 3. Security Findings & 4-Part Explanations
        issues_card = ctk.CTkFrame(
            self.scroll,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        issues_card.grid(row=2, column=0, sticky="ew", pady=(0, 12))
        issues_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            issues_card,
            text=f"Detected Security Issues & Risk Analysis ({len(finding.issues)})",
            font=FONTS["h2"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, padx=16, pady=(12, 8), sticky="w")

        if not finding.issues:
            ctk.CTkLabel(
                issues_card,
                text="No permission misconfigurations detected. Access follows the Principle of Least Privilege.",
                font=FONTS["body"],
                text_color=COLORS["success"],
                anchor="w",
            ).grid(row=1, column=0, padx=16, pady=(0, 14), sticky="w")
        else:
            for idx, issue in enumerate(finding.issues, start=1):
                box = ctk.CTkFrame(
                    issues_card,
                    fg_color=COLORS["bg_card_alt"],
                    border_color=RISK_COLORS.get(issue.severity, COLORS["border"]),
                    border_width=1,
                    corner_radius=8,
                )
                box.grid(row=idx, column=0, padx=16, pady=(0, 10), sticky="ew")
                box.grid_columnconfigure(0, weight=1)

                ctk.CTkLabel(
                    box,
                    text=f"[{issue.severity.upper()}] {issue.title}",
                    font=FONTS["h3"],
                    text_color=RISK_COLORS.get(issue.severity, COLORS["text_primary"]),
                    anchor="w",
                ).grid(row=0, column=0, padx=12, pady=(10, 6), sticky="w")

                details_text = (
                    f"1. Detected Permission: {issue.detected_permission}\n"
                    f"2. Why It Is Dangerous: {issue.danger_explanation}\n"
                    f"3. Security Principle Violated: {issue.violated_principle}\n"
                    f"4. Recommended Action: {issue.recommended_action}"
                )
                ctk.CTkLabel(
                    box,
                    text=details_text,
                    font=FONTS["body"],
                    text_color=COLORS["text_primary"],
                    anchor="w",
                    justify="left",
                    wraplength=880,
                ).grid(row=1, column=0, padx=12, pady=(0, 10), sticky="ew")

    def _open_remediation(self) -> None:
        if self._current_finding:
            self.app.open_in_remediation(self._current_finding)
