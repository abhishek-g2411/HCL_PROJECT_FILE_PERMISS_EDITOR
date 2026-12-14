"""Scan Results Page: Searchable, filterable, and sortable audit findings table."""

from __future__ import annotations

from tkinter import messagebox, ttk
from typing import Dict, List
import customtkinter as ctk

from gui.theme import COLORS, FONTS, configure_treeview_style
from modules.models import RISK_ORDER, ScanFinding


COLUMNS = [
    ("name", "Name", 150),
    ("full_path", "Full Path", 260),
    ("file_type", "File Type", 110),
    ("owner", "Owner", 135),
    ("current_permissions", "Current Permissions", 210),
    ("risk_level", "Risk Level", 90),
    ("issue_description", "Issue Description", 210),
    ("recommended_action", "Recommended Action", 210),
]


class ResultsPage(ctk.CTkFrame):
    """Searchable and sortable Treeview showing detailed findings."""

    def __init__(self, master, app_controller) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app_controller
        self._all_findings: List[ScanFinding] = []
        self._visible_map: Dict[str, ScanFinding] = {}
        self._sort_col = "risk_level"
        self._sort_reverse = False

        configure_treeview_style()

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_filters()
        self._build_table()
        self._build_footer()

    def _build_header(self) -> None:
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr,
            text="Detailed Scan Results",
            font=FONTS["h1"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        self.count_lbl = ctk.CTkLabel(
            hdr,
            text="0 findings loaded",
            font=FONTS["body"],
            text_color=COLORS["text_secondary"],
            anchor="e",
        )
        self.count_lbl.grid(row=0, column=1, sticky="e")

    def _build_filters(self) -> None:
        bar = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        bar.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        bar.grid_columnconfigure(0, weight=1)

        self.search_var = ctk.StringVar(value="")
        self.search_var.trace_add("write", lambda *_: self._apply_filters())

        ctk.CTkEntry(
            bar,
            textvariable=self.search_var,
            placeholder_text="Search by file name, path, owner, or issue...",
            fg_color=COLORS["bg_root"],
            border_color=COLORS["border"],
            height=34,
        ).grid(row=0, column=0, padx=(12, 8), pady=10, sticky="ew")

        ctk.CTkLabel(bar, text="Risk:", font=FONTS["small"], text_color=COLORS["text_secondary"]).grid(
            row=0, column=1, padx=(4, 4), pady=10
        )
        self.risk_filter_var = ctk.StringVar(value="All")
        ctk.CTkOptionMenu(
            bar,
            variable=self.risk_filter_var,
            values=["All", "Critical", "High", "Medium", "Low", "Secure"],
            width=120,
            fg_color=COLORS["bg_card_alt"],
            button_color=COLORS["accent"],
            command=lambda _: self._apply_filters(),
        ).grid(row=0, column=2, padx=(0, 10), pady=10)

        ctk.CTkLabel(bar, text="Type:", font=FONTS["small"], text_color=COLORS["text_secondary"]).grid(
            row=0, column=3, padx=(4, 4), pady=10
        )
        self.type_filter_var = ctk.StringVar(value="All")
        ctk.CTkOptionMenu(
            bar,
            variable=self.type_filter_var,
            values=["All", "Folder", "Executable/Script", "Sensitive/Config", "Document", "Other"],
            width=150,
            fg_color=COLORS["bg_card_alt"],
            button_color=COLORS["accent"],
            command=lambda _: self._apply_filters(),
        ).grid(row=0, column=4, padx=(0, 12), pady=10)

    def _build_table(self) -> None:
        frame = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        frame.grid(row=2, column=0, sticky="nsew")
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(0, weight=1)

        col_ids = [c[0] for c in COLUMNS]
        self.tree = ttk.Treeview(
            frame,
            columns=col_ids,
            show="headings",
            style="Cyber.Treeview",
            selectmode="browse",
        )
        for col_id, heading, width in COLUMNS:
            self.tree.heading(col_id, text=heading, command=lambda c=col_id: self._sort_by(c))
            self.tree.column(col_id, width=width, minwidth=70, stretch=True)

        self.tree.tag_configure("Critical", foreground="#FCA5A5")
        self.tree.tag_configure("High", foreground="#FDBA74")
        self.tree.tag_configure("Medium", foreground="#FDE047")
        self.tree.tag_configure("Low", foreground="#7DD3FC")
        self.tree.tag_configure("Secure", foreground="#86EFAC")

        vsb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew", padx=(8, 0), pady=(8, 0))
        vsb.grid(row=0, column=1, sticky="ns", pady=(8, 0), padx=(0, 4))
        hsb.grid(row=1, column=0, sticky="ew", padx=(8, 0), pady=(0, 6))

        self.tree.bind("<Double-1>", lambda _: self._open_selected_details())

    def _build_footer(self) -> None:
        footer = ctk.CTkFrame(self, fg_color="transparent")
        footer.grid(row=3, column=0, sticky="ew", pady=(10, 0))

        ctk.CTkLabel(
            footer,
            text="Tip: Click any column header to sort. Double-click a row to inspect full permission details.",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
        ).pack(side="left")

        ctk.CTkButton(
            footer,
            text="Send to Remediation",
            fg_color=COLORS["warning"],
            hover_color="#EA580C",
            command=self._send_to_remediation,
        ).pack(side="right", padx=(8, 0))

        ctk.CTkButton(
            footer,
            text="Inspect Permission Details",
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            command=self._open_selected_details,
        ).pack(side="right")

    def refresh(self, findings: List[ScanFinding]) -> None:
        self._all_findings = list(findings)
        self._apply_filters()

    def _sort_by(self, col_id: str) -> None:
        if self._sort_col == col_id:
            self._sort_reverse = not self._sort_reverse
        else:
            self._sort_col = col_id
            self._sort_reverse = False
        self._apply_filters()

    def _apply_filters(self) -> None:
        query = self.search_var.get().strip().lower()
        risk_f = self.risk_filter_var.get()
        type_f = self.type_filter_var.get()

        filtered = []
        for f in self._all_findings:
            if risk_f != "All" and f.risk_level != risk_f:
                continue
            if type_f != "All" and f.file_type != type_f:
                continue
            if query:
                haystack = f"{f.name} {f.full_path} {f.owner} {f.current_permissions} {f.issue_description}".lower()
                if query not in haystack:
                    continue
            filtered.append(f)

        def sort_key(item: ScanFinding):
            if self._sort_col == "risk_level":
                return (RISK_ORDER.get(item.risk_level, 99), -item.risk_score, item.name.lower())
            val = getattr(item, self._sort_col, "")
            return str(val).lower()

        filtered.sort(key=sort_key, reverse=self._sort_reverse)

        self.tree.delete(*self.tree.get_children())
        self._visible_map.clear()

        for idx, f in enumerate(filtered):
            iid = f"row_{idx}"
            self._visible_map[iid] = f
            self.tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    f.name,
                    f.full_path,
                    f.file_type,
                    f.owner,
                    f.current_permissions,
                    f.risk_level,
                    f.issue_description,
                    f.recommended_action,
                ),
                tags=(f.risk_level,),
            )

        self.count_lbl.configure(
            text=f"Showing {len(filtered):,} of {len(self._all_findings):,} items"
        )

    def _get_selected_finding(self) -> ScanFinding | None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("No Selection", "Please select a file or folder row first.")
            return None
        return self._visible_map.get(sel[0])

    def _open_selected_details(self) -> None:
        finding = self._get_selected_finding()
        if finding:
            self.app.inspect_finding(finding)

    def _send_to_remediation(self) -> None:
        finding = self._get_selected_finding()
        if finding:
            self.app.open_in_remediation(finding)
