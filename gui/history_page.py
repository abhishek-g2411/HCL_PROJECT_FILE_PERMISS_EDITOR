"""Scan History Page: View past SQLite scans, reload results, and compare two scans."""

from __future__ import annotations

from tkinter import messagebox, ttk
from typing import Dict, List
import customtkinter as ctk

from gui.theme import COLORS, FONTS
from modules.models import ScanSummary


class HistoryPage(ctk.CTkFrame):
    """Displays historical scans from SQLite and allows side-by-side comparison."""

    def __init__(self, master, app_controller) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app_controller
        self._scans: List[ScanSummary] = []
        self._scan_map: Dict[str, ScanSummary] = {}

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_history_table()
        self._build_comparison_panel()

    def _build_header(self) -> None:
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr,
            text="Scan History & Comparison",
            font=FONTS["h1"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        btn_box = ctk.CTkFrame(hdr, fg_color="transparent")
        btn_box.grid(row=0, column=1, sticky="e")

        ctk.CTkButton(
            btn_box,
            text="Load Selected Scan",
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            command=self._load_selected,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            btn_box,
            text="Delete Scan",
            fg_color=COLORS["danger"],
            hover_color=COLORS["danger_hover"],
            command=self._delete_selected,
        ).pack(side="left")

    def _build_history_table(self) -> None:
        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        card.grid(row=1, column=0, sticky="nsew", pady=(0, 10))
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(0, weight=1)

        cols = ("id", "date", "folder", "files", "folders", "risky", "critical", "fixed", "status")
        self.tree = ttk.Treeview(
            card,
            columns=cols,
            show="headings",
            style="Cyber.Treeview",
            selectmode="browse",
        )
        for cid, title, w in (
            ("id", "ID", 45),
            ("date", "Scan Date & Time", 145),
            ("folder", "Scanned Folder", 290),
            ("files", "Files", 65),
            ("folders", "Folders", 65),
            ("risky", "Risky", 65),
            ("critical", "Critical", 65),
            ("fixed", "Fixes", 60),
            ("status", "Status", 90),
        ):
            self.tree.heading(cid, text=title)
            self.tree.column(cid, width=w, stretch=True)

        vsb = ttk.Scrollbar(card, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(10, 0), pady=10)
        vsb.grid(row=0, column=1, sticky="ns", padx=(0, 8), pady=10)

        self.tree.bind("<Double-1>", lambda _: self._load_selected())

    def _build_comparison_panel(self) -> None:
        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        card.grid(row=2, column=0, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)

        bar = ctk.CTkFrame(card, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 8))

        ctk.CTkLabel(
            bar,
            text="Compare Scans:",
            font=FONTS["h3"],
            text_color=COLORS["text_primary"],
        ).pack(side="left", padx=(0, 10))

        self.baseline_var = ctk.StringVar(value="Select Baseline")
        self.baseline_menu = ctk.CTkOptionMenu(
            bar,
            variable=self.baseline_var,
            values=["Select Baseline"],
            width=240,
            fg_color=COLORS["bg_card_alt"],
        )
        self.baseline_menu.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(bar, text="vs", font=FONTS["body"], text_color=COLORS["text_secondary"]).pack(side="left", padx=4)

        self.target_var = ctk.StringVar(value="Select Newer Scan")
        self.target_menu = ctk.CTkOptionMenu(
            bar,
            variable=self.target_var,
            values=["Select Newer Scan"],
            width=240,
            fg_color=COLORS["bg_card_alt"],
        )
        self.target_menu.pack(side="left", padx=(8, 12))

        ctk.CTkButton(
            bar,
            text="Compare Results",
            fg_color=COLORS["accent_teal"],
            hover_color="#0D9488",
            text_color="#042F2E",
            font=FONTS["h3"],
            command=self._run_comparison,
        ).pack(side="left")

        self.compare_box = ctk.CTkTextbox(
            card,
            fg_color=COLORS["bg_root"],
            text_color=COLORS["text_primary"],
            font=FONTS["mono"],
            border_color=COLORS["border"],
            border_width=1,
        )
        self.compare_box.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 12))
        self._set_compare_text("Select two saved scans above and click 'Compare Results' to view security posture changes.")

    def _set_compare_text(self, text: str) -> None:
        self.compare_box.configure(state="normal")
        self.compare_box.delete("1.0", "end")
        self.compare_box.insert("1.0", text)
        self.compare_box.configure(state="disabled")

    def refresh(self, scans: List[ScanSummary]) -> None:
        self._scans = list(scans)
        self.tree.delete(*self.tree.get_children())
        self._scan_map.clear()

        options: List[str] = []
        for idx, s in enumerate(scans):
            iid = f"scan_{idx}"
            self._scan_map[iid] = s
            demo_tag = " (Demo)" if s.is_demo_scan else ""
            self.tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    s.scan_id,
                    s.scan_date,
                    s.target_folder,
                    s.total_files,
                    s.total_folders,
                    s.risky_files,
                    s.critical_count,
                    s.applied_corrections,
                    f"{s.status}{demo_tag}",
                ),
            )
            options.append(f"#{s.scan_id} | {s.scan_date}")

        if options:
            self.baseline_menu.configure(values=options)
            self.target_menu.configure(values=options)
            if len(options) >= 2:
                self.baseline_var.set(options[1])
                self.target_var.set(options[0])
            else:
                self.baseline_var.set(options[0])
                self.target_var.set(options[0])
        else:
            self.baseline_menu.configure(values=["No scans yet"])
            self.target_menu.configure(values=["No scans yet"])
            self.baseline_var.set("No scans yet")
            self.target_var.set("No scans yet")

    def _get_selected_scan(self) -> ScanSummary | None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("No Selection", "Please select a scan row from the history table.")
            return None
        return self._scan_map.get(sel[0])

    def _load_selected(self) -> None:
        scan = self._get_selected_scan()
        if scan and scan.scan_id is not None:
            self.app.load_scan_by_id(scan.scan_id)

    def _delete_selected(self) -> None:
        scan = self._get_selected_scan()
        if not scan or scan.scan_id is None:
            return
        if messagebox.askyesno("Delete Scan Record", f"Delete scan #{scan.scan_id} ({scan.target_folder}) from history?"):
            self.app.delete_scan_by_id(scan.scan_id)

    @staticmethod
    def _parse_id(label: str) -> int | None:
        if not label.startswith("#"):
            return None
        try:
            return int(label.split("|")[0].strip().lstrip("#"))
        except ValueError:
            return None

    def _run_comparison(self) -> None:
        id_a = self._parse_id(self.baseline_var.get())
        id_b = self._parse_id(self.target_var.get())
        if id_a is None or id_b is None:
            messagebox.showinfo("Unavailable", "At least one saved scan is needed for comparison.")
            return

        diff = self.app.db.compare_scans(id_a, id_b)
        sa: ScanSummary = diff["scan_a"]
        sb: ScanSummary = diff["scan_b"]

        lines = [
            f"BASELINE SCAN #{sa.scan_id} ({sa.scan_date}) -> {sa.target_folder}",
            f"COMPARED SCAN #{sb.scan_id} ({sb.scan_date}) -> {sb.target_folder}",
            "=" * 78,
            f"Total Items Delta : {diff['total_items_delta']:+d}",
            f"Risky Items Delta : {diff['risky_delta']:+d}  ({sa.risky_files} -> {sb.risky_files})",
            f"Critical Delta    : {diff['critical_delta']:+d}  ({sa.critical_count} -> {sb.critical_count})",
            f"Secure Items Delta: {diff['secure_delta']:+d}  ({sa.secure_files} -> {sb.secure_files})",
            f"Resolved Paths    : {len(diff['resolved_paths'])}",
            f"Newly Risky Paths : {len(diff['newly_risky_paths'])}",
            "",
        ]
        if diff["resolved_paths"]:
            lines.append("Resolved (Risky -> Secure):")
            for p in diff["resolved_paths"][:25]:
                lines.append(f"  + {p}")
            lines.append("")
        if diff["newly_risky_paths"]:
            lines.append("Newly Flagged Risky Paths:")
            for p in diff["newly_risky_paths"][:25]:
                lines.append(f"  ! {p}")
        self._set_compare_text("\n".join(lines))
