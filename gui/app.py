"""Main CustomTkinter Application Shell with Sidebar Navigation and Controller Logic."""

from __future__ import annotations

import os
from tkinter import messagebox
from typing import Dict, List, Optional
import customtkinter as ctk

from gui.about_page import AboutPage
from gui.dashboard import DashboardPage
from gui.details_page import DetailsPage
from gui.history_page import HistoryPage
from gui.remediation_page import RemediationPage
from gui.reports_page import ReportsPage
from gui.results_page import ResultsPage
from gui.scan_page import ScanPage
from gui.theme import COLORS, FONTS
from modules.database import DatabaseManager
from modules.models import ScanFinding, ScanSummary
from modules.remediation import RemediationManager
from modules.report_generator import ReportGenerator
from modules.scanner import FileScanner
from modules.test_sandbox import cleanup_test_sandbox, create_test_sandbox


NAV_ITEMS = [
    ("dashboard", "Dashboard", "[#]"),
    ("scan", "Scan Files", "[>]"),
    ("results", "Scan Results", "[=]"),
    ("details", "Permission Details", "[i]"),
    ("remediation", "Remediation", "[+]"),
    ("history", "Scan History", "[H]"),
    ("reports", "Reports", "[R]"),
    ("about", "About & Learn", "[?]"),
]


class FilePermissionAuditorApp(ctk.CTk):
    """Root desktop window coordinating all pages, scans, SQLite storage, and remediation."""

    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("File Permission Misconfiguration Identification & Correction System")
        self.geometry("1280x780")
        self.minsize(1060, 680)
        self.configure(fg_color=COLORS["bg_root"])

        # Core backend services
        self.db = DatabaseManager()
        self.scanner = FileScanner()
        self.remediation_manager = RemediationManager()
        self.report_generator = ReportGenerator()

        # Active state
        self.current_summary: Optional[ScanSummary] = None
        self.current_findings: List[ScanFinding] = []
        self._demo_sandboxes: List[str] = []

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._nav_buttons: Dict[str, ctk.CTkButton] = {}
        self._pages: Dict[str, ctk.CTkFrame] = {}

        self._build_sidebar()
        self._build_main_container()
        self._load_latest_from_db()
        self.show_page("dashboard")

        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_sidebar(self) -> None:
        sidebar = ctk.CTkFrame(
            self,
            width=235,
            fg_color=COLORS["bg_sidebar"],
            corner_radius=0,
            border_color=COLORS["border"],
            border_width=1,
        )
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        sidebar.grid_rowconfigure(len(NAV_ITEMS) + 2, weight=1)

        brand = ctk.CTkFrame(sidebar, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="ew", padx=16, pady=(20, 18))

        ctk.CTkLabel(
            brand,
            text="PERMGUARD",
            font=("Segoe UI", 20, "bold"),
            text_color=COLORS["accent"],
            anchor="w",
        ).pack(anchor="w")

        ctk.CTkLabel(
            brand,
            text="Least Privilege Auditor",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(anchor="w")

        for idx, (key, label, icon) in enumerate(NAV_ITEMS, start=1):
            btn = ctk.CTkButton(
                sidebar,
                text=f"  {icon}   {label}",
                anchor="w",
                height=40,
                corner_radius=8,
                fg_color="transparent",
                hover_color=COLORS["bg_card_alt"],
                text_color=COLORS["text_secondary"],
                font=("Segoe UI", 13),
                command=lambda k=key: self.show_page(k),
            )
            btn.grid(row=idx, column=0, sticky="ew", padx=12, pady=3)
            self._nav_buttons[key] = btn

        # Footer badge
        footer = ctk.CTkFrame(sidebar, fg_color=COLORS["bg_card"], corner_radius=8)
        footer.grid(row=len(NAV_ITEMS) + 3, column=0, sticky="ew", padx=12, pady=14)
        ctk.CTkLabel(
            footer,
            text=f"Mode: {'Windows NTFS ACL' if os.name == 'nt' else 'POSIX Permissions'}\nPrinciple: Least Privilege",
            font=("Segoe UI", 10),
            text_color=COLORS["text_muted"],
            justify="left",
        ).pack(padx=10, pady=8, anchor="w")

    def _build_main_container(self) -> None:
        self.content = ctk.CTkFrame(self, fg_color="transparent")
        self.content.grid(row=0, column=1, sticky="nsew", padx=20, pady=18)
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=1)

        self._pages["dashboard"] = DashboardPage(self.content, self)
        self._pages["scan"] = ScanPage(self.content, self)
        self._pages["results"] = ResultsPage(self.content, self)
        self._pages["details"] = DetailsPage(self.content, self)
        self._pages["remediation"] = RemediationPage(self.content, self)
        self._pages["history"] = HistoryPage(self.content, self)
        self._pages["reports"] = ReportsPage(self.content, self)
        self._pages["about"] = AboutPage(self.content, self)

        for page in self._pages.values():
            page.grid(row=0, column=0, sticky="nsew")

    def show_page(self, key: str) -> None:
        page = self._pages.get(key)
        if page is None:
            return
        page.tkraise()

        for nav_key, btn in self._nav_buttons.items():
            if nav_key == key:
                btn.configure(fg_color=COLORS["bg_card_alt"], text_color=COLORS["text_primary"])
            else:
                btn.configure(fg_color="transparent", text_color=COLORS["text_secondary"])

    def _load_latest_from_db(self) -> None:
        latest = self.db.get_latest_scan()
        if latest and latest.scan_id is not None:
            self.current_summary = latest
            self.current_findings = self.db.get_scan_findings(latest.scan_id)
        else:
            self.current_summary = None
            self.current_findings = []
        self._refresh_all_views()

    def _refresh_all_views(self) -> None:
        scans = self.db.get_all_scans()
        scan_id = self.current_summary.scan_id if self.current_summary else None
        logs = self.db.get_remediation_logs(scan_id)

        self._pages["dashboard"].refresh(self.current_summary)
        self._pages["results"].refresh(self.current_findings)
        self._pages["remediation"].refresh(self.current_findings, logs)
        self._pages["history"].refresh(scans)
        self._pages["reports"].refresh(scans, current_scan_id=scan_id)

    def on_scan_completed(self, summary: ScanSummary, findings: List[ScanFinding]) -> None:
        """Persist new scan results to SQLite and update all views."""
        scan_id = self.db.save_scan(summary, findings)
        summary.scan_id = scan_id
        self.current_summary = summary
        self.current_findings = findings
        self._refresh_all_views()
        self.show_page("results")

    def run_demo_sandbox_scan(self) -> None:
        """Create an isolated temporary test folder with misconfigurations and scan it."""
        sandbox = create_test_sandbox()
        self._demo_sandboxes.append(sandbox["root"])
        self.show_page("scan")
        self._pages["scan"].start_scan(sandbox["root"], is_demo_scan=True)

    def inspect_finding(self, finding: ScanFinding) -> None:
        self._pages["details"].show_finding(finding)
        self.show_page("details")

    def open_in_remediation(self, finding: ScanFinding) -> None:
        self.show_page("remediation")
        self._pages["remediation"].focus_finding(finding)

    def apply_remediation_batch(self, selected: List[ScanFinding]) -> None:
        scan_id = self.current_summary.scan_id if self.current_summary else None
        successes = 0
        failures: List[str] = []

        for finding in selected:
            res = self.remediation_manager.apply_remediation(finding, self.db, scan_id=scan_id)
            if res.success and res.updated_finding is not None:
                successes += 1
                # Replace in memory list
                for idx, existing in enumerate(self.current_findings):
                    if existing.full_path == res.updated_finding.full_path:
                        self.current_findings[idx] = res.updated_finding
                        break
            else:
                failures.append(f"{finding.name}: {res.message}")

        if scan_id is not None:
            self.current_summary = self.db.get_scan_by_id(scan_id)
            self.current_findings = self.db.get_scan_findings(scan_id)

        self._refresh_all_views()

        msg = f"Successfully remediated {successes} of {len(selected)} item(s)."
        if failures:
            msg += "\n\nSkipped/Failed:\n" + "\n".join(failures[:10])
        messagebox.showinfo("Remediation Complete", msg)

    def restore_remediation_entry(self, log_entry: dict) -> None:
        res = self.remediation_manager.restore_permissions(log_entry, self.db)
        if self.current_summary and self.current_summary.scan_id is not None:
            self.current_summary = self.db.get_scan_by_id(self.current_summary.scan_id)
            self.current_findings = self.db.get_scan_findings(self.current_summary.scan_id)
        self._refresh_all_views()

        if res.success:
            messagebox.showinfo("Permissions Restored", res.message)
        else:
            messagebox.showerror("Restore Failed", res.message)

    def load_scan_by_id(self, scan_id: int) -> None:
        summary = self.db.get_scan_by_id(scan_id)
        if not summary:
            return
        self.current_summary = summary
        self.current_findings = self.db.get_scan_findings(scan_id)
        self._refresh_all_views()
        self.show_page("dashboard")

    def delete_scan_by_id(self, scan_id: int) -> None:
        self.db.delete_scan(scan_id)
        if self.current_summary and self.current_summary.scan_id == scan_id:
            self._load_latest_from_db()
        else:
            self._refresh_all_views()

    def _on_close(self) -> None:
        for sb in self._demo_sandboxes:
            cleanup_test_sandbox(sb)
        self.destroy()
