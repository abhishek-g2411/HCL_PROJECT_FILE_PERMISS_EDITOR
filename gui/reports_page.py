"""Reports Page: Preview audit summaries and export downloadable CSV and PDF reports."""

from __future__ import annotations

import os
from tkinter import filedialog, messagebox
from typing import Dict, List, Optional
import customtkinter as ctk

from gui.theme import COLORS, FONTS
from modules.models import ScanSummary


class ReportsPage(ctk.CTkFrame):
    """Allows exporting any saved scan into CSV or PDF audit reports."""

    def __init__(self, master, app_controller) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app_controller
        self._scans_by_label: Dict[str, ScanSummary] = {}

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_controls()
        self._build_preview()

    def _build_header(self) -> None:
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr,
            text="Audit Report Generation",
            font=FONTS["h1"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            hdr,
            text="Export scan findings and remediation logs as CSV or PDF reports.",
            font=FONTS["body"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).grid(row=1, column=0, sticky="w", pady=(2, 0))

    def _build_controls(self) -> None:
        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        card.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        card.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            card,
            text="Select Scan:",
            font=FONTS["h3"],
            text_color=COLORS["text_primary"],
        ).grid(row=0, column=0, padx=(16, 10), pady=14, sticky="w")

        self.scan_var = ctk.StringVar(value="No scans available")
        self.scan_menu = ctk.CTkOptionMenu(
            card,
            variable=self.scan_var,
            values=["No scans available"],
            fg_color=COLORS["bg_card_alt"],
            command=lambda _: self._update_preview(),
        )
        self.scan_menu.grid(row=0, column=1, padx=6, pady=14, sticky="ew")

        ctk.CTkButton(
            card,
            text="Export CSV Report",
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            command=lambda: self._export("csv"),
        ).grid(row=0, column=2, padx=(10, 6), pady=14)

        ctk.CTkButton(
            card,
            text="Export PDF Report",
            fg_color=COLORS["accent_teal"],
            hover_color="#0D9488",
            text_color="#042F2E",
            font=FONTS["h3"],
            command=lambda: self._export("pdf"),
        ).grid(row=0, column=3, padx=(6, 6), pady=14)

        ctk.CTkButton(
            card,
            text="Open Reports Folder",
            fg_color=COLORS["bg_card_alt"],
            hover_color="#334155",
            command=self._open_reports_folder,
        ).grid(row=0, column=4, padx=(6, 16), pady=14)

    def _build_preview(self) -> None:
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

        ctk.CTkLabel(
            card,
            text="Report Content Preview",
            font=FONTS["h3"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w", padx=16, pady=(12, 6))

        self.preview_box = ctk.CTkTextbox(
            card,
            fg_color=COLORS["bg_root"],
            text_color=COLORS["text_primary"],
            font=FONTS["mono"],
            border_color=COLORS["border"],
            border_width=1,
        )
        self.preview_box.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 14))
        self._set_preview("Run a scan first to preview and export reports.")

    def _set_preview(self, text: str) -> None:
        self.preview_box.configure(state="normal")
        self.preview_box.delete("1.0", "end")
        self.preview_box.insert("1.0", text)
        self.preview_box.configure(state="disabled")

    def refresh(self, scans: List[ScanSummary], current_scan_id: Optional[int] = None) -> None:
        self._scans_by_label.clear()
        if not scans:
            self.scan_menu.configure(values=["No scans available"])
            self.scan_var.set("No scans available")
            self._set_preview("No scans recorded yet. Run a scan in 'Scan Files' to generate reports.")
            return

        labels: List[str] = []
        selected_label: Optional[str] = None
        for s in scans:
            label = f"Scan #{s.scan_id} | {s.scan_date} | {os.path.basename(s.target_folder) or s.target_folder}"
            self._scans_by_label[label] = s
            labels.append(label)
            if current_scan_id is not None and s.scan_id == current_scan_id:
                selected_label = label

        self.scan_menu.configure(values=labels)
        self.scan_var.set(selected_label or labels[0])
        self._update_preview()

    def _update_preview(self) -> None:
        scan = self._scans_by_label.get(self.scan_var.get())
        if not scan or scan.scan_id is None:
            return
        findings = self.app.db.get_scan_findings(scan.scan_id)
        logs = self.app.db.get_remediation_logs(scan.scan_id)

        lines = [
            "FILE PERMISSION MISCONFIGURATION IDENTIFICATION AND CORRECTION SYSTEM",
            "=" * 78,
            f"Scan ID          : #{scan.scan_id}",
            f"Scan Date        : {scan.scan_date}",
            f"Scanned Directory: {scan.target_folder}",
            f"Files / Folders  : {scan.total_files} files, {scan.total_folders} folders",
            f"Secure Items     : {scan.secure_files}",
            f"Risky Items      : {scan.risky_files} (Critical: {scan.critical_count}, High: {scan.high_count}, Medium: {scan.medium_count}, Low: {scan.low_count})",
            f"Fixes Applied    : {scan.applied_corrections}",
            "",
            "TOP FINDINGS PREVIEW:",
            "-" * 78,
        ]
        for f in sorted(findings, key=lambda x: -x.risk_score)[:15]:
            lines.append(f"[{f.risk_level:8s}] {f.name} ({f.file_type}) -> {f.issue_description}")
            lines.append(f"           Rec: {f.recommended_action}")
        if logs:
            lines.extend(["", "REMEDIATION LOG PREVIEW:", "-" * 78])
            for log in logs[:10]:
                lines.append(f"{log['timestamp']} | {log['action_type']} | {log['status']} | {log['file_path']}")
        self._set_preview("\n".join(lines))

    def _export(self, fmt: str) -> None:
        scan = self._scans_by_label.get(self.scan_var.get())
        if not scan or scan.scan_id is None:
            messagebox.showwarning("No Scan", "Run a scan before exporting a report.")
            return

        default_path = self.app.report_generator.default_filename(scan, fmt)
        ext_filter = [("CSV files", "*.csv")] if fmt == "csv" else [("PDF files", "*.pdf")]
        chosen = filedialog.asksaveasfilename(
            title=f"Save {fmt.upper()} Audit Report",
            initialdir=os.path.dirname(default_path),
            initialfile=os.path.basename(default_path),
            defaultextension=f".{fmt}",
            filetypes=ext_filter,
        )
        if not chosen:
            return

        findings = self.app.db.get_scan_findings(scan.scan_id)
        logs = self.app.db.get_remediation_logs(scan.scan_id)
        if fmt == "csv":
            out = self.app.report_generator.export_csv(scan, findings, logs, output_path=chosen)
        else:
            out = self.app.report_generator.export_pdf(scan, findings, logs, output_path=chosen)

        messagebox.showinfo("Report Exported", f"{fmt.upper()} report successfully saved to:\n{out}")

    def _open_reports_folder(self) -> None:
        path = self.app.report_generator.reports_dir
        os.makedirs(path, exist_ok=True)
        if os.name == "nt":
            os.startfile(path)
        else:
            messagebox.showinfo("Reports Folder", f"Reports are saved in:\n{path}")
