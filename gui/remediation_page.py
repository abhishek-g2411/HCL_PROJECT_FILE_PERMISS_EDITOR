"""Permission Remediation Page: Preview, confirm, apply least-privilege fixes, and restore backups."""

from __future__ import annotations

from tkinter import messagebox, ttk
from typing import Dict, List, Optional
import customtkinter as ctk

from gui.theme import COLORS, FONTS
from modules.models import ScanFinding
from modules.remediation import RemediationPreview


class RemediationPage(ctk.CTkFrame):
    """Safe remediation workflow requiring preview and explicit manual confirmation."""

    def __init__(self, master, app_controller) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app_controller
        self._risky_findings: List[ScanFinding] = []
        self._check_vars: Dict[str, ctk.BooleanVar] = {}
        self._active_preview_finding: Optional[ScanFinding] = None
        self._log_map: Dict[str, Dict] = {}

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_top_split()
        self._build_logs_section()

    def _build_header(self) -> None:
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr,
            text="Safe Permission Remediation",
            font=FONTS["h1"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            hdr,
            text="Preview changes, confirm manually, back up original ACLs automatically, and restore anytime. System paths are strictly protected.",
            font=FONTS["body"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).grid(row=1, column=0, sticky="w", pady=(2, 0))

    def _build_top_split(self) -> None:
        split = ctk.CTkFrame(self, fg_color="transparent")
        split.grid(row=1, column=0, sticky="nsew", pady=(0, 10))
        split.grid_columnconfigure(0, weight=1)
        split.grid_columnconfigure(1, weight=1)
        split.grid_rowconfigure(0, weight=1)

        # Left: Selectable Risky Files
        left = ctk.CTkFrame(
            split,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        left.grid_columnconfigure(0, weight=1)
        left.grid_rowconfigure(1, weight=1)

        top_l = ctk.CTkFrame(left, fg_color="transparent")
        top_l.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 6))
        top_l.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top_l,
            text="Risky Items Eligible for Remediation",
            font=FONTS["h3"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkButton(
            top_l,
            text="Select All",
            width=80,
            height=26,
            fg_color=COLORS["bg_card_alt"],
            command=lambda: self._toggle_all(True),
        ).grid(row=0, column=1, padx=(0, 4))

        ctk.CTkButton(
            top_l,
            text="Clear",
            width=65,
            height=26,
            fg_color=COLORS["bg_card_alt"],
            command=lambda: self._toggle_all(False),
        ).grid(row=0, column=2)

        self.list_scroll = ctk.CTkScrollableFrame(left, fg_color=COLORS["bg_root"])
        self.list_scroll.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 10))
        self.list_scroll.grid_columnconfigure(0, weight=1)

        # Right: Preview & Apply Panel
        right = ctk.CTkFrame(
            split,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        right.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            right,
            text="Change Preview (Before -> After)",
            font=FONTS["h3"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w", padx=14, pady=(10, 6))

        self.preview_box = ctk.CTkTextbox(
            right,
            fg_color=COLORS["bg_root"],
            text_color=COLORS["text_primary"],
            font=FONTS["mono"],
            border_color=COLORS["border"],
            border_width=1,
        )
        self.preview_box.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 10))
        self._set_preview_text("Select an item on the left to preview recommended permission changes.")

        btn_row = ctk.CTkFrame(right, fg_color="transparent")
        btn_row.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 12))

        ctk.CTkButton(
            btn_row,
            text="Preview Selected",
            fg_color=COLORS["bg_card_alt"],
            hover_color="#334155",
            command=self._preview_checked,
        ).pack(side="left", padx=(0, 8))

        self.apply_btn = ctk.CTkButton(
            btn_row,
            text="Apply Remediation to Selected",
            fg_color=COLORS["success"],
            hover_color="#16A34A",
            text_color="#052E16",
            font=FONTS["h3"],
            command=self._apply_selected,
        )
        self.apply_btn.pack(side="right")

    def _build_logs_section(self) -> None:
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

        hdr = ctk.CTkFrame(card, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 6))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr,
            text="Remediation & Backup Audit Log",
            font=FONTS["h3"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkButton(
            hdr,
            text="Restore Selected Backup",
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            command=self._restore_selected_log,
        ).grid(row=0, column=1, sticky="e")

        self.log_tree = ttk.Treeview(
            card,
            columns=("id", "timestamp", "action", "path", "original", "new", "status"),
            show="headings",
            style="Cyber.Treeview",
            selectmode="browse",
        )
        for cid, title, w in (
            ("id", "ID", 45),
            ("timestamp", "Timestamp", 130),
            ("action", "Action", 80),
            ("path", "File Path", 260),
            ("original", "Original Permissions", 210),
            ("new", "Updated Permissions", 210),
            ("status", "Status", 80),
        ):
            self.log_tree.heading(cid, text=title)
            self.log_tree.column(cid, width=w, stretch=True)

        vsb = ttk.Scrollbar(card, orient="vertical", command=self.log_tree.yview)
        self.log_tree.configure(yscrollcommand=vsb.set)
        self.log_tree.grid(row=1, column=0, sticky="nsew", padx=(12, 0), pady=(0, 10))
        vsb.grid(row=1, column=1, sticky="ns", padx=(0, 8), pady=(0, 10))

    def _set_preview_text(self, text: str) -> None:
        self.preview_box.configure(state="normal")
        self.preview_box.delete("1.0", "end")
        self.preview_box.insert("1.0", text)
        self.preview_box.configure(state="disabled")

    def _toggle_all(self, val: bool) -> None:
        for var in self._check_vars.values():
            var.set(val)

    def focus_finding(self, finding: ScanFinding) -> None:
        """Select a specific finding and display its preview immediately."""
        if finding.full_path in self._check_vars:
            self._check_vars[finding.full_path].set(True)
        self._show_preview_for([finding])

    def refresh(self, findings: List[ScanFinding], logs: List[Dict]) -> None:
        for child in self.list_scroll.winfo_children():
            child.destroy()
        self._check_vars.clear()

        self._risky_findings = [
            f for f in findings
            if f.risk_level != "Secure" and not f.inaccessible
        ]

        if not self._risky_findings:
            ctk.CTkLabel(
                self.list_scroll,
                text="No remediable risky items in the current scan.",
                font=FONTS["body"],
                text_color=COLORS["text_secondary"],
            ).pack(padx=12, pady=24)
        else:
            for idx, f in enumerate(self._risky_findings):
                var = ctk.BooleanVar(value=False)
                self._check_vars[f.full_path] = var

                row = ctk.CTkFrame(self.list_scroll, fg_color=COLORS["bg_card"], corner_radius=6)
                row.grid(row=idx, column=0, sticky="ew", padx=4, pady=3)
                row.grid_columnconfigure(1, weight=1)

                ctk.CTkCheckBox(
                    row,
                    text="",
                    variable=var,
                    width=24,
                ).grid(row=0, column=0, padx=(8, 4), pady=6)

                lbl = ctk.CTkLabel(
                    row,
                    text=f"[{f.risk_level}] {f.name}\n{f.full_path}",
                    font=FONTS["small"],
                    text_color=COLORS["text_primary"],
                    anchor="w",
                    justify="left",
                )
                lbl.grid(row=0, column=1, sticky="ew", padx=4, pady=4)
                lbl.bind("<Button-1>", lambda _e, item=f: self._show_preview_for([item]))

                ctk.CTkButton(
                    row,
                    text="Preview",
                    width=66,
                    height=26,
                    fg_color=COLORS["bg_card_alt"],
                    command=lambda item=f: self._show_preview_for([item]),
                ).grid(row=0, column=2, padx=8, pady=6)

        # Populate audit log tree
        self.log_tree.delete(*self.log_tree.get_children())
        self._log_map.clear()
        for idx, log in enumerate(logs):
            iid = f"log_{idx}"
            self._log_map[iid] = log
            self.log_tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    log.get("id"),
                    log.get("timestamp"),
                    log.get("action_type"),
                    log.get("file_path"),
                    log.get("original_permissions"),
                    log.get("new_permissions"),
                    log.get("status"),
                ),
            )

    def _get_checked_findings(self) -> List[ScanFinding]:
        return [
            f for f in self._risky_findings
            if self._check_vars.get(f.full_path) and self._check_vars[f.full_path].get()
        ]

    def _preview_checked(self) -> None:
        selected = self._get_checked_findings()
        if not selected:
            messagebox.showinfo("No Items Selected", "Check one or more items on the left to preview changes.")
            return
        self._show_preview_for(selected)

    def _show_preview_for(self, items: List[ScanFinding]) -> None:
        lines: List[str] = []
        for f in items:
            prev: RemediationPreview = self.app.remediation_manager.preview(f)
            lines.append(f"TARGET: {prev.file_path}")
            lines.append(f"STATUS: {'Ready' if prev.can_remediate else 'BLOCKED - ' + prev.block_reason}")
            lines.append(f"BEFORE: {prev.current_permissions}")
            lines.append(f"AFTER : {prev.proposed_permissions}")
            if prev.exact_actions:
                lines.append("ACTIONS:")
                for act in prev.exact_actions:
                    lines.append(f"  {act}")
            lines.append(f"BACKUP: {prev.backup_note}")
            lines.append("-" * 72)
        self._set_preview_text("\n".join(lines))

    def _apply_selected(self) -> None:
        selected = self._get_checked_findings()
        if not selected:
            messagebox.showwarning("No Selection", "Select at least one risky file or folder to remediate.")
            return

        self._show_preview_for(selected)

        confirm = messagebox.askyesno(
            "Confirm Permission Modification",
            f"You are about to modify permissions on {len(selected)} selected item(s) to enforce Least Privilege.\n\n"
            "Original permissions will be backed up before changes are applied.\n\n"
            "Proceed with applying these changes?",
        )
        if not confirm:
            return

        self.app.apply_remediation_batch(selected)

    def _restore_selected_log(self) -> None:
        sel = self.log_tree.selection()
        if not sel:
            messagebox.showinfo("No Log Selected", "Select an 'Applied' remediation row from the log table to restore.")
            return
        log_entry = self._log_map.get(sel[0])
        if not log_entry:
            return
        if log_entry.get("action_type") != "Remediate" or log_entry.get("status") != "Applied":
            messagebox.showinfo("Not Restorable", "Only 'Applied' remediation entries that haven't already been restored can be restored.")
            return

        confirm = messagebox.askyesno(
            "Confirm Permission Restoration",
            f"Restore original permissions for:\n{log_entry.get('file_path')}\n\n"
            f"Original: {log_entry.get('original_permissions')}",
        )
        if not confirm:
            return

        self.app.restore_remediation_entry(log_entry)
