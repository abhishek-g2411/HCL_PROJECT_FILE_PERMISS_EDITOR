"""Folder Scanner Page: Select directory, configure options, run/stop live scan, or launch Demo Sandbox."""

from __future__ import annotations

import os
import queue
import threading
from tkinter import filedialog, messagebox
import customtkinter as ctk

from gui.theme import COLORS, FONTS


class ScanPage(ctk.CTkFrame):
    """GUI view for selecting a folder and running asynchronous permission scans."""

    def __init__(self, master, app_controller) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app_controller
        self._stop_event = threading.Event()
        self._scan_thread: threading.Thread | None = None
        self._msg_queue: queue.Queue = queue.Queue()
        self._is_scanning = False

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        self._build_header()
        self._build_controls()
        self._build_progress_panel()
        self._build_log_panel()

    def _build_header(self) -> None:
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr,
            text="Folder Permission Scanner",
            font=FONTS["h1"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            hdr,
            text="Select a specific folder to audit. System directories are excluded by default and admin rights are not required.",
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
            text="Target Folder:",
            font=FONTS["h3"],
            text_color=COLORS["text_primary"],
        ).grid(row=0, column=0, padx=(16, 10), pady=(16, 10), sticky="w")

        self.path_var = ctk.StringVar(value="")
        self.path_entry = ctk.CTkEntry(
            card,
            textvariable=self.path_var,
            placeholder_text="Choose a folder to audit (e.g., Documents, Project folder, or Demo Sandbox)...",
            fg_color=COLORS["bg_root"],
            border_color=COLORS["border"],
            height=38,
        )
        self.path_entry.grid(row=0, column=1, padx=4, pady=(16, 10), sticky="ew")

        self.browse_btn = ctk.CTkButton(
            card,
            text="Browse Folder",
            width=130,
            height=38,
            fg_color=COLORS["bg_card_alt"],
            hover_color="#334155",
            command=self._browse_folder,
        )
        self.browse_btn.grid(row=0, column=2, padx=(8, 16), pady=(16, 10))

        # Options row
        opts = ctk.CTkFrame(card, fg_color="transparent")
        opts.grid(row=1, column=0, columnspan=3, sticky="ew", padx=16, pady=(0, 12))

        self.exclude_sys_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            opts,
            text="Exclude system directories by default (Windows, Program Files, ProgramData, /proc, /sys)",
            variable=self.exclude_sys_var,
            text_color=COLORS["text_secondary"],
            font=FONTS["small"],
        ).pack(side="left", padx=(0, 20))

        self.follow_links_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            opts,
            text="Follow symbolic links",
            variable=self.follow_links_var,
            text_color=COLORS["text_secondary"],
            font=FONTS["small"],
        ).pack(side="left")

        # Action buttons row
        actions = ctk.CTkFrame(card, fg_color="transparent")
        actions.grid(row=2, column=0, columnspan=3, sticky="ew", padx=16, pady=(0, 16))

        self.start_btn = ctk.CTkButton(
            actions,
            text="Start Security Scan",
            width=170,
            height=38,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=FONTS["h3"],
            command=self._start_scan_clicked,
        )
        self.start_btn.pack(side="left", padx=(0, 10))

        self.stop_btn = ctk.CTkButton(
            actions,
            text="Stop Scan",
            width=120,
            height=38,
            fg_color=COLORS["danger"],
            hover_color=COLORS["danger_hover"],
            state="disabled",
            command=self._stop_scan_clicked,
        )
        self.stop_btn.pack(side="left", padx=(0, 10))

        self.demo_btn = ctk.CTkButton(
            actions,
            text="Create & Scan Safe Test Sandbox",
            width=230,
            height=38,
            fg_color=COLORS["bg_card_alt"],
            hover_color="#334155",
            border_color=COLORS["accent_teal"],
            border_width=1,
            command=self.app.run_demo_sandbox_scan,
        )
        self.demo_btn.pack(side="right")

    def _build_progress_panel(self) -> None:
        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        card.grid(row=2, column=0, sticky="ew", pady=(0, 12))
        card.grid_columnconfigure(0, weight=1)

        self.status_lbl = ctk.CTkLabel(
            card,
            text="Status: Idle — ready to scan a selected directory.",
            font=FONTS["h3"],
            text_color=COLORS["text_primary"],
            anchor="w",
        )
        self.status_lbl.grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 4))

        self.current_path_lbl = ctk.CTkLabel(
            card,
            text="Current item: —",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        )
        self.current_path_lbl.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 8))

        self.progress_bar = ctk.CTkProgressBar(
            card,
            mode="indeterminate",
            progress_color=COLORS["accent"],
            fg_color=COLORS["bg_root"],
            height=10,
        )
        self.progress_bar.grid(row=2, column=0, sticky="ew", padx=16, pady=(0, 10))
        self.progress_bar.set(0)

        counters = ctk.CTkFrame(card, fg_color="transparent")
        counters.grid(row=3, column=0, sticky="ew", padx=16, pady=(0, 12))

        self.cnt_files_lbl = ctk.CTkLabel(counters, text="Files: 0", font=FONTS["body"], text_color=COLORS["text_primary"])
        self.cnt_files_lbl.pack(side="left", padx=(0, 20))

        self.cnt_folders_lbl = ctk.CTkLabel(counters, text="Folders: 0", font=FONTS["body"], text_color=COLORS["text_primary"])
        self.cnt_folders_lbl.pack(side="left", padx=(0, 20))

        self.cnt_risky_lbl = ctk.CTkLabel(counters, text="Risky Found: 0", font=FONTS["body"], text_color=COLORS["warning"])
        self.cnt_risky_lbl.pack(side="left", padx=(0, 20))

        self.cnt_critical_lbl = ctk.CTkLabel(counters, text="Critical: 0", font=FONTS["body"], text_color=COLORS["danger"])
        self.cnt_critical_lbl.pack(side="left", padx=(0, 20))

        self.cnt_inacc_lbl = ctk.CTkLabel(counters, text="Inaccessible: 0", font=FONTS["body"], text_color=COLORS["text_secondary"])
        self.cnt_inacc_lbl.pack(side="left")

    def _build_log_panel(self) -> None:
        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        card.grid(row=3, column=0, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            card,
            text="Live Scan Activity Log",
            font=FONTS["h3"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w", padx=16, pady=(12, 6))

        self.log_box = ctk.CTkTextbox(
            card,
            fg_color=COLORS["bg_root"],
            text_color=COLORS["text_secondary"],
            font=FONTS["mono"],
            border_color=COLORS["border"],
            border_width=1,
        )
        self.log_box.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 14))
        self.log_box.configure(state="disabled")

    def _append_log(self, text: str) -> None:
        self.log_box.configure(state="normal")
        self.log_box.insert("end", text + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _clear_log(self) -> None:
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def _browse_folder(self) -> None:
        chosen = filedialog.askdirectory(title="Select Folder to Audit")
        if chosen:
            self.path_var.set(os.path.abspath(chosen))

    def _start_scan_clicked(self) -> None:
        folder = self.path_var.get().strip()
        if not folder:
            messagebox.showwarning("Folder Required", "Please select a folder before starting the scan.")
            return
        if not os.path.isdir(folder):
            messagebox.showerror("Invalid Folder", f"The selected folder does not exist:\n{folder}")
            return

        # Warn if user picks a drive root
        drive, tail = os.path.splitdrive(os.path.abspath(folder))
        if tail in ("", "\\", "/"):
            proceed = messagebox.askyesno(
                "Large Root Directory Warning",
                "You selected a drive/filesystem root. Scanning the entire root can take a very long time.\n\n"
                "Are you sure you want to continue? (Recommended: select a specific project or user subfolder instead.)",
            )
            if not proceed:
                return

        self.start_scan(folder, is_demo_scan=False)

    def start_scan(self, folder: str, is_demo_scan: bool = False) -> None:
        """Start scanning folder on a background thread."""
        if self._is_scanning:
            return

        self.path_var.set(os.path.abspath(folder))
        self._is_scanning = True
        self._stop_event.clear()
        self._clear_log()
        self._append_log(f"Starting scan of: {folder}")
        if is_demo_scan:
            self._append_log("Mode: Safe Test Sandbox (temporary isolated demo files)")

        self.start_btn.configure(state="disabled")
        self.demo_btn.configure(state="disabled")
        self.browse_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status_lbl.configure(text="Status: Scanning in progress...", text_color=COLORS["accent"])
        self.progress_bar.configure(mode="indeterminate")
        self.progress_bar.start()

        exclude_sys = self.exclude_sys_var.get()
        follow_links = self.follow_links_var.get()

        def worker() -> None:
            try:
                summary, findings = self.app.scanner.scan_folder(
                    target_folder=folder,
                    exclude_system_dirs=exclude_sys,
                    follow_symlinks=follow_links,
                    stop_event=self._stop_event,
                    progress_callback=lambda info: self._msg_queue.put(("progress", info)),
                    is_demo_scan=is_demo_scan,
                )
                self._msg_queue.put(("done", (summary, findings)))
            except Exception as exc:
                self._msg_queue.put(("error", str(exc)))

        self._scan_thread = threading.Thread(target=worker, daemon=True)
        self._scan_thread.start()
        self.after(80, self._poll_queue)

    def _stop_scan_clicked(self) -> None:
        if self._is_scanning:
            self._stop_event.set()
            self.stop_btn.configure(state="disabled")
            self.status_lbl.configure(text="Status: Stopping scan safely...", text_color=COLORS["warning"])
            self._append_log("Stop requested by user — finishing current entry...")

    def _poll_queue(self) -> None:
        try:
            while True:
                kind, payload = self._msg_queue.get_nowait()
                if kind == "progress":
                    self.cnt_files_lbl.configure(text=f"Files: {payload['total_files']:,}")
                    self.cnt_folders_lbl.configure(text=f"Folders: {payload['total_folders']:,}")
                    self.cnt_risky_lbl.configure(text=f"Risky Found: {payload['risky_files']:,}")
                    self.cnt_critical_lbl.configure(text=f"Critical: {payload['critical_count']:,}")
                    self.cnt_inacc_lbl.configure(text=f"Inaccessible: {payload['inaccessible_count']:,}")
                    cur = payload.get("current_path", "")
                    if len(cur) > 95:
                        cur = "..." + cur[-92:]
                    self.current_path_lbl.configure(text=f"Current item: {cur}")
                    if payload.get("message"):
                        self._append_log(payload["message"])
                elif kind == "done":
                    summary, findings = payload
                    self._finish_ui()
                    self.app.on_scan_completed(summary, findings)
                    self.status_lbl.configure(
                        text=f"Status: Scan {summary.status} ({summary.total_files} files, {summary.risky_files} risky)",
                        text_color=COLORS["success"] if summary.status == "Completed" else COLORS["warning"],
                    )
                    self._append_log(
                        f"Scan {summary.status}: {summary.total_files} files, {summary.total_folders} folders, "
                        f"{summary.risky_files} risky ({summary.critical_count} Critical) in {summary.duration_seconds}s."
                    )
                    return
                elif kind == "error":
                    self._finish_ui()
                    self.status_lbl.configure(text=f"Status: Error — {payload}", text_color=COLORS["danger"])
                    self._append_log(f"ERROR: {payload}")
                    messagebox.showerror("Scan Error", str(payload))
                    return
        except queue.Empty:
            pass

        if self._is_scanning:
            self.after(80, self._poll_queue)

    def _finish_ui(self) -> None:
        self._is_scanning = False
        self.progress_bar.stop()
        self.progress_bar.configure(mode="determinate")
        self.progress_bar.set(1.0)
        self.start_btn.configure(state="normal")
        self.demo_btn.configure(state="normal")
        self.browse_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
