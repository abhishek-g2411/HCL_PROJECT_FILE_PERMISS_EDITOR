"""Security Education & About Project Page."""

from __future__ import annotations

import os
import platform
import customtkinter as ctk

from gui.theme import COLORS, FONTS


EDUCATION_CARDS = [
    (
        "1. What Are File Permissions?",
        "Permissions tell the OS which accounts or programs can read, change, run, or delete a file or folder.\n"
        "- Windows (NTFS): Stored as DACLs containing ACE rules mapped to SIDs like Owner, Administrators, "
        "SYSTEM, Users, or Everyone.\n"
        "- Linux/macOS (POSIX): Split across Owner, Group, and Others along with special flags "
        "(SUID, SGID, Sticky Bit).",
    ),
    (
        "2. Read, Write, and Execute Rights",
        "- Read (R): Opens files or lists folder contents. Leaving .env or .key files readable by Everyone "
        "exposes tokens and passwords.\n"
        "- Write / Modify (W/M): Allows editing, deleting, or dropping new files. Giving write access on "
        "scripts or binaries lets other accounts swap in malicious code.\n"
        "- Execute (X): Runs programs or scripts (and enters directories on Linux). Ordinary text or office "
        "documents rarely need execute permission.\n"
        "- Full Control / Change Permissions: Lets someone rewrite the ACL or take ownership, so it belongs "
        "only to the owner, SYSTEM, and Administrators.",
    ),
    (
        "3. Common Permission Risks",
        "- Secret Exposure: World-readable configs leak API keys, credentials, and private notes.\n"
        "- File Tampering: Broad write rules let any local user or rogue process alter shared files.\n"
        "- Privilege Escalation: If a regular user can edit a script that an admin runs, they can replace "
        "its commands and run code with admin rights.",
    ),
    (
        "4. Principle of Least Privilege",
        "Accounts and programs should get only the minimum access needed to work—nothing extra.\n"
        "Personal files and sensitive configs should stay limited to the owner and trusted system accounts "
        "rather than Everyone or all local Users.",
    ),
    (
        "5. Why Check Permissions & Platform Notes",
        "Copied folders, shared drives, and third-party installers often leave overly permissive rules behind.\n\n"
        "Platform Note: On Windows, Python's os.stat().st_mode fakes simplified POSIX bits (0666/0777) and "
        "ignores real NTFS ACLs. To avoid false flags, this tool calls Win32 APIs (advapi32.dll) on Windows "
        "and reads POSIX mode bits on Linux/macOS.",
    ),
]


class AboutPage(ctk.CTkFrame):
    """Combines Security Education concepts with Project Information."""

    def __init__(self, master, app_controller) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app_controller

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr,
            text="Security Education & About Project",
            font=FONTS["h1"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkButton(
            hdr,
            text="Launch Safe Demo Sandbox",
            fg_color=COLORS["accent_teal"],
            hover_color="#0D9488",
            text_color="#042F2E",
            font=FONTS["h3"],
            command=self.app.run_demo_sandbox_scan,
        ).grid(row=0, column=1, sticky="e")

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.grid(row=1, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)

        # Project overview banner
        banner = ctk.CTkFrame(
            scroll,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["accent"],
            border_width=1,
            corner_radius=10,
        )
        banner.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        banner.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            banner,
            text="File Permission Misconfiguration Identification and Correction System",
            font=FONTS["h2"],
            text_color=COLORS["accent"],
            anchor="w",
        ).grid(row=0, column=0, padx=16, pady=(14, 4), sticky="w")

        env_str = f"Host OS: {platform.system()} {platform.release()} ({os.name}) • Python {platform.python_version()}"
        ctk.CTkLabel(
            banner,
            text=(
                "Desktop permission scanner and remediation tool built with Python and CustomTkinter. "
                "Checks native Windows NTFS ACLs or Linux mode bits, explains risks, tracks history in SQLite, "
                "and exports CSV/PDF reports after backup-first fixes.\n"
                f"{env_str}"
            ),
            font=FONTS["body"],
            text_color=COLORS["text_primary"],
            anchor="w",
            justify="left",
            wraplength=900,
        ).grid(row=1, column=0, padx=16, pady=(0, 14), sticky="ew")

        for idx, (title, body) in enumerate(EDUCATION_CARDS, start=1):
            card = ctk.CTkFrame(
                scroll,
                fg_color=COLORS["bg_card"],
                border_color=COLORS["border"],
                border_width=1,
                corner_radius=10,
            )
            card.grid(row=idx, column=0, sticky="ew", pady=(0, 10))
            card.grid_columnconfigure(0, weight=1)

            ctk.CTkLabel(
                card,
                text=title,
                font=FONTS["h3"],
                text_color=COLORS["text_primary"],
                anchor="w",
            ).grid(row=0, column=0, padx=16, pady=(12, 4), sticky="w")

            ctk.CTkLabel(
                card,
                text=body,
                font=FONTS["body"],
                text_color=COLORS["text_secondary"],
                anchor="w",
                justify="left",
                wraplength=900,
            ).grid(row=1, column=0, padx=16, pady=(0, 12), sticky="ew")
