"""Entry point for the File Permission Misconfiguration Identification and Correction System."""

from __future__ import annotations

import importlib.util
import sys


REQUIRED_PACKAGES = [
    ("customtkinter", "customtkinter"),
    ("matplotlib", "matplotlib"),
    ("PIL", "pillow"),
    ("reportlab", "reportlab"),
]


def check_dependencies() -> list[str]:
    """Return list of missing pip package names."""
    missing = []
    for import_name, pip_name in REQUIRED_PACKAGES:
        if importlib.util.find_spec(import_name) is None:
            missing.append(pip_name)
    return missing


def main() -> int:
    missing = check_dependencies()
    if missing:
        msg = (
            "Missing required Python packages:\n"
            f"  {', '.join(missing)}\n\n"
            "Install all dependencies using:\n"
            "  pip install -r requirements.txt\n"
        )
        print(msg, file=sys.stderr)
        try:
            import tkinter as tk
            from tkinter import messagebox
            root = tk.Tk()
            root.withdraw()
            messagebox.showerror("Missing Dependencies", msg)
            root.destroy()
        except Exception:
            pass
        return 1

    from gui.app import FilePermissionAuditorApp

    app = FilePermissionAuditorApp()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
