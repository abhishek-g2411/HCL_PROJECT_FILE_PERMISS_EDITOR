"""Directory walker with OS-folder exclusions, error handling, and scan cancellation."""

from __future__ import annotations

import os
import stat
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from modules.models import ScanFinding, ScanSummary
from modules.permission_analyzer import PermissionAnalyzer
from modules.risk_engine import RiskEngine


SENSITIVE_EXTENSIONS = {
    ".key", ".pem", ".pfx", ".p12", ".ppk", ".env", ".kdbx",
    ".jks", ".keystore", ".crt", ".cer", ".der", ".ovpn",
    ".sqlite", ".sqlite3", ".db", ".rdp",
}

SENSITIVE_NAME_TOKENS = (
    "id_rsa", "id_ed25519", "id_ecdsa", "secret", "credential",
    "password", "passwd", "shadow", "htpasswd", "token", "api_key",
    "apikey", "private_key", ".npmrc", ".pypirc", ".netrc",
)

EXECUTABLE_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".msi", ".msp", ".dll", ".sys", ".scr", ".com",
    ".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".jar", ".appimage",
}

DOCUMENT_EXTENSIONS = {
    ".txt", ".md", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".ppt", ".pptx", ".csv", ".json", ".xml", ".yaml", ".yml",
    ".ini", ".cfg", ".conf", ".log", ".rtf", ".odt",
}

WINDOWS_EXCLUDED_PATHS = {
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata",
    r"c:\$recycle.bin",
    r"c:\system volume information",
    r"c:\recovery",
    r"c:\perflogs",
    r"c:\msocache",
}

WINDOWS_EXCLUDED_DIR_NAMES = {
    "$recycle.bin",
    "system volume information",
    "winsxs",
    "config.msi",
    "windowsapps",
}

POSIX_EXCLUDED_PATHS = {
    "/proc", "/sys", "/dev", "/run", "/boot", "/snap",
}


def classify_file_type(path: str, is_dir: bool) -> str:
    """Categorize a filesystem entry by context for risk evaluation."""
    if is_dir:
        return "Folder"

    name_lower = os.path.basename(path).lower()
    _, ext = os.path.splitext(name_lower)

    if ext in SENSITIVE_EXTENSIONS or any(tok in name_lower for tok in SENSITIVE_NAME_TOKENS):
        return "Sensitive/Config"
    if ext in EXECUTABLE_EXTENSIONS:
        return "Executable/Script"
    if ext in DOCUMENT_EXTENSIONS:
        return "Document"
    return "Other"


def format_timestamp(ts: float) -> str:
    """Convert a POSIX timestamp to a readable local datetime string."""
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return "Unavailable"


def is_excluded_system_dir(dir_path: str) -> bool:
    """Return True if the directory is a protected OS/system path excluded by default."""
    norm = os.path.normcase(os.path.abspath(dir_path))
    name_lower = os.path.basename(norm).lower()

    if os.name == "nt":
        if name_lower in WINDOWS_EXCLUDED_DIR_NAMES:
            return True
        for prefix in WINDOWS_EXCLUDED_PATHS:
            p_norm = os.path.normcase(prefix)
            if norm == p_norm or norm.startswith(p_norm + os.sep):
                return True
        # Exclude Windows system AppData subtrees by default
        if "\\appdata\\local\\microsoft\\windows" in norm:
            return True
    else:
        for prefix in POSIX_EXCLUDED_PATHS:
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
    return False


class FileScanner:
    """Recursively scans a chosen directory, inspects permissions, and classifies risks."""

    def __init__(
        self,
        analyzer: Optional[PermissionAnalyzer] = None,
        risk_engine: Optional[RiskEngine] = None,
    ) -> None:
        self.analyzer = analyzer or PermissionAnalyzer()
        self.risk_engine = risk_engine or RiskEngine()

    def scan_folder(
        self,
        target_folder: str,
        exclude_system_dirs: bool = True,
        follow_symlinks: bool = False,
        max_items: Optional[int] = None,
        stop_event: Optional[threading.Event] = None,
        progress_callback: Optional[Callable[[dict], None]] = None,
        is_demo_scan: bool = False,
    ) -> Tuple[ScanSummary, List[ScanFinding]]:
        """Scan target_folder and return (ScanSummary, list of ScanFinding).

        Never crashes on inaccessible files/folders; handles stop_event cleanly.
        """
        start_time = time.perf_counter()
        abs_root = os.path.abspath(target_folder)
        if not os.path.exists(abs_root):
            raise FileNotFoundError(f"Selected folder does not exist: {abs_root}")
        if not os.path.isdir(abs_root):
            raise NotADirectoryError(f"Selected path is not a directory: {abs_root}")

        findings: List[ScanFinding] = []
        total_files = 0
        total_folders = 0
        inaccessible_count = 0
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Secure": 0}
        stopped_early = False

        def emit_progress(current_path: str, message: str = "") -> None:
            if progress_callback is None:
                return
            risky_now = counts["Critical"] + counts["High"] + counts["Medium"] + counts["Low"]
            progress_callback(
                {
                    "current_path": current_path,
                    "total_files": total_files,
                    "total_folders": total_folders,
                    "total_items": len(findings),
                    "risky_files": risky_now,
                    "critical_count": counts["Critical"],
                    "inaccessible_count": inaccessible_count,
                    "message": message,
                }
            )

        def inspect_entry(entry_path: str, is_dir: bool) -> None:
            nonlocal total_files, total_folders, inaccessible_count

            name = os.path.basename(entry_path) or entry_path
            file_type = classify_file_type(entry_path, is_dir)

            size_bytes = 0
            created_at = "Unavailable"
            modified_at = "Unavailable"
            inaccessible = False
            stat_err = ""

            try:
                st = os.stat(entry_path, follow_symlinks=follow_symlinks)
                size_bytes = 0 if is_dir else int(st.st_size)
                created_at = format_timestamp(st.st_ctime)
                modified_at = format_timestamp(st.st_mtime)
            except (PermissionError, OSError) as exc:
                inaccessible = True
                stat_err = str(exc)

            if is_dir:
                total_folders += 1
            else:
                total_files += 1

            perm_info = self.analyzer.analyze(entry_path, is_dir=is_dir)
            if perm_info.inspection_error:
                inaccessible = True
                if not stat_err:
                    stat_err = perm_info.inspection_error

            if inaccessible:
                inaccessible_count += 1

            finding = self.risk_engine.evaluate(
                name=name,
                full_path=entry_path,
                is_dir=is_dir,
                file_type=file_type,
                size_bytes=size_bytes,
                created_at=created_at,
                modified_at=modified_at,
                perm_info=perm_info,
                inaccessible=inaccessible,
                access_error=stat_err,
            )
            counts[finding.risk_level] = counts.get(finding.risk_level, 0) + 1
            findings.append(finding)

            if len(findings) % 10 == 0 or finding.risk_level in ("Critical", "High"):
                emit_progress(entry_path)

        # Iterative BFS/DFS stack using os.scandir for performance & error isolation
        stack: List[str] = [abs_root]

        while stack:
            if stop_event is not None and stop_event.is_set():
                stopped_early = True
                break
            if max_items is not None and len(findings) >= max_items:
                stopped_early = True
                break

            current_dir = stack.pop()

            if current_dir != abs_root and exclude_system_dirs and is_excluded_system_dir(current_dir):
                emit_progress(current_dir, f"Skipped excluded system folder: {current_dir}")
                continue

            inspect_entry(current_dir, is_dir=True)

            try:
                with os.scandir(current_dir) as it:
                    entries = list(it)
            except (PermissionError, OSError) as exc:
                inaccessible_count += 1
                # Mark the folder finding as inaccessible if scandir failed
                if findings and findings[-1].full_path == current_dir and not findings[-1].inaccessible:
                    findings[-1].inaccessible = True
                    findings[-1].issue_description = (
                        f"Directory contents could not be listed ({exc}). "
                        + findings[-1].issue_description
                    ).strip()
                emit_progress(current_dir, f"Access denied listing folder: {current_dir}")
                continue

            subdirs: List[str] = []
            for entry in entries:
                if stop_event is not None and stop_event.is_set():
                    stopped_early = True
                    break
                if max_items is not None and len(findings) >= max_items:
                    stopped_early = True
                    break

                try:
                    if not follow_symlinks and entry.is_symlink():
                        continue
                    is_dir = entry.is_dir(follow_symlinks=follow_symlinks)
                except (PermissionError, OSError):
                    inaccessible_count += 1
                    continue

                if is_dir:
                    if exclude_system_dirs and is_excluded_system_dir(entry.path):
                        emit_progress(entry.path, f"Excluded system directory: {entry.path}")
                        continue
                    subdirs.append(entry.path)
                else:
                    inspect_entry(entry.path, is_dir=False)

            # Push in reverse order for natural alphabetical traversal
            for sub in reversed(subdirs):
                stack.append(sub)

        duration = round(time.perf_counter() - start_time, 2)
        risky_total = counts["Critical"] + counts["High"] + counts["Medium"] + counts["Low"]
        status = "Stopped" if stopped_early else "Completed"

        summary = ScanSummary(
            scan_id=None,
            scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            target_folder=abs_root,
            total_files=total_files,
            total_folders=total_folders,
            secure_files=counts["Secure"],
            risky_files=risky_total,
            critical_count=counts["Critical"],
            high_count=counts["High"],
            medium_count=counts["Medium"],
            low_count=counts["Low"],
            inaccessible_count=inaccessible_count,
            applied_corrections=0,
            status=status,
            duration_seconds=duration,
            is_demo_scan=is_demo_scan,
        )
        emit_progress(abs_root, f"Scan {status.lower()} in {duration}s")
        return summary, findings
