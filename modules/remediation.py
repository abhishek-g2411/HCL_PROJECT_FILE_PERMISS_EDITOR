"""Permission remediation and rollback helpers.

Guards protected OS paths, previews exact ACL/mode changes, writes JSON and
SDDL/POSIX backups before applying Least Privilege fixes, and supports restoring
original permissions.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime
import json
import os
import subprocess
from typing import Dict, List, Optional

from modules.database import DatabaseManager
from modules.models import ScanFinding
from modules.permission_analyzer import (
    DACL_SECURITY_INFORMATION,
    PermissionAnalyzer,
    SDDL_REVISION_1,
    SE_FILE_OBJECT,
)
from modules.risk_engine import RiskEngine


DEFAULT_BACKUP_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "database",
    "backups",
)

PROTECTED_WINDOWS_PREFIXES = (
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata",
    r"c:\users\default",
    r"c:\users\public\desktop",
    r"c:\recovery",
    r"c:\$recycle.bin",
    r"c:\system volume information",
)

PROTECTED_POSIX_PREFIXES = (
    "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64",
    "/boot", "/dev", "/proc", "/sys", "/var", "/system", "/library",
)


if os.name == "nt":
    PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
    UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000
    SECURITY_DESCRIPTOR_CONTROL = wintypes.WORD

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    _advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.BOOL),
    ]
    _advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL

    _advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(SECURITY_DESCRIPTOR_CONTROL),
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL

    _advapi32.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    _advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p


@dataclass
class RemediationPreview:
    """Dry-run description of proposed permission changes for user review."""

    file_path: str
    can_remediate: bool
    block_reason: str
    current_permissions: str
    proposed_permissions: str
    exact_actions: List[str]
    backup_note: str


@dataclass
class RemediationResult:
    """Outcome of applying or restoring permissions on a single path."""

    success: bool
    file_path: str
    message: str
    backup_file: str = ""
    updated_finding: Optional[ScanFinding] = None


def is_protected_system_path(path: str) -> Optional[str]:
    """Return a reason string if path is a protected OS/system path, else None."""
    abs_path = os.path.abspath(path)
    norm = os.path.normcase(abs_path)

    if os.name == "nt":
        drive, tail = os.path.splitdrive(norm)
        if tail in ("", "\\", "/"):
            return "Drive root modification is blocked for system safety."
        for prefix in PROTECTED_WINDOWS_PREFIXES:
            p = os.path.normcase(prefix)
            if norm == p or norm.startswith(p + os.sep):
                return f"Protected Windows system path cannot be modified: {abs_path}"
        # Block user root folder itself (e.g., C:\Users or C:\Users\<name>)
        parts = [p for p in tail.split(os.sep) if p]
        if len(parts) <= 2 and parts and parts[0].lower() == "users":
            return "User profile root folders are protected from bulk ACL modification."
    else:
        if norm == "/":
            return "Filesystem root '/' cannot be modified."
        for prefix in PROTECTED_POSIX_PREFIXES:
            if norm == prefix or norm.startswith(prefix + "/"):
                return f"Protected system path cannot be modified: {abs_path}"
    return None


def _run_icacls(args: List[str]) -> subprocess.CompletedProcess:
    creationflags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    return subprocess.run(
        ["icacls", *args],
        capture_output=True,
        text=True,
        creationflags=creationflags,
        check=False,
    )


class RemediationManager:
    """Handles preview, backup, safe application, logging, and restoration of permissions."""

    def __init__(
        self,
        analyzer: Optional[PermissionAnalyzer] = None,
        risk_engine: Optional[RiskEngine] = None,
        backup_dir: str = DEFAULT_BACKUP_DIR,
    ) -> None:
        self.analyzer = analyzer or PermissionAnalyzer()
        self.risk_engine = risk_engine or RiskEngine()
        self.backup_dir = os.path.abspath(backup_dir)
        os.makedirs(self.backup_dir, exist_ok=True)

    def preview(self, finding: ScanFinding) -> RemediationPreview:
        """Build a non-destructive preview explaining exact proposed changes."""
        block_reason = is_protected_system_path(finding.full_path)
        if block_reason:
            return RemediationPreview(
                file_path=finding.full_path,
                can_remediate=False,
                block_reason=block_reason,
                current_permissions=finding.current_permissions,
                proposed_permissions="Blocked (Protected Path)",
                exact_actions=[],
                backup_note="No changes allowed.",
            )

        if not os.path.exists(finding.full_path):
            return RemediationPreview(
                file_path=finding.full_path,
                can_remediate=False,
                block_reason="Target file or folder no longer exists on disk.",
                current_permissions=finding.current_permissions,
                proposed_permissions="Unavailable",
                exact_actions=[],
                backup_note="No changes allowed.",
            )

        if finding.inaccessible:
            return RemediationPreview(
                file_path=finding.full_path,
                can_remediate=False,
                block_reason="Target was inaccessible during scan; elevate or inspect manually first.",
                current_permissions=finding.current_permissions,
                proposed_permissions="Manual Review Required",
                exact_actions=[],
                backup_note="No changes allowed.",
            )

        if finding.risk_level == "Secure":
            return RemediationPreview(
                file_path=finding.full_path,
                can_remediate=False,
                block_reason="This item is already classified as Secure.",
                current_permissions=finding.current_permissions,
                proposed_permissions=finding.current_permissions,
                exact_actions=[],
                backup_note="No remediation needed.",
            )

        if os.name == "nt":
            owner_disp = finding.owner if finding.owner not in ("Unknown", "Unavailable", "") else "Current User"
            inherit_flag = "(OI)(CI)" if finding.is_dir else ""
            proposed = (
                f"{owner_disp}: Full Control; SYSTEM: Full Control; Administrators: Full Control "
                "(Inheritance disabled; Everyone/Guests/Users broad ACEs removed)"
            )
            actions = [
                f"1. Save original NTFS security descriptor (SDDL + JSON) to backup.",
                f"2. Run `icacls \"{finding.full_path}\" /inheritance:d` to convert inherited rules before pruning.",
                f"3. Ensure `{owner_disp}`, `SYSTEM` (*S-1-5-18), and `Administrators` (*S-1-5-32-544) retain {inherit_flag}(F) access.",
                "4. Remove risky broad principals: Everyone (*S-1-1-0), Anonymous (*S-1-5-7), Guests (*S-1-5-32-546), Users (*S-1-5-32-545), and Authenticated Users (*S-1-5-11).",
            ]
        else:
            target_mode = self._recommended_posix_mode(finding)
            proposed = f"0o{target_mode:03o} (Owner-restricted Least Privilege)"
            actions = [
                "1. Record original POSIX octal mode and metadata to JSON backup and SQLite.",
                f"2. Apply `os.chmod(\"{finding.full_path}\", 0o{target_mode:03o})`.",
            ]

        return RemediationPreview(
            file_path=finding.full_path,
            can_remediate=True,
            block_reason="",
            current_permissions=finding.current_permissions,
            proposed_permissions=proposed,
            exact_actions=actions,
            backup_note=f"Backup will be saved in `{self.backup_dir}` and SQLite `remediation_logs`.",
        )

    @staticmethod
    def _recommended_posix_mode(finding: ScanFinding) -> int:
        if finding.is_dir or finding.file_type == "Executable/Script":
            return 0o700
        return 0o600

    def _create_backup(self, finding: ScanFinding, live_perm) -> str:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        safe_name = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in finding.name)[:40]
        backup_path = os.path.join(self.backup_dir, f"backup_{ts}_{safe_name}.json")
        payload = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "file_path": finding.full_path,
            "is_dir": finding.is_dir,
            "platform": live_perm.platform_name,
            "owner": live_perm.owner,
            "owner_sid": live_perm.owner_sid,
            "summary": live_perm.summary,
            "sddl": live_perm.sddl,
            "posix_mode_octal": live_perm.posix_mode_octal,
            "aces": [a.to_dict() for a in live_perm.aces],
        }
        with open(backup_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        return backup_path

    def apply_remediation(
        self,
        finding: ScanFinding,
        db: DatabaseManager,
        scan_id: Optional[int] = None,
    ) -> RemediationResult:
        """Apply least-privilege remediation after explicit user confirmation."""
        preview = self.preview(finding)
        if not preview.can_remediate:
            return RemediationResult(
                success=False,
                file_path=finding.full_path,
                message=preview.block_reason,
            )

        live_perm = self.analyzer.analyze(finding.full_path, is_dir=finding.is_dir)
        if live_perm.inspection_error:
            return RemediationResult(
                success=False,
                file_path=finding.full_path,
                message=f"Could not read live permissions before remediation: {live_perm.inspection_error}",
            )

        backup_file = self._create_backup(finding, live_perm)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if os.name == "nt":
            ok, err_msg = self._apply_windows_remediation(finding.full_path, finding.is_dir, live_perm.owner_sid)
        else:
            ok, err_msg = self._apply_posix_remediation(finding.full_path, self._recommended_posix_mode(finding))

        if not ok:
            db.log_remediation(
                scan_id=scan_id,
                file_path=finding.full_path,
                timestamp=timestamp,
                action_type="Remediate",
                original_permissions=live_perm.summary,
                original_sddl=live_perm.sddl,
                original_posix_mode=live_perm.posix_mode_octal,
                new_permissions=live_perm.summary,
                backup_file=backup_file,
                status="Failed",
                notes=err_msg,
            )
            return RemediationResult(
                success=False,
                file_path=finding.full_path,
                message=err_msg,
                backup_file=backup_file,
            )

        # Re-evaluate permissions to reflect real post-remediation state
        new_perm = self.analyzer.analyze(finding.full_path, is_dir=finding.is_dir)
        updated_finding = self.risk_engine.evaluate(
            name=finding.name,
            full_path=finding.full_path,
            is_dir=finding.is_dir,
            file_type=finding.file_type,
            size_bytes=finding.size_bytes,
            created_at=finding.created_at,
            modified_at=finding.modified_at,
            perm_info=new_perm,
            inaccessible=bool(new_perm.inspection_error),
            access_error=new_perm.inspection_error,
        )
        updated_finding.remediated = True

        db.log_remediation(
            scan_id=scan_id,
            file_path=finding.full_path,
            timestamp=timestamp,
            action_type="Remediate",
            original_permissions=live_perm.summary,
            original_sddl=live_perm.sddl,
            original_posix_mode=live_perm.posix_mode_octal,
            new_permissions=updated_finding.current_permissions,
            backup_file=backup_file,
            status="Applied",
            notes=f"Risk changed from {finding.risk_level} to {updated_finding.risk_level}.",
        )
        db.update_finding_after_remediation(scan_id, updated_finding, remediated=True)

        return RemediationResult(
            success=True,
            file_path=finding.full_path,
            message=f"Permissions hardened ({finding.risk_level} -> {updated_finding.risk_level}).",
            backup_file=backup_file,
            updated_finding=updated_finding,
        )

    def _apply_windows_remediation(self, path: str, is_dir: bool, owner_sid: str) -> tuple[bool, str]:
        # Step 1: Convert inherited ACEs to explicit so broad inherited rules can be removed
        res = _run_icacls([path, "/inheritance:d"])
        if res.returncode != 0:
            return False, f"Failed disabling inheritance: {(res.stderr or res.stdout).strip()}"

        # Step 2: Explicitly ensure SYSTEM, Administrators, and Owner retain access
        grant_perm = "(OI)(CI)(F)" if is_dir else "(F)"
        grants = [
            f"*S-1-5-18:{grant_perm}",       # NT AUTHORITY\SYSTEM
            f"*S-1-5-32-544:{grant_perm}",   # BUILTIN\Administrators
        ]
        if owner_sid and owner_sid.startswith("S-1-"):
            grants.append(f"*{owner_sid}:{grant_perm}")
        else:
            username = os.environ.get("USERNAME")
            if username:
                grants.append(f"{username}:{grant_perm}")

        res_grant = _run_icacls([path, "/grant", *grants])
        if res_grant.returncode != 0:
            return False, f"Failed ensuring owner/admin access: {(res_grant.stderr or res_grant.stdout).strip()}"

        # Step 3: Remove broad/untrusted principals (ignore error if a principal wasn't present)
        broad_sids = ["*S-1-1-0", "*S-1-5-7", "*S-1-5-32-546", "*S-1-5-32-545", "*S-1-5-11"]
        for sid in broad_sids:
            if owner_sid and sid.lstrip("*") == owner_sid:
                continue
            _run_icacls([path, "/remove", sid])

        return True, "Windows NTFS ACLs updated."

    @staticmethod
    def _apply_posix_remediation(path: str, target_mode: int) -> tuple[bool, str]:
        try:
            os.chmod(path, target_mode)
            return True, f"POSIX mode updated to 0o{target_mode:03o}."
        except OSError as exc:
            return False, f"chmod failed: {exc}"

    def restore_permissions(
        self,
        log_entry: Dict,
        db: DatabaseManager,
    ) -> RemediationResult:
        """Restore original permissions from a remediation log entry / backup."""
        file_path = log_entry.get("file_path", "")
        block_reason = is_protected_system_path(file_path)
        if block_reason:
            return RemediationResult(success=False, file_path=file_path, message=block_reason)
        if not os.path.exists(file_path):
            return RemediationResult(success=False, file_path=file_path, message="Target path no longer exists.")

        if os.name == "nt":
            original_sddl = log_entry.get("original_sddl", "")
            if not original_sddl:
                return RemediationResult(
                    success=False,
                    file_path=file_path,
                    message="No saved SDDL backup found for this entry.",
                )
            ok, msg = self._restore_windows_sddl(file_path, original_sddl)
        else:
            octal_str = log_entry.get("original_posix_mode", "")
            if not octal_str:
                return RemediationResult(
                    success=False,
                    file_path=file_path,
                    message="No saved POSIX mode found for this entry.",
                )
            try:
                os.chmod(file_path, int(octal_str, 8))
                ok, msg = True, f"Restored POSIX mode {octal_str}."
            except OSError as exc:
                ok, msg = False, f"POSIX restore failed: {exc}"

        if not ok:
            return RemediationResult(success=False, file_path=file_path, message=msg)

        is_dir = os.path.isdir(file_path)
        restored_perm = self.analyzer.analyze(file_path, is_dir=is_dir)
        from modules.scanner import classify_file_type, format_timestamp
        try:
            st = os.stat(file_path)
            size_bytes = 0 if is_dir else int(st.st_size)
            created_at = format_timestamp(st.st_ctime)
            modified_at = format_timestamp(st.st_mtime)
        except OSError:
            size_bytes, created_at, modified_at = 0, "Unavailable", "Unavailable"

        updated_finding = self.risk_engine.evaluate(
            name=os.path.basename(file_path) or file_path,
            full_path=file_path,
            is_dir=is_dir,
            file_type=classify_file_type(file_path, is_dir),
            size_bytes=size_bytes,
            created_at=created_at,
            modified_at=modified_at,
            perm_info=restored_perm,
        )

        db.mark_remediation_restored(int(log_entry["id"]))
        db.log_remediation(
            scan_id=log_entry.get("scan_id"),
            file_path=file_path,
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            action_type="Restore",
            original_permissions=log_entry.get("new_permissions", ""),
            original_sddl=log_entry.get("original_sddl", ""),
            original_posix_mode=log_entry.get("original_posix_mode", ""),
            new_permissions=updated_finding.current_permissions,
            backup_file=log_entry.get("backup_file", ""),
            status="Restored",
            notes=f"Restored original permissions from log #{log_entry['id']}.",
        )
        db.update_finding_after_remediation(log_entry.get("scan_id"), updated_finding, remediated=False)

        return RemediationResult(
            success=True,
            file_path=file_path,
            message=msg,
            updated_finding=updated_finding,
        )

    @staticmethod
    def _restore_windows_sddl(path: str, sddl: str) -> tuple[bool, str]:
        sd_ptr = ctypes.c_void_p()
        sd_len = wintypes.ULONG()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl,
            SDDL_REVISION_1,
            ctypes.byref(sd_ptr),
            ctypes.byref(sd_len),
        ):
            err = ctypes.get_last_error()
            return False, f"Failed parsing backup SDDL (WinError {err})."

        try:
            dacl_present = wintypes.BOOL()
            dacl_defaulted = wintypes.BOOL()
            dacl_ptr = ctypes.c_void_p()
            if not _advapi32.GetSecurityDescriptorDacl(
                sd_ptr,
                ctypes.byref(dacl_present),
                ctypes.byref(dacl_ptr),
                ctypes.byref(dacl_defaulted),
            ):
                err = ctypes.get_last_error()
                return False, f"Failed extracting DACL from backup SDDL (WinError {err})."

            control = SECURITY_DESCRIPTOR_CONTROL()
            revision = wintypes.DWORD()
            sec_info = DACL_SECURITY_INFORMATION
            if _advapi32.GetSecurityDescriptorControl(sd_ptr, ctypes.byref(control), ctypes.byref(revision)):
                SE_DACL_PROTECTED = 0x1000
                if control.value & SE_DACL_PROTECTED:
                    sec_info |= PROTECTED_DACL_SECURITY_INFORMATION
                else:
                    sec_info |= UNPROTECTED_DACL_SECURITY_INFORMATION

            err = _advapi32.SetNamedSecurityInfoW(
                path,
                SE_FILE_OBJECT,
                sec_info,
                None,
                None,
                dacl_ptr if dacl_present.value else None,
                None,
            )
            if err != 0:
                return False, f"SetNamedSecurityInfoW restore failed (WinError {err})."
            return True, "Original Windows NTFS permissions restored from SDDL backup."
        finally:
            if sd_ptr:
                _kernel32.LocalFree(sd_ptr)
