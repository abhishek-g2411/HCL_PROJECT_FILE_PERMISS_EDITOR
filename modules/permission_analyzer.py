"""Platform-specific file and folder permission reader.

Uses Win32 Security APIs (advapi32.dll via ctypes) on Windows to read actual
NTFS owners, SIDs, DACLs, and ACE flags instead of Python's synthetic os.stat()
mode bits. Falls back to POSIX rwx/special bits and UID/GID on Linux and macOS.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import stat
from typing import Dict, List, Optional, Tuple

from modules.models import AclEntry, PermissionInfo


# Well-known Windows SIDs mapped to readable fallback names (locale-independent)
KNOWN_WINDOWS_SIDS: Dict[str, str] = {
    "S-1-1-0": "Everyone",
    "S-1-3-0": "CREATOR OWNER",
    "S-1-3-1": "CREATOR GROUP",
    "S-1-5-7": "ANONYMOUS LOGON",
    "S-1-5-11": "NT AUTHORITY\\Authenticated Users",
    "S-1-5-18": "NT AUTHORITY\\SYSTEM",
    "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
    "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-546": "BUILTIN\\Guests",
    "S-1-5-32-547": "BUILTIN\\Power Users",
    "S-1-15-2-1": "APPLICATION PACKAGE AUTHORITY\\ALL APPLICATION PACKAGES",
    "S-1-15-2-2": "APPLICATION PACKAGE AUTHORITY\\ALL RESTRICTED APPLICATION PACKAGES",
}

# Win32 Security constants
SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x00000001
DACL_SECURITY_INFORMATION = 0x00000004
ACL_SIZE_INFORMATION_CLASS = 2
SDDL_REVISION_1 = 1

ACCESS_ALLOWED_ACE_TYPE = 0
ACCESS_DENIED_ACE_TYPE = 1
INHERITED_ACE = 0x10

# Access mask constants
GENERIC_ALL = 0x10000000
GENERIC_EXECUTE = 0x20000000
GENERIC_WRITE = 0x40000000
GENERIC_READ = 0x80000000

DELETE = 0x00010000
READ_CONTROL = 0x00020000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
SYNCHRONIZE = 0x00100000

FILE_READ_DATA = 0x0001
FILE_WRITE_DATA = 0x0002
FILE_APPEND_DATA = 0x0004
FILE_READ_EA = 0x0008
FILE_WRITE_EA = 0x0010
FILE_EXECUTE = 0x0020
FILE_DELETE_CHILD = 0x0040
FILE_READ_ATTRIBUTES = 0x0080
FILE_WRITE_ATTRIBUTES = 0x0100
FILE_ALL_ACCESS = 0x001F01FF


if os.name == "nt":
    class _ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("AceCount", wintypes.DWORD),
            ("AclBytesInUse", wintypes.DWORD),
            ("AclBytesFree", wintypes.DWORD),
        ]

    class _ACE_HEADER(ctypes.Structure):
        _fields_ = [
            ("AceType", wintypes.BYTE),
            ("AceFlags", wintypes.BYTE),
            ("AceSize", wintypes.WORD),
        ]

    class _ACCESS_ACE(ctypes.Structure):
        _fields_ = [
            ("Header", _ACE_HEADER),
            ("Mask", wintypes.DWORD),
            ("SidStart", wintypes.DWORD),
        ]

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD

    _advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    _advapi32.LookupAccountSidW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.LookupAccountSidW.restype = wintypes.BOOL

    _advapi32.GetAclInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    _advapi32.GetAclInformation.restype = wintypes.BOOL

    _advapi32.GetAce.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetAce.restype = wintypes.BOOL

    _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p


def decode_windows_mask(mask: int) -> Tuple[List[str], str]:
    """Decode a Windows ACCESS_MASK integer into structured capability tags and summary."""
    rights: List[str] = []

    is_full = bool(mask & GENERIC_ALL) or (mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS
    if is_full:
        rights.extend(["Full Control", "Read", "Write", "Execute", "Delete", "Change Permissions", "Take Ownership"])
        return rights, "Full Control"

    has_read = bool(mask & (GENERIC_READ | FILE_READ_DATA))
    has_write = bool(mask & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES))
    has_exec = bool(mask & (GENERIC_EXECUTE | FILE_EXECUTE))
    has_delete = bool(mask & (DELETE | FILE_DELETE_CHILD))
    has_write_dac = bool(mask & WRITE_DAC)
    has_write_owner = bool(mask & WRITE_OWNER)

    if has_read:
        rights.append("Read")
    if has_write:
        rights.append("Write")
    if has_exec:
        rights.append("Execute")
    if has_delete:
        rights.append("Delete")
    if has_write_dac:
        rights.append("Change Permissions")
    if has_write_owner:
        rights.append("Take Ownership")

    if not rights:
        if mask & (READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE):
            rights.append("Metadata Read")
            return rights, "Metadata Read"
        rights.append(f"Special (0x{mask:08X})")
        return rights, f"Special (0x{mask:08X})"

    if has_read and has_write and has_exec and has_delete:
        summary = "Modify"
    elif has_read and has_exec and not has_write:
        summary = "Read & Execute"
    elif has_read and has_write and not has_exec:
        summary = "Read & Write"
    else:
        summary = ", ".join(rights)

    if has_write_dac or has_write_owner:
        extra = [r for r in ("Change Permissions", "Take Ownership") if r in rights]
        if summary not in ("Full Control",):
            summary = f"{summary} (+{', '.join(extra)})"

    return rights, summary


def _sid_to_string_and_name(sid_ptr: ctypes.c_void_p) -> Tuple[str, str]:
    """Resolve a Win32 PSID to (SID_string, DOMAIN\\AccountName)."""
    if not sid_ptr:
        return "", "Unknown"

    sid_str = ""
    str_ptr = wintypes.LPWSTR()
    if _advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)):
        try:
            sid_str = str_ptr.value or ""
        finally:
            _kernel32.LocalFree(str_ptr)

    name_len = wintypes.DWORD(256)
    dom_len = wintypes.DWORD(256)
    name_buf = ctypes.create_unicode_buffer(name_len.value)
    dom_buf = ctypes.create_unicode_buffer(dom_len.value)
    sid_use = wintypes.DWORD()

    ok = _advapi32.LookupAccountSidW(
        None,
        sid_ptr,
        name_buf,
        ctypes.byref(name_len),
        dom_buf,
        ctypes.byref(dom_len),
        ctypes.byref(sid_use),
    )
    if not ok and ctypes.get_last_error() == 122:  # ERROR_INSUFFICIENT_BUFFER
        name_buf = ctypes.create_unicode_buffer(name_len.value)
        dom_buf = ctypes.create_unicode_buffer(dom_len.value)
        ok = _advapi32.LookupAccountSidW(
            None,
            sid_ptr,
            name_buf,
            ctypes.byref(name_len),
            dom_buf,
            ctypes.byref(dom_len),
            ctypes.byref(sid_use),
        )

    if ok:
        account = name_buf.value
        domain = dom_buf.value
        full_name = f"{domain}\\{account}" if domain else account
        return sid_str, full_name

    fallback = KNOWN_WINDOWS_SIDS.get(sid_str, sid_str or "Unknown")
    return sid_str, fallback


class PermissionAnalyzer:
    """Platform-aware permission inspector for Windows NTFS ACLs and POSIX modes."""

    def analyze(self, path: str, is_dir: bool = False) -> PermissionInfo:
        """Inspect permissions for a file or directory without crashing on errors."""
        if os.name == "nt":
            return self._analyze_windows(path, is_dir=is_dir)
        return self._analyze_posix(path, is_dir=is_dir)

    def _analyze_windows(self, path: str, is_dir: bool) -> PermissionInfo:
        is_readonly = False
        try:
            st = os.stat(path)
            is_readonly = not bool(st.st_mode & stat.S_IWRITE)
        except OSError:
            pass

        owner_sid_ptr = ctypes.c_void_p()
        dacl_ptr = ctypes.c_void_p()
        sd_ptr = ctypes.c_void_p()

        err = _advapi32.GetNamedSecurityInfoW(
            path,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner_sid_ptr),
            None,
            ctypes.byref(dacl_ptr),
            None,
            ctypes.byref(sd_ptr),
        )

        if err != 0:
            win_err = ctypes.FormatError(err).strip() if hasattr(ctypes, "FormatError") else f"WinError {err}"
            return PermissionInfo(
                platform_name="Windows",
                owner="Unavailable",
                summary="Access Denied / Unreadable ACL",
                is_readonly=is_readonly,
                inspection_error=f"GetNamedSecurityInfoW failed ({err}): {win_err}",
                limitations_note=(
                    "Windows NTFS ACLs are inspected via Win32 APIs. Linux POSIX mode bits "
                    "are not directly applicable on Windows."
                ),
            )

        try:
            owner_sid, owner_name = _sid_to_string_and_name(owner_sid_ptr)

            sddl_str = ""
            sddl_ptr = wintypes.LPWSTR()
            sddl_len = wintypes.ULONG()
            if _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd_ptr,
                SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                ctypes.byref(sddl_ptr),
                ctypes.byref(sddl_len),
            ):
                try:
                    sddl_str = sddl_ptr.value or ""
                finally:
                    _kernel32.LocalFree(sddl_ptr)

            aces: List[AclEntry] = []
            if dacl_ptr:
                size_info = _ACL_SIZE_INFORMATION()
                if _advapi32.GetAclInformation(
                    dacl_ptr,
                    ctypes.byref(size_info),
                    ctypes.sizeof(size_info),
                    ACL_SIZE_INFORMATION_CLASS,
                ):
                    for idx in range(size_info.AceCount):
                        ace_void = ctypes.c_void_p()
                        if not _advapi32.GetAce(dacl_ptr, idx, ctypes.byref(ace_void)):
                            continue
                        ace = ctypes.cast(ace_void, ctypes.POINTER(_ACCESS_ACE)).contents
                        ace_type = ace.Header.AceType
                        if ace_type not in (ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE):
                            continue

                        sid_addr = ace_void.value + _ACCESS_ACE.SidStart.offset
                        sid_str, principal = _sid_to_string_and_name(ctypes.c_void_p(sid_addr))
                        rights, summary = decode_windows_mask(int(ace.Mask))
                        is_inherited = bool(ace.Header.AceFlags & INHERITED_ACE)

                        aces.append(
                            AclEntry(
                                principal=principal,
                                sid=sid_str,
                                access_type="Allow" if ace_type == ACCESS_ALLOWED_ACE_TYPE else "Deny",
                                rights=rights,
                                rights_summary=summary,
                                is_inherited=is_inherited,
                                raw_mask=int(ace.Mask),
                            )
                        )

            short_parts = []
            for entry in aces[:4]:
                short_name = entry.principal.split("\\")[-1]
                prefix = "[Deny] " if entry.access_type == "Deny" else ""
                short_parts.append(f"{prefix}{short_name}: {entry.rights_summary}")
            if len(aces) > 4:
                short_parts.append(f"+{len(aces) - 4} more")

            summary_text = "; ".join(short_parts) if short_parts else "Empty DACL (No explicit access)"
            if is_readonly:
                summary_text += " [Read-Only Attr]"

            return PermissionInfo(
                platform_name="Windows",
                owner=owner_name,
                owner_sid=owner_sid,
                summary=summary_text,
                is_readonly=is_readonly,
                sddl=sddl_str,
                aces=aces,
                limitations_note=(
                    "Windows uses NTFS Discretionary Access Control Lists (DACLs) rather than Linux rwx bits. "
                    "Python's os.stat().st_mode returns synthetic POSIX flags on Windows and is not used to judge risk."
                ),
            )
        finally:
            if sd_ptr:
                _kernel32.LocalFree(sd_ptr)

    def _analyze_posix(self, path: str, is_dir: bool) -> PermissionInfo:
        try:
            st = os.stat(path)
        except (PermissionError, OSError) as exc:
            return PermissionInfo(
                platform_name="POSIX",
                owner="Unavailable",
                summary="Unreadable stat metadata",
                inspection_error=str(exc),
                limitations_note="Standard POSIX permissions analyzed via os.stat() and stat modules.",
            )

        mode = stat.S_IMODE(st.st_mode)
        octal_str = f"0o{mode:03o}"
        symbolic = stat.filemode(st.st_mode)

        owner_name = str(st.st_uid)
        group_name = str(st.st_gid)
        try:
            import pwd
            import grp
            owner_name = pwd.getpwuid(st.st_uid).pw_name
            group_name = grp.getgrgid(st.st_gid).gr_name
        except (ImportError, KeyError):
            pass

        def bits_to_list(r: int, w: int, x: int) -> List[str]:
            items: List[str] = []
            if mode & r:
                items.append("Read")
            if mode & w:
                items.append("Write")
            if mode & x:
                items.append("Execute")
            return items or ["None"]

        owner_rights = bits_to_list(stat.S_IRUSR, stat.S_IWUSR, stat.S_IXUSR)
        group_rights = bits_to_list(stat.S_IRGRP, stat.S_IWGRP, stat.S_IXGRP)
        other_rights = bits_to_list(stat.S_IROTH, stat.S_IWOTH, stat.S_IXOTH)

        aces = [
            AclEntry(
                principal=f"Owner ({owner_name})",
                sid=str(st.st_uid),
                access_type="Allow",
                rights=owner_rights,
                rights_summary=", ".join(owner_rights),
                raw_mask=mode & 0o700,
            ),
            AclEntry(
                principal=f"Group ({group_name})",
                sid=str(st.st_gid),
                access_type="Allow",
                rights=group_rights,
                rights_summary=", ".join(group_rights),
                raw_mask=mode & 0o070,
            ),
            AclEntry(
                principal="Others (World)",
                sid="other",
                access_type="Allow",
                rights=other_rights,
                rights_summary=", ".join(other_rights),
                raw_mask=mode & 0o007,
            ),
        ]

        is_world_writable = bool(mode & stat.S_IWOTH)
        is_world_readable = bool(mode & stat.S_IROTH)
        has_suid_sgid = bool(mode & (stat.S_ISUID | stat.S_ISGID))
        is_readonly = not bool(mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))

        return PermissionInfo(
            platform_name="POSIX",
            owner=f"{owner_name}:{group_name}",
            owner_sid=str(st.st_uid),
            summary=f"{symbolic} ({octal_str})",
            posix_mode_octal=octal_str,
            posix_mode_symbolic=symbolic,
            is_readonly=is_readonly,
            is_world_writable=is_world_writable,
            is_world_readable=is_world_readable,
            has_suid_sgid=has_suid_sgid,
            aces=aces,
            limitations_note=(
                "Evaluated using standard Linux/POSIX permission bits (Owner/Group/Other and SUID/SGID/Sticky). "
                "Extended POSIX ACLs (getfacl) are not inspected unless configured."
            ),
        )
