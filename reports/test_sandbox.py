"""Safe Test Sandbox Generator for College Demo & Automated Testing.

Creates an isolated temporary directory populated with realistic permission test cases:
- Normal / least-privilege files
- Excessive permissions (Everyone Full Control / World-writable)
- Sensitive file exposed to Everyone (.env / .key)
- Executable script writable by standard Users
- Read-only document
- Writable document
- Nested directories
- Empty folder
- Inaccessible folder (restricted ACL/chmod for safe error-handling test)
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
from typing import Dict


def _run_icacls(args: list[str]) -> None:
    creationflags = 0x08000000 if os.name == "nt" else 0
    subprocess.run(
        ["icacls", *args],
        capture_output=True,
        text=True,
        creationflags=creationflags,
        check=False,
    )


def _win_harden_baseline(path: str, is_dir: bool = False) -> None:
    """Restrict a sandbox item to current user + SYSTEM + Administrators first."""
    _run_icacls([path, "/inheritance:r"])
    perm = "(OI)(CI)(F)" if is_dir else "(F)"
    user = os.environ.get("USERNAME", "")
    grants = [f"*S-1-5-18:{perm}", f"*S-1-5-32-544:{perm}"]
    if user:
        grants.append(f"{user}:{perm}")
    _run_icacls([path, "/grant", *grants])


def create_test_sandbox(base_dir: str | None = None) -> Dict[str, str]:
    """Create a safe temporary test folder with all permission test cases.

    Returns a dictionary mapping scenario names to their created paths.
    """
    root = tempfile.mkdtemp(prefix="fpa_demo_sandbox_", dir=base_dir)

    paths: Dict[str, str] = {"root": root}

    # Directories
    nested_parent = os.path.join(root, "nested_project")
    nested_child = os.path.join(nested_parent, "src", "configs")
    empty_dir = os.path.join(root, "empty_folder")
    inaccessible_dir = os.path.join(root, "locked_inaccessible_folder")
    risky_dir = os.path.join(root, "shared_drop_folder")

    for d in (nested_child, empty_dir, inaccessible_dir, risky_dir):
        os.makedirs(d, exist_ok=True)

    paths["nested_parent"] = nested_parent
    paths["nested_child"] = nested_child
    paths["empty_folder"] = empty_dir
    paths["inaccessible_folder"] = inaccessible_dir
    paths["risky_folder"] = risky_dir

    # Files
    normal_file = os.path.join(root, "normal_notes.txt")
    readonly_file = os.path.join(root, "readonly_policy.txt")
    writable_file = os.path.join(root, "writable_report.docx")
    excessive_exec = os.path.join(nested_parent, "deploy_helper.ps1")
    exposed_secret = os.path.join(nested_child, "api_secrets.env")
    users_writable_doc = os.path.join(risky_dir, "team_draft.txt")

    file_contents = {
        normal_file: "Normal least-privilege document for testing.\n",
        readonly_file: "Read-only corporate security policy document.\n",
        writable_file: "Writable project deliverable placeholder.\n",
        excessive_exec: "# Demo PowerShell script\nWrite-Output 'Demo script'\n",
        exposed_secret: "API_KEY=demo-not-a-real-secret-12345\nDB_PASS=demo\n",
        users_writable_doc: "Shared team draft file.\n",
    }
    for fpath, text in file_contents.items():
        with open(fpath, "w", encoding="utf-8") as fh:
            fh.write(text)

    paths.update({
        "normal_file": normal_file,
        "readonly_file": readonly_file,
        "writable_file": writable_file,
        "excessive_exec": excessive_exec,
        "exposed_secret": exposed_secret,
        "users_writable_doc": users_writable_doc,
    })

    if os.name == "nt":
        # Harden root & clean items so normal files classify accurately as Secure
        _win_harden_baseline(root, is_dir=True)
        _win_harden_baseline(nested_parent, is_dir=True)
        _win_harden_baseline(nested_child, is_dir=True)
        _win_harden_baseline(normal_file)
        _win_harden_baseline(readonly_file)
        _win_harden_baseline(writable_file)
        _win_harden_baseline(empty_dir, is_dir=True)
        _win_harden_baseline(excessive_exec)
        _win_harden_baseline(exposed_secret)
        _win_harden_baseline(risky_dir, is_dir=True)
        _win_harden_baseline(users_writable_doc)

        # Read-only attribute
        os.chmod(readonly_file, stat.S_IREAD)

        # Excessive permissions: Everyone Full Control on script & .env
        _run_icacls([excessive_exec, "/grant", "*S-1-1-0:(F)"])
        _run_icacls([exposed_secret, "/grant", "*S-1-1-0:(R)"])

        # Risky folder & Users-writable document
        _run_icacls([risky_dir, "/grant", "*S-1-1-0:(OI)(CI)(M)"])
        _run_icacls([users_writable_doc, "/grant", "*S-1-5-32-545:(M)"])

        # Inaccessible folder: deny current user directory listing cleanly
        user = os.environ.get("USERNAME", "")
        if user:
            _run_icacls([inaccessible_dir, "/deny", f"{user}:(RD,WD,AD)"])
    else:
        os.chmod(normal_file, 0o600)
        os.chmod(readonly_file, 0o400)
        os.chmod(writable_file, 0o640)
        os.chmod(excessive_exec, 0o777)
        os.chmod(exposed_secret, 0o644)
        os.chmod(risky_dir, 0o777)
        os.chmod(users_writable_doc, 0o666)
        os.chmod(empty_dir, 0o700)
        os.chmod(inaccessible_dir, 0o000)

    return paths


def cleanup_test_sandbox(sandbox_root: str) -> None:
    """Safely restore permissions inside the sandbox and delete it."""
    if not sandbox_root or not os.path.exists(sandbox_root):
        return

    if os.name == "nt":
        user = os.environ.get("USERNAME", "")
        for dirpath, dirnames, filenames in os.walk(sandbox_root):
            for d in dirnames:
                p = os.path.join(dirpath, d)
                if user:
                    _run_icacls([p, "/remove:d", user])
                _run_icacls([p, "/grant", f"*S-1-5-32-544:(OI)(CI)(F)"])
            for f in filenames:
                p = os.path.join(dirpath, f)
                try:
                    os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass
        if user:
            _run_icacls([os.path.join(sandbox_root, "locked_inaccessible_folder"), "/remove:d", user])
    else:
        for dirpath, dirnames, filenames in os.walk(sandbox_root):
            for d in dirnames:
                try:
                    os.chmod(os.path.join(dirpath, d), 0o700)
                except OSError:
                    pass
            for f in filenames:
                try:
                    os.chmod(os.path.join(dirpath, f), 0o600)
                except OSError:
                    pass

    shutil.rmtree(sandbox_root, ignore_errors=True)
