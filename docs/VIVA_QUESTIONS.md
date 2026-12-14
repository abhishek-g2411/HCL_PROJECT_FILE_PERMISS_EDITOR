# Viva Voce Questions and Answers

### Q1. What does this project do?
It is a desktop tool that scans folders on your machine for risky file or folder permissions, explains what the risk actually means in plain language, and lets you fix it safely without breaking Windows or losing your original setup.

### Q2. What is the Principle of Least Privilege?
Give a user or program only the access it actually needs—nothing extra. A private `.env` file or personal script should be readable only by its owner and admins, not by `Everyone` on the PC.

### Q3. Why didn't you just use Python's `os.stat().st_mode` on Windows?
Because on Windows, `os.stat().st_mode` doesn't reflect real NTFS ACLs. Python maps the basic read-only flag to fake POSIX bits like `0o444`, `0o666`, or `0o777`. If you run Linux world-writable checks (`mode & 0o002`) on that, almost every normal Windows file gets flagged as insecure. That is why we call `advapi32.dll` (`GetNamedSecurityInfoW`) via `ctypes` on Windows to read the actual NTFS owners, SIDs, and DACLs.

### Q4. What are SID, ACE, and DACL?
- **SID (Security Identifier)**: An ID that identifies a user or built-in Windows group, such as `S-1-1-0` (`Everyone`), `S-1-5-18` (`NT AUTHORITY\SYSTEM`), or `S-1-5-32-544` (`BUILTIN\Administrators`).
- **ACE (Access Control Entry)**: A single rule inside an access list—it stores who the rule applies to (SID), whether it is `Allow` or `Deny`, what rights are granted (Read, Write, Execute, Full Control), and inheritance info.
- **DACL (Discretionary Access Control List)**: The full list of ACEs attached to a file or folder.

### Q5. How does the risk engine avoid false alarms?
Instead of treating every file the same way, it checks context:
- Trusted built-in accounts (`SYSTEM`, `Administrators`, `CREATOR OWNER`, and the file's `Owner`) are expected and ignored.
- File type matters—`Everyone: Read` on an `.env` or `.key` file is `Critical`, while read access on an ordinary shared folder isn't scored the same way.
- Explicit `Deny` rules are checked so denied accounts aren't counted as having access.

### Q6. How do you stop the fix feature from locking users out or damaging Windows?
A few layers of protection are built in:
1. System paths (`C:\Windows`, `Program Files`, `ProgramData`, drive roots, `/etc`, `/usr`) are hard-blocked by `is_protected_system_path()`.
2. Nothing runs automatically—you see a preview first and have to confirm it manually.
3. Before modifying anything, the original SDDL string (Windows) or octal mode (Linux) is backed up to JSON and recorded in SQLite.
4. Owner, `SYSTEM`, and `Administrators` are explicitly kept/granted access before broad groups like `Everyone` or `Users` are removed.
5. You can roll back any fix from the remediation log using `SetNamedSecurityInfoW` on Windows or `os.chmod` on Linux.

### Q7. How do you keep the GUI responsive when scanning large folders?
The folder walk runs in a background `threading.Thread` using `os.scandir`, posting progress messages into a `queue.Queue` that CustomTkinter polls with `.after()`. Hitting Stop sets a `threading.Event`, and `try/except (PermissionError, OSError)` catches locked directories without crashing the app.

### Q8. What database schema did you use?
Everything goes into SQLite (`database/scan_history.db`) across three tables: `scans` (timestamp, folder path, counts, duration, status), `scan_findings` (file metadata, permissions, score, JSON issue details), and `remediation_logs` (before/after permissions, SDDL/POSIX backups, and restore state).

### Q9. What happens if required packages are missing when someone runs `main.py`?
Before creating the GUI window, `main.py` checks `customtkinter`, `matplotlib`, `pillow`, and `reportlab` using `importlib.util.find_spec`. If any are missing, it prints the exact `pip install -r requirements.txt` command and exits cleanly.

### Q10. Why build a Safe Demo Sandbox?
For a live demo or viva, you want to show `Critical` secrets, writable scripts, inaccessible folders, fixes, and rollbacks without touching real files on your laptop. The sandbox creates a temporary folder with all of those cases and cleans it up when done.
