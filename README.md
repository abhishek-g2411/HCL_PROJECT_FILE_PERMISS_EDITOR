# File Permission Misconfiguration Identification and Correction System (`PERMGUARD`)

PERMGUARD is a desktop security tool built in Python (CustomTkinter) for checking and fixing loose file or folder permissions on personal machines and lab systems.

When sensitive files like `.env` configs, private keys, or `.ps1` scripts end up readable or writable by `Everyone` or local `Users`, any other account—or a compromised app—can read secrets or swap out scripts. Built-in tools aren't much help for beginners: Windows Security Properties only shows one item at a time, while `icacls` and `chmod` print raw SIDs or octal bits (`0755`) without telling you if a rule is actually dangerous.

There is also a common Windows pitfall with Python scripts that only check `os.stat().st_mode`. On Windows, Python fakes POSIX bits (`0o666` or `0o777`) from basic read-only flags, which makes almost every regular file look world-writable. To avoid those false alarms, PERMGUARD checks the host OS first. On Windows 10 and 11 it reads real NTFS DACLs and SIDs through `advapi32.dll` (`GetNamedSecurityInfoW`, `GetAce`, `LookupAccountSidW`). On Linux and macOS it falls back to standard `rwx` bits and special flags (`SUID`, `SGID`, sticky bit) via `os` and `stat`.

---

## What It Does

- **Background Folder Scanning**: Traverses a chosen directory with `os.scandir` on a worker thread so the GUI stays responsive. Protected OS folders like `C:\Windows` and `Program Files` are skipped by default, unreadable directories are caught cleanly instead of crashing, and a Stop button cancels mid-scan.
- **Context-Aware Risk Scoring**: Rather than treating every file identically, `risk_engine.py` weighs file category (`Sensitive/Config`, `Executable/Script`, `Folder`, `Document`, `Other`), ownership, and broad principals (`Everyone`, `Guests`, `Anonymous`, `Users`, `Authenticated Users`). Items get a `0–100` score and a rating (`Critical`, `High`, `Medium`, `Low`, or `Secure`) with a plain-English breakdown of the risk and suggested fix.
- **Preview & Backup-First Remediation**: Fixes never run silently. Before touching anything, the tool checks `is_protected_system_path()`, shows the exact before-and-after changes, asks for confirmation, and writes a JSON + SDDL (or POSIX mode) backup under `database/backups/`. It keeps Owner, `SYSTEM`, and `Administrators` intact before stripping broad access, and lets you roll back from the audit log.
- **SQLite History & Reports**: Every scan, finding, and fix is stored in `database/scan_history.db` so you can compare two scans side by side or export CSV and PDF reports (`reportlab`, with a Matplotlib fallback).
- **Safe Demo Sandbox**: Builds a temporary folder with sample misconfigurations (exposed `.env`, writable scripts, locked folders) so you can demonstrate scanning, fixing, and restoring without risking real files.

---

## Tech Stack & Requirements

- **OS**: Windows 10 or 11 (64-bit) for NTFS auditing; also runs on Linux/macOS for POSIX mode checks
- **Python**: 3.10 or newer
- **Libraries**: `customtkinter`, `matplotlib`, `pillow`, `reportlab` (see `requirements.txt`)
- **Storage & OS APIs**: `sqlite3`, `ctypes` (`advapi32.dll`), `icacls`, `csv`, `unittest`

Normal scans run without administrator privileges—locked folders belonging to other accounts or services are simply marked inaccessible.

---

## Project Layout

```text
file_permission_auditor/
├── main.py                     # Dependency check and GUI entry point
├── requirements.txt
├── modules/
│   ├── models.py               # Dataclasses for findings, ACEs, and scan summaries
│   ├── scanner.py              # Directory walk, exclusions, and cancellation
│   ├── permission_analyzer.py  # Windows NTFS DACL (advapi32) & POSIX mode reader
│   ├── risk_engine.py          # Context rules, scoring (0-100), and explanations
│   ├── remediation.py          # System-path guard, backups, apply, and restore
│   ├── database.py             # SQLite persistence and scan comparison
│   └── report_generator.py     # CSV and PDF report writer
├── gui/
│   ├── app.py                  # Main window and sidebar routing
│   ├── theme.py                # Palette, fonts, and metric cards
│   ├── dashboard.py            # KPI summary and Matplotlib bar/donut charts
│   ├── scan_page.py            # Folder picker, progress bar, stop button, live log
│   ├── results_page.py         # Search, filter, and sortable findings table
│   ├── details_page.py         # ACE breakdown, risk score, and 4-part explanation
│   ├── remediation_page.py     # Target selection, dry-run preview, confirm, restore
│   ├── history_page.py         # Saved scans and before/after comparison
│   ├── reports_page.py         # Report preview and CSV/PDF export
│   └── about_page.py           # Permission basics and project overview
├── database/                   # Runtime scan_history.db and backups/
├── reports/                    # Exported CSV/PDF reports and test_sandbox.py
├── docs/                       # Diagrams, test matrix, and viva notes
└── tests/
    └── test_auditor.py         # Unit and integration tests
```

---

## Setup & Running (Windows)

Make sure Python 3.10+ is installed and added to `PATH`:

```powershell
cd "file_permission_auditor"
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

If any package is missing, `main.py` checks imports before opening the window and prints the `pip install` command needed.

To run the automated tests:

```powershell
python -m unittest discover -s tests -v
```

### Quick Demo Walkthrough

1. Launch `python main.py` and click **Run Safe Demo Sandbox** on the Dashboard (or **Scan Files**).
2. Once the scan finishes, open **Scan Results** and double-click `api_secrets.env` or `deploy_helper.ps1` to view its ACE list and risk explanation.
3. Go to **Remediation**, tick the flagged items, click **Preview Selected**, and confirm the prompt.
4. Check that the status updates to **Secure**, then test **Restore Selected Backup** from the log table to roll permissions back.
5. Export a CSV or PDF from **Reports**, or compare two runs in **Scan History**.

---

## Known Limitations & Future Ideas

- **Standard-user scope**: Without elevation, locked folders owned by other users or services cannot be read and are logged as inaccessible.
- **Inherited Windows ACEs**: If a file inherits `Everyone` access from a parent folder, fixing that file on its own requires disabling inheritance (`/inheritance:d`) before removing the inherited entry.
- **Extended Linux ACLs**: On Linux, only standard `os.stat()` bits are checked; extended ACLs (`getfacl`/`setfacl`) are not parsed yet.
- **Next steps**: Scheduled scans via Task Scheduler/cron, unquoted Windows service path checks, `getfacl` parsing on Linux, and selectable compliance presets (e.g., CIS workstation baselines).

See [docs/ARCHITECTURE_AND_DIAGRAMS.md](docs/ARCHITECTURE_AND_DIAGRAMS.md) for the architecture, flowchart, DFD, and SQLite schema, and [docs/TEST_CASES.md](docs/TEST_CASES.md) for the test matrix.
