# Test Case Matrix

Test scenarios implemented in `tests/test_auditor.py` (with sample fixtures created by the sandbox helper).

| ID | Case | Setup | Expected Outcome |
|---|---|---|---|
| TC-01 | Clean user file | `normal_notes.txt` owned by current user; access limited to Owner, SYSTEM, Administrators | Rated **Secure** (score `0`) |
| TC-02 | World-writable script | `deploy_helper.ps1` with `Everyone: Full Control` (`*S-1-1-0:(F)`) or `0o777` | Rated **Critical**; flags script replacement risk |
| TC-03 | Exposed secrets file | `api_secrets.env` with `Everyone: Read` (`*S-1-1-0:(R)`) or `0o644` | Rated **Critical**; flags credential exposure |
| TC-04 | Read-only document | `readonly_policy.txt` (`stat.S_IREAD`) with clean owner ACL | Rated **Secure** (or **Low** if readable by broad groups), never Critical |
| TC-05 | Users-writable document | `team_draft.txt` with `BUILTIN\Users: Modify` (`*S-1-5-32-545:(M)`) | Flagged **Medium** or **High** for unauthorized modification |
| TC-06 | Open drop folder | `shared_drop_folder` with `Everyone: Modify` | Rated **Critical**; warns anyone can add/replace contents |
| TC-07 | Nested & empty dirs | `nested_project/src/configs` and `empty_folder/` | Walks nested tree completely and records `empty_folder` |
| TC-08 | Locked folder | `locked_inaccessible_folder` (`Deny` ACE or `0o000`) | Catches `PermissionError`, sets `inaccessible=True`, continues scan |
| TC-09 | Scan cancellation | Set `threading.Event` before/during scan | Stops early and records status `Stopped` |
| TC-10 | OS path protection | `C:\Windows`, `C:\Program Files`, `C:\` | Skipped by default scanner and rejected by `is_protected_system_path()` |
| TC-11 | Preview, fix & backup | Remediate `deploy_helper.ps1` | Preview lists actions, JSON + SDDL/POSIX backup saved, drops to **Secure** |
| TC-12 | Backup restore | Restore from SQLite remediation log | Restores original ACL/mode; item returns to **Critical**, log marked `Restored` |
| TC-13 | History & diff | Save two scans and call `compare_scans(id1, id2)` | Returns scan list and correct count deltas |
| TC-14 | CSV & PDF export | Export scan findings and logs | Writes valid non-empty `.csv` and `.pdf` in `reports/` |
