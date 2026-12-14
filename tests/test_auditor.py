"""Unit and integration tests for scanning, risk scoring, SQLite storage, remediation, and exports."""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.database import DatabaseManager
from modules.remediation import RemediationManager, is_protected_system_path
from modules.report_generator import ReportGenerator
from modules.scanner import FileScanner, is_excluded_system_dir
from modules.test_sandbox import cleanup_test_sandbox, create_test_sandbox


class TestFilePermissionAuditor(unittest.TestCase):
    """End-to-end verification against an isolated temporary sandbox."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.mkdtemp(prefix="fpa_unittest_")
        self.db_path = os.path.join(self.temp_dir, "test_history.db")
        self.backup_dir = os.path.join(self.temp_dir, "backups")
        self.reports_dir = os.path.join(self.temp_dir, "reports")

        self.db = DatabaseManager(db_path=self.db_path)
        self.scanner = FileScanner()
        self.remediation = RemediationManager(backup_dir=self.backup_dir)
        self.reporter = ReportGenerator(reports_dir=self.reports_dir)
        self.sandbox = create_test_sandbox(base_dir=self.temp_dir)

    def tearDown(self) -> None:
        cleanup_test_sandbox(self.sandbox.get("root", ""))
        cleanup_test_sandbox(self.temp_dir)

    def test_scan_detects_expected_cases(self) -> None:
        summary, findings = self.scanner.scan_folder(self.sandbox["root"])
        by_path = {os.path.abspath(f.full_path): f for f in findings}

        self.assertGreaterEqual(summary.total_files, 6)
        self.assertGreaterEqual(summary.total_folders, 6)
        self.assertEqual(summary.status, "Completed")

        # Normal file should be Secure
        normal_f = by_path[os.path.abspath(self.sandbox["normal_file"])]
        self.assertEqual(normal_f.risk_level, "Secure")

        # Read-only file should not falsely trigger Critical/High
        ro_f = by_path[os.path.abspath(self.sandbox["readonly_file"])]
        self.assertIn(ro_f.risk_level, ("Secure", "Low"))

        # Excessive executable & exposed secret should be Critical
        exec_f = by_path[os.path.abspath(self.sandbox["excessive_exec"])]
        self.assertEqual(exec_f.risk_level, "Critical")
        self.assertGreaterEqual(len(exec_f.issues), 1)

        secret_f = by_path[os.path.abspath(self.sandbox["exposed_secret"])]
        self.assertEqual(secret_f.risk_level, "Critical")

        # Risky folder & Users-writable doc should be flagged
        risky_dir_f = by_path[os.path.abspath(self.sandbox["risky_folder"])]
        self.assertIn(risky_dir_f.risk_level, ("Critical", "High"))

        # Empty folder & inaccessible folder should exist without crashing
        self.assertIn(os.path.abspath(self.sandbox["empty_folder"]), by_path)
        self.assertIn(os.path.abspath(self.sandbox["inaccessible_folder"]), by_path)

    def test_stop_event_halts_scan_gracefully(self) -> None:
        stop_evt = threading.Event()
        stop_evt.set()
        summary, findings = self.scanner.scan_folder(self.sandbox["root"], stop_event=stop_evt)
        self.assertEqual(summary.status, "Stopped")
        self.assertEqual(len(findings), 0)

    def test_system_directory_exclusion_and_protection_guard(self) -> None:
        if os.name == "nt":
            self.assertTrue(is_excluded_system_dir(r"C:\Windows"))
            self.assertTrue(is_excluded_system_dir(r"C:\Program Files"))
            self.assertIsNotNone(is_protected_system_path(r"C:\Windows\System32\notepad.exe"))
            self.assertIsNotNone(is_protected_system_path("C:\\"))
        else:
            self.assertTrue(is_excluded_system_dir("/proc"))
            self.assertIsNotNone(is_protected_system_path("/etc/passwd"))
            self.assertIsNotNone(is_protected_system_path("/"))

    def test_database_persistence_and_comparison(self) -> None:
        summary1, findings1 = self.scanner.scan_folder(self.sandbox["root"])
        id1 = self.db.save_scan(summary1, findings1)

        summary2, findings2 = self.scanner.scan_folder(self.sandbox["root"])
        id2 = self.db.save_scan(summary2, findings2)

        scans = self.db.get_all_scans()
        self.assertEqual(len(scans), 2)
        loaded = self.db.get_scan_findings(id1)
        self.assertEqual(len(loaded), len(findings1))

        diff = self.db.compare_scans(id1, id2)
        self.assertEqual(diff["risky_delta"], 0)

        self.db.delete_scan(id2)
        self.assertEqual(len(self.db.get_all_scans()), 1)

    def test_remediation_backup_and_restore(self) -> None:
        summary, findings = self.scanner.scan_folder(self.sandbox["root"])
        scan_id = self.db.save_scan(summary, findings)

        target = next(
            f for f in findings
            if os.path.abspath(f.full_path) == os.path.abspath(self.sandbox["excessive_exec"])
        )
        preview = self.remediation.preview(target)
        self.assertTrue(preview.can_remediate)
        self.assertGreater(len(preview.exact_actions), 0)

        result = self.remediation.apply_remediation(target, self.db, scan_id=scan_id)
        self.assertTrue(result.success, msg=result.message)
        self.assertTrue(os.path.exists(result.backup_file))
        self.assertIsNotNone(result.updated_finding)
        self.assertEqual(result.updated_finding.risk_level, "Secure")

        logs = self.db.get_remediation_logs(scan_id)
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["status"], "Applied")

        # Restore original permissions
        restore_res = self.remediation.restore_permissions(logs[0], self.db)
        self.assertTrue(restore_res.success, msg=restore_res.message)
        self.assertIsNotNone(restore_res.updated_finding)
        self.assertEqual(restore_res.updated_finding.risk_level, "Critical")

    def test_csv_and_pdf_report_generation(self) -> None:
        summary, findings = self.scanner.scan_folder(self.sandbox["root"])
        scan_id = self.db.save_scan(summary, findings)
        logs = self.db.get_remediation_logs(scan_id)

        csv_path = self.reporter.export_csv(summary, findings, logs)
        pdf_path = self.reporter.export_pdf(summary, findings, logs)

        self.assertTrue(os.path.exists(csv_path))
        self.assertGreater(os.path.getsize(csv_path), 100)
        self.assertTrue(os.path.exists(pdf_path))
        self.assertGreater(os.path.getsize(pdf_path), 200)


if __name__ == "__main__":
    unittest.main()
