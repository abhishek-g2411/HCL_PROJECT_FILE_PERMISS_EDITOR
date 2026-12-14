"""SQLite persistence layer for scan history, findings, permission backups, and remediation logs."""

from __future__ import annotations

import json
import os
import sqlite3
from typing import Any, Dict, List, Optional

from modules.models import AclEntry, PermissionInfo, RiskIssue, ScanFinding, ScanSummary


DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "database",
    "scan_history.db",
)


class DatabaseManager:
    """Manages SQLite tables for scans, findings, and remediation audit logs."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH) -> None:
        self.db_path = os.path.abspath(db_path)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_date TEXT NOT NULL,
                    target_folder TEXT NOT NULL,
                    total_files INTEGER NOT NULL,
                    total_folders INTEGER NOT NULL,
                    secure_files INTEGER NOT NULL,
                    risky_files INTEGER NOT NULL,
                    critical_count INTEGER NOT NULL,
                    high_count INTEGER NOT NULL,
                    medium_count INTEGER NOT NULL,
                    low_count INTEGER NOT NULL,
                    inaccessible_count INTEGER NOT NULL DEFAULT 0,
                    applied_corrections INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'Completed',
                    duration_seconds REAL NOT NULL DEFAULT 0.0,
                    is_demo_scan INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS scan_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    full_path TEXT NOT NULL,
                    is_dir INTEGER NOT NULL,
                    file_type TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    modified_at TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    current_permissions TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    issue_description TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    recommended_config TEXT NOT NULL,
                    issues_json TEXT NOT NULL,
                    permission_info_json TEXT NOT NULL,
                    inaccessible INTEGER NOT NULL DEFAULT 0,
                    remediated INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON scan_findings(scan_id);
                CREATE INDEX IF NOT EXISTS idx_findings_risk ON scan_findings(risk_level);

                CREATE TABLE IF NOT EXISTS remediation_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    file_path TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    original_permissions TEXT NOT NULL,
                    original_sddl TEXT NOT NULL DEFAULT '',
                    original_posix_mode TEXT NOT NULL DEFAULT '',
                    new_permissions TEXT NOT NULL,
                    backup_file TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    notes TEXT NOT NULL DEFAULT '',
                    restored INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL
                );
                """
            )

    def save_scan(self, summary: ScanSummary, findings: List[ScanFinding]) -> int:
        """Persist a scan summary and all its findings; return the generated scan_id."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scans (
                    scan_date, target_folder, total_files, total_folders,
                    secure_files, risky_files, critical_count, high_count,
                    medium_count, low_count, inaccessible_count,
                    applied_corrections, status, duration_seconds, is_demo_scan
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    summary.scan_date,
                    summary.target_folder,
                    summary.total_files,
                    summary.total_folders,
                    summary.secure_files,
                    summary.risky_files,
                    summary.critical_count,
                    summary.high_count,
                    summary.medium_count,
                    summary.low_count,
                    summary.inaccessible_count,
                    summary.applied_corrections,
                    summary.status,
                    summary.duration_seconds,
                    1 if summary.is_demo_scan else 0,
                ),
            )
            scan_id = int(cur.lastrowid)
            summary.scan_id = scan_id

            rows = [
                (
                    scan_id,
                    f.name,
                    f.full_path,
                    1 if f.is_dir else 0,
                    f.file_type,
                    f.size_bytes,
                    f.created_at,
                    f.modified_at,
                    f.owner,
                    f.current_permissions,
                    f.risk_level,
                    f.risk_score,
                    f.issue_description,
                    f.recommended_action,
                    f.recommended_config,
                    json.dumps([i.to_dict() for i in f.issues]),
                    json.dumps(f.permission_info.to_dict() if f.permission_info else {}),
                    1 if f.inaccessible else 0,
                    1 if f.remediated else 0,
                )
                for f in findings
            ]
            conn.executemany(
                """
                INSERT INTO scan_findings (
                    scan_id, name, full_path, is_dir, file_type, size_bytes,
                    created_at, modified_at, owner, current_permissions,
                    risk_level, risk_score, issue_description, recommended_action,
                    recommended_config, issues_json, permission_info_json,
                    inaccessible, remediated
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            return scan_id

    @staticmethod
    def _row_to_summary(row: sqlite3.Row) -> ScanSummary:
        return ScanSummary(
            scan_id=row["id"],
            scan_date=row["scan_date"],
            target_folder=row["target_folder"],
            total_files=row["total_files"],
            total_folders=row["total_folders"],
            secure_files=row["secure_files"],
            risky_files=row["risky_files"],
            critical_count=row["critical_count"],
            high_count=row["high_count"],
            medium_count=row["medium_count"],
            low_count=row["low_count"],
            inaccessible_count=row["inaccessible_count"],
            applied_corrections=row["applied_corrections"],
            status=row["status"],
            duration_seconds=row["duration_seconds"],
            is_demo_scan=bool(row["is_demo_scan"]),
        )

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> ScanFinding:
        issues_data = json.loads(row["issues_json"] or "[]")
        issues = [RiskIssue(**item) for item in issues_data]

        perm_data = json.loads(row["permission_info_json"] or "{}")
        perm_info: Optional[PermissionInfo] = None
        if perm_data:
            aces = [AclEntry(**a) for a in perm_data.get("aces", [])]
            perm_info = PermissionInfo(
                platform_name=perm_data.get("platform_name", "Unknown"),
                owner=perm_data.get("owner", row["owner"]),
                owner_sid=perm_data.get("owner_sid", ""),
                summary=perm_data.get("summary", row["current_permissions"]),
                posix_mode_octal=perm_data.get("posix_mode_octal", ""),
                posix_mode_symbolic=perm_data.get("posix_mode_symbolic", ""),
                is_readonly=perm_data.get("is_readonly", False),
                is_world_writable=perm_data.get("is_world_writable", False),
                is_world_readable=perm_data.get("is_world_readable", False),
                has_suid_sgid=perm_data.get("has_suid_sgid", False),
                sddl=perm_data.get("sddl", ""),
                aces=aces,
                inspection_error=perm_data.get("inspection_error", ""),
                limitations_note=perm_data.get("limitations_note", ""),
            )

        return ScanFinding(
            name=row["name"],
            full_path=row["full_path"],
            is_dir=bool(row["is_dir"]),
            file_type=row["file_type"],
            size_bytes=row["size_bytes"],
            created_at=row["created_at"],
            modified_at=row["modified_at"],
            owner=row["owner"],
            current_permissions=row["current_permissions"],
            risk_level=row["risk_level"],
            risk_score=row["risk_score"],
            issue_description=row["issue_description"],
            recommended_action=row["recommended_action"],
            recommended_config=row["recommended_config"],
            issues=issues,
            permission_info=perm_info,
            inaccessible=bool(row["inaccessible"]),
            remediated=bool(row["remediated"]),
        )

    def get_all_scans(self) -> List[ScanSummary]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
            return [self._row_to_summary(r) for r in rows]

    def get_latest_scan(self) -> Optional[ScanSummary]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
            return self._row_to_summary(row) if row else None

    def get_scan_by_id(self, scan_id: int) -> Optional[ScanSummary]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            return self._row_to_summary(row) if row else None

    def get_scan_findings(self, scan_id: int) -> List[ScanFinding]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scan_findings WHERE scan_id = ? ORDER BY risk_score DESC, id ASC",
                (scan_id,),
            ).fetchall()
            return [self._row_to_finding(r) for r in rows]

    def delete_scan(self, scan_id: int) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))

    def log_remediation(
        self,
        scan_id: Optional[int],
        file_path: str,
        timestamp: str,
        action_type: str,
        original_permissions: str,
        original_sddl: str,
        original_posix_mode: str,
        new_permissions: str,
        backup_file: str,
        status: str,
        notes: str = "",
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO remediation_logs (
                    scan_id, file_path, timestamp, action_type,
                    original_permissions, original_sddl, original_posix_mode,
                    new_permissions, backup_file, status, notes, restored
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    scan_id,
                    file_path,
                    timestamp,
                    action_type,
                    original_permissions,
                    original_sddl,
                    original_posix_mode,
                    new_permissions,
                    backup_file,
                    status,
                    notes,
                ),
            )
            if scan_id is not None and status == "Applied":
                conn.execute(
                    "UPDATE scans SET applied_corrections = applied_corrections + 1 WHERE id = ?",
                    (scan_id,),
                )
            return int(cur.lastrowid)

    def update_finding_after_remediation(
        self,
        scan_id: Optional[int],
        updated_finding: ScanFinding,
        remediated: bool = True,
    ) -> None:
        if scan_id is None:
            return
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE scan_findings
                SET current_permissions = ?,
                    risk_level = ?,
                    risk_score = ?,
                    issue_description = ?,
                    recommended_action = ?,
                    recommended_config = ?,
                    issues_json = ?,
                    permission_info_json = ?,
                    remediated = ?
                WHERE scan_id = ? AND full_path = ?
                """,
                (
                    updated_finding.current_permissions,
                    updated_finding.risk_level,
                    updated_finding.risk_score,
                    updated_finding.issue_description,
                    updated_finding.recommended_action,
                    updated_finding.recommended_config,
                    json.dumps([i.to_dict() for i in updated_finding.issues]),
                    json.dumps(updated_finding.permission_info.to_dict() if updated_finding.permission_info else {}),
                    1 if remediated else 0,
                    scan_id,
                    updated_finding.full_path,
                ),
            )
            self._recalculate_scan_counts(conn, scan_id)

    def _recalculate_scan_counts(self, conn: sqlite3.Connection, scan_id: int) -> None:
        rows = conn.execute(
            "SELECT risk_level, COUNT(*) as cnt FROM scan_findings WHERE scan_id = ? GROUP BY risk_level",
            (scan_id,),
        ).fetchall()
        counts = {r["risk_level"]: r["cnt"] for r in rows}
        critical = counts.get("Critical", 0)
        high = counts.get("High", 0)
        medium = counts.get("Medium", 0)
        low = counts.get("Low", 0)
        secure = counts.get("Secure", 0)
        risky = critical + high + medium + low
        conn.execute(
            """
            UPDATE scans
            SET secure_files = ?, risky_files = ?, critical_count = ?,
                high_count = ?, medium_count = ?, low_count = ?
            WHERE id = ?
            """,
            (secure, risky, critical, high, medium, low, scan_id),
        )

    def mark_remediation_restored(self, log_id: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE remediation_logs SET restored = 1, status = 'Restored' WHERE id = ?",
                (log_id,),
            )

    def get_remediation_logs(self, scan_id: Optional[int] = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if scan_id is not None:
                rows = conn.execute(
                    "SELECT * FROM remediation_logs WHERE scan_id = ? ORDER BY id DESC",
                    (scan_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM remediation_logs ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def compare_scans(self, scan_id_a: int, scan_id_b: int) -> Dict[str, Any]:
        """Compare scan A (baseline) with scan B (newer) and return structured deltas."""
        scan_a = self.get_scan_by_id(scan_id_a)
        scan_b = self.get_scan_by_id(scan_id_b)
        if not scan_a or not scan_b:
            raise ValueError("Both selected scans must exist in the database.")

        findings_a = {f.full_path: f for f in self.get_scan_findings(scan_id_a)}
        findings_b = {f.full_path: f for f in self.get_scan_findings(scan_id_b)}

        resolved_paths: List[str] = []
        newly_risky_paths: List[str] = []
        unchanged_risky: List[str] = []

        for path, fb in findings_b.items():
            fa = findings_a.get(path)
            if fa is None:
                if fb.risk_level != "Secure":
                    newly_risky_paths.append(path)
            else:
                if fa.risk_level != "Secure" and fb.risk_level == "Secure":
                    resolved_paths.append(path)
                elif fa.risk_level == "Secure" and fb.risk_level != "Secure":
                    newly_risky_paths.append(path)
                elif fb.risk_level != "Secure":
                    unchanged_risky.append(path)

        return {
            "scan_a": scan_a,
            "scan_b": scan_b,
            "total_items_delta": (scan_b.total_files + scan_b.total_folders) - (scan_a.total_files + scan_a.total_folders),
            "risky_delta": scan_b.risky_files - scan_a.risky_files,
            "critical_delta": scan_b.critical_count - scan_a.critical_count,
            "secure_delta": scan_b.secure_files - scan_a.secure_files,
            "resolved_paths": resolved_paths,
            "newly_risky_paths": newly_risky_paths,
            "unchanged_risky_count": len(unchanged_risky),
        }
