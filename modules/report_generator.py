"""CSV and PDF audit report exporter."""

from __future__ import annotations

import csv
from datetime import datetime
import os
from typing import Dict, List

from modules.models import ScanFinding, ScanSummary


APP_TITLE = "File Permission Misconfiguration Identification and Correction System"

DEFAULT_REPORTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "reports",
)


class ReportGenerator:
    """Exports scan summaries, security findings, and applied corrections to CSV and PDF."""

    def __init__(self, reports_dir: str = DEFAULT_REPORTS_DIR) -> None:
        self.reports_dir = os.path.abspath(reports_dir)
        os.makedirs(self.reports_dir, exist_ok=True)

    def default_filename(self, scan: ScanSummary, ext: str) -> str:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        scan_tag = f"scan_{scan.scan_id}" if scan.scan_id else "scan"
        return os.path.join(self.reports_dir, f"audit_report_{scan_tag}_{ts}.{ext.lstrip('.')}")

    def export_csv(
        self,
        scan: ScanSummary,
        findings: List[ScanFinding],
        remediation_logs: List[Dict],
        output_path: str | None = None,
    ) -> str:
        """Write a structured CSV report containing metadata, summary, findings, and corrections."""
        out_path = output_path or self.default_filename(scan, "csv")
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)

        with open(out_path, "w", newline="", encoding="utf-8-sig") as fh:
            writer = csv.writer(fh)

            writer.writerow(["Project Name", APP_TITLE])
            writer.writerow(["Generated At", datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
            writer.writerow(["Scan ID", scan.scan_id or "Unsaved"])
            writer.writerow(["Scan Date", scan.scan_date])
            writer.writerow(["Scanned Directory", scan.target_folder])
            writer.writerow(["Scan Status", scan.status])
            writer.writerow(["Total Files Scanned", scan.total_files])
            writer.writerow(["Total Folders Scanned", scan.total_folders])
            writer.writerow(["Secure Items", scan.secure_files])
            writer.writerow(["Risky Items", scan.risky_files])
            writer.writerow(["Critical", scan.critical_count])
            writer.writerow(["High", scan.high_count])
            writer.writerow(["Medium", scan.medium_count])
            writer.writerow(["Low", scan.low_count])
            writer.writerow(["Corrections Applied", scan.applied_corrections])
            writer.writerow([])

            writer.writerow(["--- SECURITY FINDINGS ---"])
            writer.writerow([
                "Name",
                "Full Path",
                "File Type",
                "Owner",
                "Current Permissions",
                "Risk Level",
                "Risk Score",
                "Issue Description",
                "Recommended Action",
                "Recommended Config",
                "Remediated",
            ])
            for f in findings:
                writer.writerow([
                    f.name,
                    f.full_path,
                    f.file_type,
                    f.owner,
                    f.current_permissions,
                    f.risk_level,
                    f.risk_score,
                    f.issue_description,
                    f.recommended_action,
                    f.recommended_config,
                    "Yes" if f.remediated else "No",
                ])

            writer.writerow([])
            writer.writerow(["--- CORRECTIONS APPLIED (REMEDIATION LOGS) ---"])
            writer.writerow([
                "Timestamp",
                "Action",
                "File Path",
                "Original Permissions",
                "New Permissions",
                "Status",
                "Notes",
            ])
            for log in remediation_logs:
                writer.writerow([
                    log.get("timestamp", ""),
                    log.get("action_type", ""),
                    log.get("file_path", ""),
                    log.get("original_permissions", ""),
                    log.get("new_permissions", ""),
                    log.get("status", ""),
                    log.get("notes", ""),
                ])

        return out_path

    def export_pdf(
        self,
        scan: ScanSummary,
        findings: List[ScanFinding],
        remediation_logs: List[Dict],
        output_path: str | None = None,
    ) -> str:
        """Write a formatted PDF report using ReportLab (with Matplotlib fallback)."""
        out_path = output_path or self.default_filename(scan, "pdf")
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)

        try:
            return self._export_pdf_reportlab(scan, findings, remediation_logs, out_path)
        except ImportError:
            return self._export_pdf_matplotlib(scan, findings, remediation_logs, out_path)

    def _export_pdf_reportlab(
        self,
        scan: ScanSummary,
        findings: List[ScanFinding],
        remediation_logs: List[Dict],
        out_path: str,
    ) -> str:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import landscape, letter
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

        doc = SimpleDocTemplate(
            out_path,
            pagesize=landscape(letter),
            leftMargin=28,
            rightMargin=28,
            topMargin=28,
            bottomMargin=28,
        )
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "ReportTitle",
            parent=styles["Heading1"],
            fontSize=16,
            textColor=colors.HexColor("#0F172A"),
            spaceAfter=6,
        )
        subtitle_style = ParagraphStyle(
            "ReportSub",
            parent=styles["Normal"],
            fontSize=9.5,
            textColor=colors.HexColor("#475569"),
            spaceAfter=12,
        )
        section_style = ParagraphStyle(
            "SectionHdr",
            parent=styles["Heading2"],
            fontSize=12,
            textColor=colors.HexColor("#1E3A8A"),
            spaceBefore=12,
            spaceAfter=6,
        )
        cell_style = ParagraphStyle(
            "CellText",
            parent=styles["Normal"],
            fontSize=7.5,
            leading=9.5,
        )

        elements = [
            Paragraph(APP_TITLE, title_style),
            Paragraph(
                f"Security Audit Report &bull; Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} "
                f"&bull; Scan ID: {scan.scan_id or 'Current'}",
                subtitle_style,
            ),
        ]

        summary_data = [
            ["Scanned Directory", scan.target_folder, "Scan Date", scan.scan_date],
            ["Total Files Scanned", str(scan.total_files), "Total Folders Scanned", str(scan.total_folders)],
            ["Secure Items", str(scan.secure_files), "Risky Items", str(scan.risky_files)],
            [
                "Risk Breakdown",
                f"Critical: {scan.critical_count} | High: {scan.high_count} | Medium: {scan.medium_count} | Low: {scan.low_count}",
                "Corrections Applied",
                str(scan.applied_corrections),
            ],
        ]
        summary_table = Table(summary_data, colWidths=[125, 310, 125, 175])
        summary_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E2E8F0")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#E2E8F0")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ])
        )
        elements.extend([summary_table, Spacer(1, 10)])

        # Executive summary paragraph
        elements.append(Paragraph("Executive Summary", section_style))
        elements.append(
            Paragraph(
                f"Audited <b>{scan.total_files}</b> files and <b>{scan.total_folders}</b> folders under "
                f"<b>{scan.target_folder}</b>. Found <b>{scan.risky_files}</b> items with potential permission "
                f"misconfigurations (including <b>{scan.critical_count}</b> Critical and <b>{scan.high_count}</b> High risk) "
                f"and <b>{scan.secure_files}</b> items adhering to Least Privilege.",
                styles["Normal"],
            )
        )

        # Findings table (prioritize risky items first, up to 250 rows to keep PDF crisp)
        risky_first = sorted(findings, key=lambda x: (-x.risk_score, x.full_path))
        elements.append(Paragraph(f"Security Findings ({len(risky_first)} items)", section_style))

        table_rows = [[
            Paragraph("<b>Name</b>", cell_style),
            Paragraph("<b>Type</b>", cell_style),
            Paragraph("<b>Owner</b>", cell_style),
            Paragraph("<b>Permissions</b>", cell_style),
            Paragraph("<b>Risk</b>", cell_style),
            Paragraph("<b>Finding &amp; Principle</b>", cell_style),
            Paragraph("<b>Recommendation</b>", cell_style),
        ]]
        for item in risky_first[:250]:
            table_rows.append([
                Paragraph(item.name, cell_style),
                Paragraph(item.file_type, cell_style),
                Paragraph(item.owner, cell_style),
                Paragraph(item.current_permissions, cell_style),
                Paragraph(f"<b>{item.risk_level}</b> ({item.risk_score})", cell_style),
                Paragraph(item.issue_description, cell_style),
                Paragraph(item.recommended_action, cell_style),
            ])

        findings_tbl = Table(table_rows, colWidths=[85, 70, 95, 130, 62, 143, 150], repeatRows=1)
        findings_tbl.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ])
        )
        elements.append(findings_tbl)

        if len(risky_first) > 250:
            elements.append(Spacer(1, 6))
            elements.append(
                Paragraph(
                    f"Note: Showing top 250 findings out of {len(risky_first)} total items. Export CSV for full dataset.",
                    subtitle_style,
                )
            )

        elements.append(Paragraph(f"Applied Corrections ({len(remediation_logs)})", section_style))
        if remediation_logs:
            log_rows = [[
                Paragraph("<b>Timestamp</b>", cell_style),
                Paragraph("<b>Action</b>", cell_style),
                Paragraph("<b>Path</b>", cell_style),
                Paragraph("<b>Original</b>", cell_style),
                Paragraph("<b>New</b>", cell_style),
                Paragraph("<b>Status</b>", cell_style),
            ]]
            for log in remediation_logs[:100]:
                log_rows.append([
                    Paragraph(str(log.get("timestamp", "")), cell_style),
                    Paragraph(str(log.get("action_type", "")), cell_style),
                    Paragraph(str(log.get("file_path", "")), cell_style),
                    Paragraph(str(log.get("original_permissions", "")), cell_style),
                    Paragraph(str(log.get("new_permissions", "")), cell_style),
                    Paragraph(str(log.get("status", "")), cell_style),
                ])
            log_tbl = Table(log_rows, colWidths=[95, 65, 200, 150, 150, 75], repeatRows=1)
            log_tbl.setStyle(
                TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ])
            )
            elements.append(log_tbl)
        else:
            elements.append(Paragraph("No permission modifications were applied for this scan.", styles["Normal"]))

        doc.build(elements)
        return out_path

    def _export_pdf_matplotlib(
        self,
        scan: ScanSummary,
        findings: List[ScanFinding],
        remediation_logs: List[Dict],
        out_path: str,
    ) -> str:
        """Fallback PDF writer using matplotlib if reportlab is unavailable."""
        from matplotlib.backends.backend_pdf import PdfPages
        import matplotlib.pyplot as plt

        with PdfPages(out_path) as pdf:
            fig = plt.figure(figsize=(11, 8.5))
            ax = fig.add_axes([0.05, 0.05, 0.9, 0.9])
            ax.axis("off")

            lines = [
                APP_TITLE,
                f"Scan Date: {scan.scan_date} | Directory: {scan.target_folder}",
                f"Files: {scan.total_files} | Folders: {scan.total_folders} | Secure: {scan.secure_files} | Risky: {scan.risky_files}",
                f"Critical: {scan.critical_count} | High: {scan.high_count} | Medium: {scan.medium_count} | Low: {scan.low_count}",
                f"Applied Corrections: {scan.applied_corrections}",
                "",
                "Top Security Findings:",
            ]
            for f in sorted(findings, key=lambda x: -x.risk_score)[:28]:
                lines.append(f"[{f.risk_level}] {f.name} ({f.file_type}) - {f.issue_description} | Rec: {f.recommended_action[:70]}")

            if remediation_logs:
                lines.append("")
                lines.append("Remediation Log:")
                for log in remediation_logs[:10]:
                    lines.append(f"{log.get('timestamp')} [{log.get('status')}] {log.get('file_path')}")

            ax.text(0.01, 0.98, "\n".join(lines), va="top", ha="left", fontsize=8.5, family="monospace")
            pdf.savefig(fig)
            plt.close(fig)
        return out_path
