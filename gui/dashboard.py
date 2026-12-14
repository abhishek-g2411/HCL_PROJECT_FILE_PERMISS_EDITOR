"""Dashboard View: Displays real scan KPIs, permission risk charts, and quick actions."""

from __future__ import annotations

from typing import Optional
import customtkinter as ctk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from gui.theme import COLORS, FONTS, KPICard
from modules.models import RISK_COLORS, ScanSummary


class DashboardPage(ctk.CTkFrame):
    """Main overview dashboard populated dynamically from actual scan data."""

    def __init__(self, master, app_controller) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app_controller
        self._canvas: Optional[FigureCanvasTkAgg] = None
        self._figure: Optional[Figure] = None

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_kpi_grid()
        self._build_charts_and_summary()

    def _build_header(self) -> None:
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr,
            text="Security Overview Dashboard",
            font=FONTS["h1"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        self.subtitle_lbl = ctk.CTkLabel(
            hdr,
            text="No scan loaded yet. Select a folder in Scan Files or launch Demo Sandbox Mode.",
            font=FONTS["body"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        )
        self.subtitle_lbl.grid(row=1, column=0, sticky="w", pady=(2, 0))

        btn_row = ctk.CTkFrame(hdr, fg_color="transparent")
        btn_row.grid(row=0, column=1, rowspan=2, sticky="e")

        ctk.CTkButton(
            btn_row,
            text="New Folder Scan",
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            command=lambda: self.app.show_page("scan"),
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            btn_row,
            text="Run Safe Demo Sandbox",
            fg_color=COLORS["bg_card_alt"],
            hover_color="#334155",
            border_color=COLORS["accent_teal"],
            border_width=1,
            command=self.app.run_demo_sandbox_scan,
        ).pack(side="left")

    def _build_kpi_grid(self) -> None:
        grid = ctk.CTkFrame(self, fg_color="transparent")
        grid.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        for col in range(3):
            grid.grid_columnconfigure(col, weight=1, uniform="kpi")

        self.card_files = KPICard(grid, "Total Files Scanned", "0", COLORS["accent"], "Files inspected")
        self.card_files.grid(row=0, column=0, sticky="ew", padx=(0, 8), pady=(0, 8))

        self.card_folders = KPICard(grid, "Total Folders Scanned", "0", COLORS["accent_teal"], "Directories traversed")
        self.card_folders.grid(row=0, column=1, sticky="ew", padx=4, pady=(0, 8))

        self.card_secure = KPICard(grid, "Secure Items", "0", COLORS["success"], "Aligned with Least Privilege")
        self.card_secure.grid(row=0, column=2, sticky="ew", padx=(8, 0), pady=(0, 8))

        self.card_risky = KPICard(grid, "Risky Permissions", "0", COLORS["warning"], "Critical + High + Medium + Low")
        self.card_risky.grid(row=1, column=0, sticky="ew", padx=(0, 8))

        self.card_critical = KPICard(grid, "Critical-Risk Files", "0", COLORS["danger"], "Immediate attention advised")
        self.card_critical.grid(row=1, column=1, sticky="ew", padx=4)

        self.card_last_scan = KPICard(grid, "Last Scan Date", "Never", "#A855F7", "No scan recorded yet")
        self.card_last_scan.grid(row=1, column=2, sticky="ew", padx=(8, 0))

    def _build_charts_and_summary(self) -> None:
        container = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
        )
        container.grid(row=2, column=0, sticky="nsew")
        container.grid_columnconfigure(0, weight=1)
        container.grid_rowconfigure(1, weight=1)

        top_bar = ctk.CTkFrame(container, fg_color="transparent")
        top_bar.grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 4))
        top_bar.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top_bar,
            text="Permission Risk Distribution",
            font=FONTS["h2"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        self.target_lbl = ctk.CTkLabel(
            top_bar,
            text="Target: —",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="e",
        )
        self.target_lbl.grid(row=0, column=1, sticky="e")

        self.chart_holder = ctk.CTkFrame(container, fg_color="transparent")
        self.chart_holder.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 12))
        self.chart_holder.grid_columnconfigure(0, weight=1)
        self.chart_holder.grid_rowconfigure(0, weight=1)

        self.refresh(None)

    def refresh(self, summary: Optional[ScanSummary]) -> None:
        """Update dashboard cards and Matplotlib charts from a real ScanSummary."""
        if summary is None:
            self.subtitle_lbl.configure(
                text="No scan loaded yet. Choose a folder in 'Scan Files' or run the Safe Demo Sandbox."
            )
            self.card_files.set_value("0", "No scan data")
            self.card_folders.set_value("0", "No scan data")
            self.card_secure.set_value("0", "No scan data")
            self.card_risky.set_value("0", "No scan data")
            self.card_critical.set_value("0", "No scan data")
            self.card_last_scan.set_value("Never", "Run a scan to begin")
            self.target_lbl.configure(text="Target: —")
        else:
            demo_tag = " [DEMO SANDBOX]" if summary.is_demo_scan else ""
            self.subtitle_lbl.configure(
                text=f"Showing scan #{summary.scan_id or 'Latest'}{demo_tag} • Status: {summary.status} • Duration: {summary.duration_seconds}s"
            )
            self.card_files.set_value(f"{summary.total_files:,}", f"{summary.inaccessible_count} inaccessible")
            self.card_folders.set_value(f"{summary.total_folders:,}", "Subfolders included")
            self.card_secure.set_value(f"{summary.secure_files:,}", "Least Privilege compliant")
            self.card_risky.set_value(
                f"{summary.risky_files:,}",
                f"H:{summary.high_count}  M:{summary.medium_count}  L:{summary.low_count}",
            )
            self.card_critical.set_value(f"{summary.critical_count:,}", f"{summary.applied_corrections} fixed")
            date_short = summary.scan_date.split(" ")[0] if summary.scan_date else "Unknown"
            time_short = summary.scan_date.split(" ")[1] if " " in summary.scan_date else ""
            self.card_last_scan.set_value(date_short, time_short or "Recorded in SQLite")
            self.target_lbl.configure(text=f"Target: {summary.target_folder}")

        self._render_chart(summary)

    def _render_chart(self, summary: Optional[ScanSummary]) -> None:
        if self._canvas is not None:
            self._canvas.get_tk_widget().destroy()
            self._canvas = None

        fig = Figure(figsize=(8.6, 3.6), dpi=100, facecolor=COLORS["bg_card"])
        ax_bar = fig.add_subplot(121)
        ax_pie = fig.add_subplot(122)

        for ax in (ax_bar, ax_pie):
            ax.set_facecolor(COLORS["bg_card"])

        labels = ["Critical", "High", "Medium", "Low", "Secure"]
        if summary is None:
            values = [0, 0, 0, 0, 0]
        else:
            dist = summary.risk_distribution
            values = [dist[k] for k in labels]

        bar_colors = [RISK_COLORS[k] for k in labels]
        bars = ax_bar.bar(labels, values, color=bar_colors, width=0.55, edgecolor="none")
        ax_bar.set_title("Items by Risk Severity", color=COLORS["text_primary"], fontsize=11, pad=10)
        ax_bar.tick_params(colors=COLORS["text_secondary"], labelsize=9)
        for spine in ("top", "right"):
            ax_bar.spines[spine].set_visible(False)
        for spine in ("bottom", "left"):
            ax_bar.spines[spine].set_color(COLORS["border"])
        ax_bar.yaxis.grid(True, linestyle="--", alpha=0.25, color=COLORS["text_muted"])
        ax_bar.set_axisbelow(True)

        max_val = max(values) if values else 0
        ax_bar.set_ylim(0, max(5, int(max_val * 1.2) + 1))
        for bar, val in zip(bars, values):
            ax_bar.text(
                bar.get_x() + bar.get_width() / 2.0,
                bar.get_height() + max(0.15, max_val * 0.02),
                str(val),
                ha="center",
                va="bottom",
                color=COLORS["text_primary"],
                fontsize=9,
                fontweight="bold",
            )

        # Donut chart
        total = sum(values)
        if total == 0:
            ax_pie.text(
                0.5,
                0.5,
                "Run a folder scan\nto view risk share",
                ha="center",
                va="center",
                color=COLORS["text_secondary"],
                fontsize=11,
                transform=ax_pie.transAxes,
            )
            ax_pie.axis("off")
        else:
            nz_labels = [l for l, v in zip(labels, values) if v > 0]
            nz_values = [v for v in values if v > 0]
            nz_colors = [RISK_COLORS[l] for l in nz_labels]
            wedges, texts, autotexts = ax_pie.pie(
                nz_values,
                labels=nz_labels,
                colors=nz_colors,
                autopct="%1.0f%%",
                startangle=140,
                pctdistance=0.78,
                wedgeprops={"width": 0.42, "edgecolor": COLORS["bg_card"], "linewidth": 2},
                textprops={"color": COLORS["text_primary"], "fontsize": 9},
            )
            for at in autotexts:
                at.set_color("#FFFFFF")
                at.set_fontsize(8.5)
                at.set_fontweight("bold")
            ax_pie.set_title("Security Posture Share", color=COLORS["text_primary"], fontsize=11, pad=10)

        fig.tight_layout(pad=1.6)
        self._figure = fig
        self._canvas = FigureCanvasTkAgg(fig, master=self.chart_holder)
        self._canvas.draw()
        self._canvas.get_tk_widget().grid(row=0, column=0, sticky="nsew")
