"""
Reports Tab — Generate and manage PDF, CSV, and summary reports.
"""
from __future__ import annotations
import os
import subprocess
import threading
import tkinter as tk
from tkinter import messagebox
import customtkinter as ctk

from ui.theme import *
from ui.widgets import CyberButton, ScrollableTable
import database.db_manager as db
from analytics.analytics_engine import generate_all_charts
from reports.report_generator import (
    generate_pdf_report, generate_csv_report, generate_summary_report
)


class ReportsTab(ctk.CTkFrame):

    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color=BG_PRIMARY, **kwargs)
        self._build_ui()

    def _build_ui(self):
        ctk.CTkLabel(self, text="[R]  Reports",
                     font=FONT_TITLE, text_color=ACCENT_CYAN).pack(
            anchor="w", padx=20, pady=(16, 4))

        # ── Generate Panel ────────────────────────────────────────────────────
        gen_panel = ctk.CTkFrame(self, fg_color=BG_SECONDARY,
                                  corner_radius=CORNER_RADIUS,
                                  border_width=1, border_color=BORDER_COLOR)
        gen_panel.pack(fill="x", padx=20, pady=6)
        ctk.CTkFrame(gen_panel, height=3,
                     fg_color=ACCENT_PURPLE, corner_radius=2).pack(fill="x")
        ctk.CTkLabel(gen_panel, text="  Generate New Report",
                     font=FONT_SUBHEAD, text_color=ACCENT_CYAN).pack(
            anchor="w", padx=14, pady=(10, 4))

        btn_row = ctk.CTkFrame(gen_panel, fg_color="transparent")
        btn_row.pack(fill="x", padx=14, pady=(0, 10))
        CyberButton(btn_row, text="PDF Report",
                    command=lambda: self._generate("pdf"),
                    color=ACCENT_RED).pack(side="left", padx=(0, 8))
        CyberButton(btn_row, text="CSV Export",
                    command=lambda: self._generate("csv"),
                    color=ACCENT_GREEN).pack(side="left", padx=(0, 8))
        CyberButton(btn_row, text="Summary Report",
                    command=lambda: self._generate("summary"),
                    color=ACCENT_BLUE).pack(side="left", padx=(0, 8))

        self._gen_status = ctk.CTkLabel(gen_panel, text="",
                                         font=FONT_SMALL, text_color=TEXT_SECONDARY)
        self._gen_status.pack(anchor="w", padx=14, pady=(0, 4))

        self._progress = ctk.CTkProgressBar(gen_panel, fg_color=BG_TERTIARY,
                                             progress_color=ACCENT_PURPLE)
        self._progress.set(0)
        self._progress.pack(fill="x", padx=14, pady=(0, 10))

        # ── Stats Preview ─────────────────────────────────────────────────────
        stats_panel = ctk.CTkFrame(self, fg_color=BG_SECONDARY,
                                    corner_radius=CORNER_RADIUS,
                                    border_width=1, border_color=BORDER_COLOR)
        stats_panel.pack(fill="x", padx=20, pady=4)
        ctk.CTkFrame(stats_panel, height=3,
                     fg_color=ACCENT_CYAN, corner_radius=2).pack(fill="x")
        ctk.CTkLabel(stats_panel, text="  Analysis Summary",
                     font=FONT_SUBHEAD, text_color=ACCENT_CYAN).pack(
            anchor="w", padx=14, pady=(8, 4))

        self._stats_frame = ctk.CTkFrame(stats_panel, fg_color="transparent")
        self._stats_frame.pack(fill="x", padx=14, pady=(0, 10))
        self._stat_labels = {}
        stats_defs = [
            ("total_logs",  "Total Logs",    ACCENT_BLUE),
            ("unique_ips",  "Unique IPs",    ACCENT_CYAN),
            ("failed",      "Failed Logins", ACCENT_ORANGE),
            ("suspicious",  "Suspicious IPs",ACCENT_RED),
            ("threats",     "Threat Events", ACCENT_PURPLE),
            ("risk_score",  "Risk Score",    ACCENT_GREEN),
        ]
        for col, (key, label, color) in enumerate(stats_defs):
            box = ctk.CTkFrame(self._stats_frame, fg_color=BG_TERTIARY,
                               corner_radius=8)
            box.grid(row=0, column=col, padx=6, pady=4, sticky="ew")
            self._stats_frame.columnconfigure(col, weight=1)
            ctk.CTkLabel(box, text=label, font=(FONT_FAMILY, 9),
                         text_color=TEXT_SECONDARY).pack(pady=(6, 0))
            lbl = ctk.CTkLabel(box, text="--",
                               font=(FONT_FAMILY, 18, "bold"), text_color=color)
            lbl.pack(pady=(0, 6))
            self._stat_labels[key] = lbl

        CyberButton(self._stats_frame, text="Refresh Stats",
                    command=self._refresh_stats, color=ACCENT_BLUE,
                    width=120).grid(row=0, column=6, padx=6, pady=4)

        # ── Report History ────────────────────────────────────────────────────
        hist_panel = ctk.CTkFrame(self, fg_color=BG_SECONDARY,
                                   corner_radius=CORNER_RADIUS,
                                   border_width=1, border_color=BORDER_COLOR)
        hist_panel.pack(fill="both", expand=True, padx=20, pady=(4, 12))
        ctk.CTkFrame(hist_panel, height=3,
                     fg_color=ACCENT_BLUE, corner_radius=2).pack(fill="x")

        head = ctk.CTkFrame(hist_panel, fg_color="transparent")
        head.pack(fill="x", padx=14, pady=(8, 4))
        ctk.CTkLabel(head, text="  Report History",
                     font=FONT_SUBHEAD, text_color=ACCENT_CYAN).pack(side="left")
        CyberButton(head, text="Open Reports Folder",
                    command=self._open_folder,
                    color=BG_TERTIARY, width=180).pack(side="right")

        self._hist_table = ScrollableTable(
            hist_panel,
            columns=["#", "Type", "File", "Created At"],
            col_widths=[40, 90, 380, 150],
        )
        self._hist_table.pack(fill="both", expand=True, padx=14, pady=(0, 10))

    # ── Thread-safe refresh ────────────────────────────────────────────────────
    def refresh(self):
        total_logs    = db.get_total_logs()
        unique_ips    = db.get_unique_ips()
        failed_logins = db.get_failed_logins()
        suspicious_ips = db.get_suspicious_ip_count()
        risk_score    = db.get_overall_risk_score()
        threats_count = db.get_threat_count()
        reports       = db.get_reports(50)

        def _update():
            self._stat_labels["total_logs"].configure(text=f"{total_logs:,}")
            self._stat_labels["unique_ips"].configure(text=f"{unique_ips:,}")
            self._stat_labels["failed"].configure(text=f"{failed_logins:,}")
            self._stat_labels["suspicious"].configure(text=f"{suspicious_ips:,}")
            self._stat_labels["threats"].configure(text=f"{threats_count:,}")
            self._stat_labels["risk_score"].configure(text=f"{risk_score}/100")
            rows = [[i,
                     r.get("report_type", ""),
                     os.path.basename(r.get("file_path") or ""),
                     (r.get("created_at") or "")[:16]]
                    for i, r in enumerate(reports, 1)]
            self._hist_table.populate(rows)

        self.after(0, _update)

    def _refresh_stats(self):
        """Main-thread only (button handler)."""
        self._stat_labels["total_logs"].configure(text=f"{db.get_total_logs():,}")
        self._stat_labels["unique_ips"].configure(text=f"{db.get_unique_ips():,}")
        self._stat_labels["failed"].configure(text=f"{db.get_failed_logins():,}")
        self._stat_labels["suspicious"].configure(
            text=f"{db.get_suspicious_ip_count():,}")
        self._stat_labels["threats"].configure(text=f"{db.get_threat_count():,}")
        self._stat_labels["risk_score"].configure(
            text=f"{db.get_overall_risk_score()}/100")

    def _refresh_history(self):
        reports = db.get_reports(50)
        rows = [[i,
                 r.get("report_type", ""),
                 os.path.basename(r.get("file_path") or ""),
                 (r.get("created_at") or "")[:16]]
                for i, r in enumerate(reports, 1)]
        self._hist_table.populate(rows)

    # ── Report generation ──────────────────────────────────────────────────────
    def _generate(self, rtype: str):
        threading.Thread(target=self._run_generate, args=(rtype,), daemon=True).start()

    def _run_generate(self, rtype: str):
        def status(msg):
            self.after(0, lambda m=msg: self._gen_status.configure(text=m))
        def prog(v):
            self.after(0, lambda val=v: self._progress.set(val))

        status("Gathering data...")
        prog(0.2)

        total_logs    = db.get_total_logs()
        unique_ips    = db.get_unique_ips()
        failed_logins = db.get_failed_logins()
        suspicious_ips = db.get_suspicious_ip_count()
        risk_score    = db.get_overall_risk_score()
        threats       = db.get_threats(limit=200)
        records       = db.get_log_records(limit=2000)
        prog(0.5)

        try:
            if rtype == "pdf":
                status("Generating charts...")
                top_ips     = db.get_top_attacking_ips()
                attack_dist = db.get_attack_type_distribution()
                sev_dist    = db.get_severity_distribution()
                charts = generate_all_charts(
                    records, threats, top_ips, attack_dist, sev_dist)
                prog(0.75)
                status("Building PDF...")
                path = generate_pdf_report(
                    total_logs, unique_ips, failed_logins, suspicious_ips,
                    risk_score, threats, charts)
                label = "PDF"

            elif rtype == "csv":
                status("Exporting CSV...")
                path  = generate_csv_report(threats)
                label = "CSV"

            else:
                status("Writing summary...")
                path  = generate_summary_report(
                    total_logs, unique_ips, failed_logins, suspicious_ips,
                    risk_score, threats)
                label = "Summary"

            prog(0.9)
            db.insert_report(label, path,
                             f"{total_logs} logs, {len(threats)} threats")
            prog(1.0)
            status(f"{label} report saved: {os.path.basename(path)}")
            self.after(0, self._refresh_history)

        except Exception as e:
            status(f"Error: {e}")
            prog(0)

    def _open_folder(self):
        from reports.report_generator import REPORT_DIR
        os.makedirs(REPORT_DIR, exist_ok=True)
        try:
            os.startfile(REPORT_DIR)
        except Exception:
            subprocess.Popen(["explorer", REPORT_DIR])
