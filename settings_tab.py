"""
Settings Tab — Application configuration and database management.
"""
from __future__ import annotations
import os
import tkinter as tk
from tkinter import messagebox
import customtkinter as ctk

from ui.theme import *
from ui.widgets import CyberButton
import database.db_manager as db


class SettingsTab(ctk.CTkFrame):

    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color=BG_PRIMARY, **kwargs)
        self._build_ui()

    def _build_ui(self):
        ctk.CTkLabel(self, text="[S]  Settings",
                     font=FONT_TITLE, text_color=ACCENT_CYAN).pack(
            anchor="w", padx=20, pady=(16, 4))

        scroll = ctk.CTkScrollableFrame(self, fg_color=BG_PRIMARY)
        scroll.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        # ── Detection Thresholds ──────────────────────────────────────────────
        det_panel = self._make_panel(scroll, "Detection Thresholds", ACCENT_BLUE)
        thresholds = [
            ("Brute Force Threshold (failed logins)",    "brute_threshold",   "5"),
            ("Brute Force Window (minutes)",              "brute_window",      "10"),
            ("High Frequency Threshold (req/hour)",      "hf_threshold",      "50"),
            ("Port Scan Threshold (404 errors)",         "portscan_threshold","5"),
        ]
        self._settings_vars = {}
        for label, key, default in thresholds:
            row = ctk.CTkFrame(det_panel, fg_color="transparent")
            row.pack(fill="x", padx=14, pady=4)
            ctk.CTkLabel(row, text=label, font=FONT_BODY,
                         text_color=TEXT_PRIMARY, width=300, anchor="w").pack(side="left")
            var = ctk.StringVar(value=default)
            self._settings_vars[key] = var
            ctk.CTkEntry(row, textvariable=var, width=80,
                         fg_color=BG_TERTIARY, border_color=BORDER_COLOR,
                         text_color=TEXT_PRIMARY, font=FONT_BODY).pack(
                side="left", padx=8)

        # ── UI Preferences ────────────────────────────────────────────────────
        ui_panel = self._make_panel(scroll, "UI Preferences", ACCENT_PURPLE)

        self._auto_refresh_var = ctk.BooleanVar(value=True)
        row = ctk.CTkFrame(ui_panel, fg_color="transparent")
        row.pack(fill="x", padx=14, pady=4)
        ctk.CTkLabel(row, text="Auto-refresh dashboard (every 30 s)",
                     font=FONT_BODY, text_color=TEXT_PRIMARY).pack(side="left")
        ctk.CTkSwitch(row, variable=self._auto_refresh_var, text="",
                      fg_color=BG_TERTIARY, progress_color=ACCENT_BLUE,
                      button_color=ACCENT_CYAN).pack(side="left", padx=8)

        self._alerts_var = ctk.BooleanVar(value=True)
        row2 = ctk.CTkFrame(ui_panel, fg_color="transparent")
        row2.pack(fill="x", padx=14, pady=4)
        ctk.CTkLabel(row2, text="Show threat alert popups",
                     font=FONT_BODY, text_color=TEXT_PRIMARY).pack(side="left")
        ctk.CTkSwitch(row2, variable=self._alerts_var, text="",
                      fg_color=BG_TERTIARY, progress_color=ACCENT_BLUE,
                      button_color=ACCENT_CYAN).pack(side="left", padx=8)

        row3 = ctk.CTkFrame(ui_panel, fg_color="transparent")
        row3.pack(fill="x", padx=14, pady=(4, 10))
        ctk.CTkLabel(row3, text="Chart resolution (DPI)",
                     font=FONT_BODY, text_color=TEXT_PRIMARY,
                     width=300, anchor="w").pack(side="left")
        self._dpi_var = ctk.StringVar(value="100")
        ctk.CTkEntry(row3, textvariable=self._dpi_var, width=80,
                     fg_color=BG_TERTIARY, border_color=BORDER_COLOR,
                     text_color=TEXT_PRIMARY, font=FONT_BODY).pack(
            side="left", padx=8)

        # ── Database Management ───────────────────────────────────────────────
        db_panel = self._make_panel(scroll, "Database Management", ACCENT_ORANGE)
        from database.db_manager import DB_PATH
        ctk.CTkLabel(db_panel, text=f"Database: {DB_PATH}",
                     font=FONT_MONO, text_color=TEXT_SECONDARY).pack(
            anchor="w", padx=14, pady=(4, 8))

        db_btn_row = ctk.CTkFrame(db_panel, fg_color="transparent")
        db_btn_row.pack(fill="x", padx=14, pady=(0, 10))
        CyberButton(db_btn_row, text="Show DB Stats",
                    command=self._show_db_stats, color=ACCENT_BLUE).pack(
            side="left", padx=(0, 8))
        CyberButton(db_btn_row, text="Clear All Data",
                    command=self._confirm_clear, color=ACCENT_RED).pack(side="left")

        self._db_info_lbl = ctk.CTkLabel(db_panel, text="",
                                          font=FONT_SMALL, text_color=TEXT_SECONDARY)
        self._db_info_lbl.pack(anchor="w", padx=14, pady=(0, 8))

        # ── About ─────────────────────────────────────────────────────────────
        about_panel = self._make_panel(scroll, "About", ACCENT_CYAN)
        about_lines = [
            ("Application", "Log File Analyzer for Intrusion Detection"),
            ("Version",     "1.0.0"),
            ("Tech Stack",
             "Python  |  CustomTkinter  |  Pandas  |  Matplotlib  |  SQLite  |  ReportLab"),
            ("Author",      "Cyber Security Tools"),
        ]
        for label, value in about_lines:
            row = ctk.CTkFrame(about_panel, fg_color="transparent")
            row.pack(fill="x", padx=14, pady=3)
            ctk.CTkLabel(row, text=f"{label}:",
                         font=(FONT_FAMILY, 10, "bold"),
                         text_color=ACCENT_CYAN, width=120, anchor="w").pack(side="left")
            ctk.CTkLabel(row, text=value, font=FONT_BODY,
                         text_color=TEXT_PRIMARY).pack(side="left")
        ctk.CTkFrame(about_panel, height=8, fg_color="transparent").pack()

    # ── Helpers ────────────────────────────────────────────────────────────────
    def _make_panel(self, parent, title: str, color: str) -> ctk.CTkFrame:
        panel = ctk.CTkFrame(parent, fg_color=BG_SECONDARY,
                             corner_radius=CORNER_RADIUS,
                             border_width=1, border_color=BORDER_COLOR)
        panel.pack(fill="x", padx=8, pady=6)
        ctk.CTkFrame(panel, height=3, fg_color=color,
                     corner_radius=2).pack(fill="x")
        ctk.CTkLabel(panel, text=title, font=FONT_SUBHEAD,
                     text_color=ACCENT_CYAN).pack(anchor="w", padx=14, pady=(8, 4))
        return panel

    def _show_db_stats(self):
        logs    = db.get_total_logs()
        threats = db.get_threat_count()
        reports = len(db.get_reports(1000))
        self._db_info_lbl.configure(
            text=f"Records: {logs:,} logs  |  {threats:,} threats  |  {reports} reports")

    def _confirm_clear(self):
        if messagebox.askyesno(
            "Confirm Clear",
            "This will DELETE ALL log records, threats and reports.\n\nContinue?",
            icon="warning"):
            db.clear_all_data()
            self._db_info_lbl.configure(text="Database cleared.")

    @property
    def auto_refresh(self) -> bool:
        return self._auto_refresh_var.get()

    @property
    def show_alerts(self) -> bool:
        return self._alerts_var.get()
