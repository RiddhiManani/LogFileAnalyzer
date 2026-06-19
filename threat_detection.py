"""
Threat Detection Tab — Threat intelligence table, search/filter, alert popup.
"""
from __future__ import annotations
import tkinter as tk
import customtkinter as ctk

from ui.theme import *
from ui.widgets import CyberButton, ScrollableTable, AlertPopup
import database.db_manager as db


class ThreatDetectionTab(ctk.CTkFrame):

    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color=BG_PRIMARY, **kwargs)
        self._threats = []
        self._build_ui()

    def _build_ui(self):
        ctk.CTkLabel(self, text="[!]  Threat Intelligence",
                     font=FONT_TITLE, text_color=ACCENT_CYAN).pack(
            anchor="w", padx=20, pady=(16, 4))

        # ── Filter Bar ────────────────────────────────────────────────────────
        filter_panel = ctk.CTkFrame(self, fg_color=BG_SECONDARY,
                                    corner_radius=CORNER_RADIUS,
                                    border_width=1, border_color=BORDER_COLOR)
        filter_panel.pack(fill="x", padx=20, pady=6)
        ctk.CTkFrame(filter_panel, height=3,
                     fg_color=ACCENT_RED, corner_radius=2).pack(fill="x")

        filter_row = ctk.CTkFrame(filter_panel, fg_color="transparent")
        filter_row.pack(fill="x", padx=14, pady=10)

        ctk.CTkLabel(filter_row, text="IP:", font=FONT_SMALL,
                     text_color=TEXT_SECONDARY).pack(side="left")
        self._ip_filter = ctk.CTkEntry(
            filter_row, placeholder_text="e.g. 10.0.0", width=130,
            fg_color=BG_TERTIARY, border_color=BORDER_COLOR,
            text_color=TEXT_PRIMARY, font=FONT_SMALL)
        self._ip_filter.pack(side="left", padx=(4, 10))

        ctk.CTkLabel(filter_row, text="Severity:", font=FONT_SMALL,
                     text_color=TEXT_SECONDARY).pack(side="left")
        self._sev_filter = ctk.CTkComboBox(
            filter_row, values=["All", "Critical", "High", "Medium", "Low"],
            width=110, fg_color=BG_TERTIARY, border_color=BORDER_COLOR,
            text_color=TEXT_PRIMARY, font=FONT_SMALL,
            button_color=ACCENT_BLUE, dropdown_fg_color=BG_SECONDARY,
            dropdown_text_color=TEXT_PRIMARY)
        self._sev_filter.set("All")
        self._sev_filter.pack(side="left", padx=(4, 10))

        ctk.CTkLabel(filter_row, text="Attack:", font=FONT_SMALL,
                     text_color=TEXT_SECONDARY).pack(side="left")
        self._attack_filter = ctk.CTkEntry(
            filter_row, placeholder_text="e.g. Brute Force", width=140,
            fg_color=BG_TERTIARY, border_color=BORDER_COLOR,
            text_color=TEXT_PRIMARY, font=FONT_SMALL)
        self._attack_filter.pack(side="left", padx=(4, 10))

        CyberButton(filter_row, text="Search",
                    command=self._apply_filter, color=ACCENT_BLUE).pack(
            side="left", padx=(0, 6))
        CyberButton(filter_row, text="Reset",
                    command=self._reset_filter, color=BG_TERTIARY).pack(side="left")

        # ── Severity Summary Badges ───────────────────────────────────────────
        summary_row = ctk.CTkFrame(self, fg_color="transparent")
        summary_row.pack(fill="x", padx=20, pady=(4, 2))

        self._summary_labels = {}
        for sev in ["Critical", "High", "Medium", "Low"]:
            c = SEVERITY_COLORS[sev]
            box = ctk.CTkFrame(summary_row, fg_color=BG_SECONDARY,
                               corner_radius=8, border_width=1, border_color=c)
            box.pack(side="left", padx=(0, 8), pady=2)
            ctk.CTkLabel(box, text=sev, font=(FONT_FAMILY, 9, "bold"),
                         text_color=c).pack(padx=10, pady=(5, 0))
            lbl = ctk.CTkLabel(box, text="0",
                               font=(FONT_FAMILY, 18, "bold"), text_color=c)
            lbl.pack(padx=10, pady=(0, 5))
            self._summary_labels[sev] = lbl

        self._total_lbl = ctk.CTkLabel(summary_row, text="Total: 0",
                                        font=FONT_SUBHEAD, text_color=TEXT_SECONDARY)
        self._total_lbl.pack(side="right", padx=8)

        # ── Threat Table ──────────────────────────────────────────────────────
        table_panel = ctk.CTkFrame(self, fg_color=BG_SECONDARY,
                                   corner_radius=CORNER_RADIUS,
                                   border_width=1, border_color=BORDER_COLOR)
        table_panel.pack(fill="both", expand=True, padx=20, pady=(4, 4))
        ctk.CTkFrame(table_panel, height=3,
                     fg_color=ACCENT_ORANGE, corner_radius=2).pack(fill="x")
        ctk.CTkLabel(table_panel, text=">>  Detected Threats",
                     font=FONT_SUBHEAD, text_color=ACCENT_CYAN).pack(
            anchor="w", padx=14, pady=(8, 4))

        self._table = ScrollableTable(
            table_panel,
            columns=["IP Address", "Attack Type", "Severity", "Score",
                     "Events", "Log Type", "First Seen", "Details"],
            col_widths=[120, 155, 80, 55, 55, 65, 140, 220],
        )
        self._table.pack(fill="both", expand=True, padx=14, pady=(0, 10))

        # ── Bottom Buttons ────────────────────────────────────────────────────
        btn_row = ctk.CTkFrame(self, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=(0, 10))
        CyberButton(btn_row, text="Show Top Threat Alert",
                    command=self._show_top_alert, color=ACCENT_RED).pack(side="left")
        CyberButton(btn_row, text="Refresh",
                    command=self._manual_refresh, color=ACCENT_BLUE).pack(
            side="left", padx=8)

    # ── Refresh (thread-safe) ──────────────────────────────────────────────────
    def refresh(self):
        sev   = self._sev_filter.get()
        ip_f  = self._ip_filter.get().strip()
        atk_f = self._attack_filter.get().strip()

        threats = db.get_threats(
            severity=None if sev == "All" else sev,
            attack_type=atk_f or None,
            ip_filter=ip_f or None,
        )
        counts = {d["severity"]: d["count"]
                  for d in db.get_severity_distribution()}
        self._threats = threats

        def _update():
            rows = [[t.get("ip_address", ""),
                     t.get("attack_type", ""),
                     t.get("severity", ""),
                     t.get("threat_score", 0),
                     t.get("event_count", 1),
                     t.get("log_type", ""),
                     (t.get("first_seen") or "")[:16],
                     (t.get("details") or "")[:60]]
                    for t in threats]
            self._table.populate(rows)
            for s, lbl in self._summary_labels.items():
                lbl.configure(text=str(counts.get(s, 0)))
            self._total_lbl.configure(text=f"Total: {sum(counts.values())}")

        self.after(0, _update)

    def _manual_refresh(self):
        self.refresh()

    def _apply_filter(self):
        self.refresh()

    def _reset_filter(self):
        self._ip_filter.delete(0, "end")
        self._attack_filter.delete(0, "end")
        self._sev_filter.set("All")
        self.refresh()

    def _show_top_alert(self):
        if not self._threats:
            return
        top = max(self._threats, key=lambda x: x.get("threat_score", 0))
        AlertPopup(
            self,
            title=f"{top.get('attack_type', 'Unknown Attack')} Detected",
            message=(f"IP: {top.get('ip_address', 'Unknown')}\n"
                     f"Score: {top.get('threat_score', 0)}/100\n"
                     f"{top.get('details', '')}"),
            severity=top.get("severity", "High"),
        )
