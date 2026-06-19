"""
Visual Analytics Tab — Embedded Matplotlib charts.
"""
from __future__ import annotations
import io
import threading
import tkinter as tk
import customtkinter as ctk
from PIL import Image

from ui.theme import *
from ui.widgets import CyberButton
import database.db_manager as db
from analytics.analytics_engine import (
    chart_top_attacking_ips,
    chart_login_failures_timeline,
    chart_requests_per_hour,
    chart_attack_type_distribution,
    chart_severity_distribution,
    chart_threat_heatmap,
    chart_score_gauge,
)


class ChartCard(ctk.CTkFrame):
    """A card that holds a single embedded chart image."""

    def __init__(self, master, title: str,
                 width: int = 380, height: int = 260, **kwargs):
        super().__init__(master, fg_color=BG_SECONDARY,
                         corner_radius=CORNER_RADIUS,
                         border_width=1, border_color=BORDER_COLOR,
                         width=width, height=height, **kwargs)
        self.pack_propagate(False)
        ctk.CTkFrame(self, height=3, fg_color=ACCENT_BLUE,
                     corner_radius=2).pack(fill="x")
        ctk.CTkLabel(self, text=title, font=(FONT_FAMILY, 10, "bold"),
                     text_color=ACCENT_CYAN).pack(anchor="w", padx=10, pady=(6, 2))
        self._img_lbl = ctk.CTkLabel(self, text="Loading...", font=FONT_SMALL,
                                      text_color=TEXT_SECONDARY)
        self._img_lbl.pack(fill="both", expand=True, padx=4, pady=(0, 6))
        self._photo = None

    def set_image(self, img_bytes: bytes, w: int = 360, h: int = 210):
        try:
            img = Image.open(io.BytesIO(img_bytes)).resize((w, h), Image.LANCZOS)
            ctk_img = ctk.CTkImage(light_image=img, dark_image=img, size=(w, h))
            self._photo = ctk_img
            self._img_lbl.configure(image=ctk_img, text="")
        except Exception as e:
            self._img_lbl.configure(text=f"Chart error: {e}", image=None)


class VisualAnalyticsTab(ctk.CTkFrame):

    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color=BG_PRIMARY, **kwargs)
        self._build_ui()

    def _build_ui(self):
        title_row = ctk.CTkFrame(self, fg_color="transparent")
        title_row.pack(fill="x", padx=20, pady=(16, 4))
        ctk.CTkLabel(title_row, text="[CHART]  Visual Analytics",
                     font=FONT_TITLE, text_color=ACCENT_CYAN).pack(side="left")
        CyberButton(title_row, text="Refresh Charts",
                    command=self._load_charts, color=ACCENT_BLUE,
                    width=140).pack(side="right")

        scroll = ctk.CTkScrollableFrame(self, fg_color=BG_PRIMARY)
        scroll.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        # Row 1
        row1 = ctk.CTkFrame(scroll, fg_color="transparent")
        row1.pack(fill="x", pady=4)
        self._card_top_ips = ChartCard(row1, "Top Attacking IPs")
        self._card_top_ips.pack(side="left", padx=4, fill="both", expand=True)
        self._card_severity = ChartCard(row1, "Severity Distribution")
        self._card_severity.pack(side="left", padx=4, fill="both", expand=True)

        # Row 2
        row2 = ctk.CTkFrame(scroll, fg_color="transparent")
        row2.pack(fill="x", pady=4)
        self._card_attack_dist = ChartCard(row2, "Attack Type Distribution")
        self._card_attack_dist.pack(side="left", padx=4, fill="both", expand=True)
        self._card_rph = ChartCard(row2, "Requests Per Hour")
        self._card_rph.pack(side="left", padx=4, fill="both", expand=True)

        # Row 3
        row3 = ctk.CTkFrame(scroll, fg_color="transparent")
        row3.pack(fill="x", pady=4)
        self._card_heatmap = ChartCard(row3, "Attack Heatmap", width=500)
        self._card_heatmap.pack(side="left", padx=4, fill="both", expand=True)
        self._card_gauge = ChartCard(row3, "Risk Score Gauge", width=260)
        self._card_gauge.pack(side="left", padx=4, fill="both", expand=True)

        # Row 4 — full width
        row4 = ctk.CTkFrame(scroll, fg_color="transparent")
        row4.pack(fill="x", pady=4)
        self._card_timeline = ChartCard(row4, "Login Failures Timeline")
        self._card_timeline.pack(fill="x", padx=4, expand=True)

    def refresh(self):
        self._load_charts()

    def _load_charts(self):
        threading.Thread(target=self._render_charts, daemon=True).start()

    def _render_charts(self):
        records     = db.get_log_records(limit=2000)
        threats     = db.get_threats(limit=500)
        top_ips     = db.get_top_attacking_ips(10)
        attack_dist = db.get_attack_type_distribution()
        sev_dist    = db.get_severity_distribution()
        risk_score  = db.get_overall_risk_score()

        def _set(card, fn, *args, w=360, h=210):
            try:
                img_bytes = fn(*args)
                card.after(0, lambda b=img_bytes, cw=w, ch=h:
                            card.set_image(b, cw, ch))
            except Exception as ex:
                err = str(ex)
                card.after(0, lambda msg=err:
                            card._img_lbl.configure(text=msg, image=None))

        _set(self._card_top_ips,     chart_top_attacking_ips,        top_ips)
        _set(self._card_severity,    chart_severity_distribution,    sev_dist)
        _set(self._card_attack_dist, chart_attack_type_distribution, attack_dist)
        _set(self._card_rph,         chart_requests_per_hour,        records)
        _set(self._card_heatmap,     chart_threat_heatmap,           threats,
             w=480, h=220)
        _set(self._card_gauge,       chart_score_gauge,              risk_score,
             w=240, h=180)
        _set(self._card_timeline,    chart_login_failures_timeline,  threats,
             w=740, h=210)
