"""
Dashboard Tab — Overview cards, gauge, recent activity, notifications.
"""
import tkinter as tk
import customtkinter as ctk
from PIL import Image
import io
import threading
from datetime import datetime

from ui.theme import *
from ui.widgets import StatCard, GlowLabel
import database.db_manager as db
from analytics.analytics_engine import chart_score_gauge


class DashboardTab(ctk.CTkFrame):

    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color=BG_PRIMARY, **kwargs)
        self._gauge_img = None
        self._build_ui()

    def _build_ui(self):
        # ── Page Title ────────────────────────────────────────────────────────
        title_row = ctk.CTkFrame(self, fg_color="transparent")
        title_row.pack(fill="x", padx=20, pady=(16, 4))
        ctk.CTkLabel(title_row, text="[SHIELD]  Security Dashboard",
                     font=FONT_TITLE, text_color=ACCENT_CYAN).pack(side="left")
        self._clock_lbl = ctk.CTkLabel(title_row, text="", font=FONT_SMALL,
                                        text_color=TEXT_SECONDARY)
        self._clock_lbl.pack(side="right", padx=8)
        self._update_clock()

        # ── Stat Cards Row ────────────────────────────────────────────────────
        cards_frame = ctk.CTkFrame(self, fg_color="transparent")
        cards_frame.pack(fill="x", padx=20, pady=(4, 0))
        for i in range(6):
            cards_frame.columnconfigure(i, weight=1, uniform="card")

        self._cards = {}
        card_defs = [
            ("total_logs",    "[LOG]",  "Total Logs",       "0", ACCENT_BLUE),
            ("unique_ips",    "[IP]",   "Unique IPs",        "0", ACCENT_CYAN),
            ("failed_logins", "[LOCK]", "Failed Logins",     "0", ACCENT_ORANGE),
            ("suspicious_ips","[WARN]", "Suspicious IPs",    "0", ACCENT_RED),
            ("threat_count",  "[TGT]",  "Threat Events",     "0", ACCENT_PURPLE),
            ("risk_score",    "[SCORE]","Risk Score",         "0", ACCENT_GREEN),
        ]
        for col, (key, icon, label, val, color) in enumerate(card_defs):
            card = StatCard(cards_frame, icon=icon, label=label, value=val, accent=color)
            card.grid(row=0, column=col, padx=5, pady=6, sticky="nsew")
            self._cards[key] = card

        # ── Middle Section ────────────────────────────────────────────────────
        mid = ctk.CTkFrame(self, fg_color="transparent")
        mid.pack(fill="both", expand=True, padx=20, pady=6)
        mid.columnconfigure(0, weight=3)
        mid.columnconfigure(1, weight=2)
        mid.rowconfigure(0, weight=1)

        # Threat Level Panel (left)
        threat_panel = ctk.CTkFrame(mid, fg_color=BG_SECONDARY,
                                    corner_radius=CORNER_RADIUS,
                                    border_width=1, border_color=BORDER_COLOR)
        threat_panel.grid(row=0, column=0, padx=(0, 6), pady=0, sticky="nsew")

        ctk.CTkFrame(threat_panel, height=3,
                     fg_color=ACCENT_RED, corner_radius=2).pack(fill="x")
        ctk.CTkLabel(threat_panel, text=">>  Threat Level Indicator",
                     font=FONT_SUBHEAD, text_color=ACCENT_CYAN).pack(
            anchor="w", padx=14, pady=(10, 0))

        gauge_row = ctk.CTkFrame(threat_panel, fg_color="transparent")
        gauge_row.pack(fill="both", expand=True, padx=14, pady=8)
        gauge_row.columnconfigure(0, weight=1)
        gauge_row.columnconfigure(1, weight=2)

        # Gauge image placeholder
        self._gauge_canvas = ctk.CTkLabel(gauge_row, text="[ Gauge ]",
                                           fg_color="transparent",
                                           text_color=TEXT_SECONDARY)
        self._gauge_canvas.grid(row=0, column=0, padx=(0, 10), sticky="nsew")

        # Severity breakdown
        sev_frame = ctk.CTkFrame(gauge_row, fg_color="transparent")
        sev_frame.grid(row=0, column=1, sticky="nsew")
        ctk.CTkLabel(sev_frame, text="Severity Breakdown",
                     font=(FONT_FAMILY, 10, "bold"), text_color=TEXT_SECONDARY).pack(anchor="w")

        self._sev_labels = {}
        for sev, color in SEVERITY_COLORS.items():
            row = ctk.CTkFrame(sev_frame, fg_color="transparent")
            row.pack(fill="x", pady=3)
            ctk.CTkFrame(row, width=10, height=10, fg_color=color,
                         corner_radius=2).pack(side="left", padx=(0, 6))
            ctk.CTkLabel(row, text=sev, font=FONT_SMALL,
                         text_color=TEXT_PRIMARY, width=70, anchor="w").pack(side="left")
            val_lbl = ctk.CTkLabel(row, text="0", font=(FONT_FAMILY, 10, "bold"),
                                   text_color=color)
            val_lbl.pack(side="right")
            self._sev_labels[sev] = val_lbl

        # Recent Activity Panel (right)
        activity_panel = ctk.CTkFrame(mid, fg_color=BG_SECONDARY,
                                      corner_radius=CORNER_RADIUS,
                                      border_width=1, border_color=BORDER_COLOR)
        activity_panel.grid(row=0, column=1, padx=(6, 0), pady=0, sticky="nsew")

        ctk.CTkFrame(activity_panel, height=3,
                     fg_color=ACCENT_GREEN, corner_radius=2).pack(fill="x")
        ctk.CTkLabel(activity_panel, text="[CLOCK]  Recent Activity",
                     font=FONT_SUBHEAD, text_color=ACCENT_CYAN).pack(
            anchor="w", padx=14, pady=(10, 0))

        self._activity_frame = ctk.CTkScrollableFrame(
            activity_panel, fg_color="transparent", height=220)
        self._activity_frame.pack(fill="both", expand=True, padx=8, pady=(4, 8))

        # ── Notification Center ───────────────────────────────────────────────
        notif_panel = ctk.CTkFrame(self, fg_color=BG_SECONDARY,
                                   corner_radius=CORNER_RADIUS,
                                   border_width=1, border_color=BORDER_COLOR)
        notif_panel.pack(fill="x", padx=20, pady=(0, 12))
        ctk.CTkFrame(notif_panel, height=3,
                     fg_color=ACCENT_PURPLE, corner_radius=2).pack(fill="x")

        notif_head = ctk.CTkFrame(notif_panel, fg_color="transparent")
        notif_head.pack(fill="x", padx=14, pady=(8, 0))
        ctk.CTkLabel(notif_head, text="[BELL]  Notification Center",
                     font=FONT_SUBHEAD, text_color=ACCENT_CYAN).pack(side="left")
        ctk.CTkButton(notif_head, text="Clear", width=60, height=24,
                      fg_color=BG_TERTIARY, hover_color=BORDER_COLOR,
                      text_color=TEXT_SECONDARY, font=FONT_SMALL,
                      command=self._clear_notifications).pack(side="right")

        self._notif_frame = ctk.CTkScrollableFrame(
            notif_panel, fg_color="transparent", height=80)
        self._notif_frame.pack(fill="x", padx=8, pady=(4, 8))

    # ── Clock ─────────────────────────────────────────────────────────────────
    def _update_clock(self):
        ts = datetime.now().strftime("%Y-%m-%d  %H:%M:%S")
        self._clock_lbl.configure(text=ts)
        self.after(1000, self._update_clock)

    # ── Public Refresh ─────────────────────────────────────────────────────────
    def refresh(self):
        """Pull latest stats from the database (safe to call from any thread)."""
        total_logs    = db.get_total_logs()
        unique_ips    = db.get_unique_ips()
        failed_logins = db.get_failed_logins()
        suspicious_ips = db.get_suspicious_ip_count()
        threat_count  = db.get_threat_count()
        risk_score    = db.get_overall_risk_score()
        sev_dist      = {d["severity"]: d["count"] for d in db.get_severity_distribution()}
        threats       = db.get_threats(limit=100)

        gauge_bytes = None
        try:
            gauge_bytes = chart_score_gauge(risk_score)
        except Exception:
            pass

        def _update():
            self._cards["total_logs"].update_value(f"{total_logs:,}")
            self._cards["unique_ips"].update_value(f"{unique_ips:,}")
            self._cards["failed_logins"].update_value(f"{failed_logins:,}")
            self._cards["suspicious_ips"].update_value(f"{suspicious_ips:,}")
            self._cards["threat_count"].update_value(f"{threat_count:,}")
            self._cards["risk_score"].update_value(f"{risk_score}/100")

            for sev, lbl in self._sev_labels.items():
                lbl.configure(text=str(sev_dist.get(sev, 0)))

            if gauge_bytes:
                try:
                    img = Image.open(io.BytesIO(gauge_bytes)).resize((220, 160), Image.LANCZOS)
                    self._gauge_img = ctk.CTkImage(
                        light_image=img, dark_image=img, size=(220, 160))
                    self._gauge_canvas.configure(image=self._gauge_img, text="")
                except Exception:
                    pass

            self._populate_activity(threats[:20])

        self.after(0, _update)

    def _populate_activity(self, threats):
        for w in self._activity_frame.winfo_children():
            w.destroy()
        for t in threats:
            color = SEVERITY_COLORS.get(t.get("severity", "Low"), ACCENT_BLUE)
            row = ctk.CTkFrame(self._activity_frame, fg_color="transparent")
            row.pack(fill="x", pady=1)
            ctk.CTkFrame(row, width=4, height=18, fg_color=color,
                         corner_radius=2).pack(side="left", padx=(0, 8))
            ip   = (t.get("ip_address") or "?")[:16]
            atyp = (t.get("attack_type") or "")[:20]
            sc   = t.get("threat_score", 0)
            ctk.CTkLabel(
                row,
                text=f"{ip:<16}  {atyp:<20}  Score: {sc}",
                font=FONT_MONO,
                text_color=TEXT_PRIMARY,
                anchor="w",
            ).pack(side="left")

    def add_notification(self, message: str, level: str = "info"):
        color = {"critical": ACCENT_RED, "warning": ACCENT_ORANGE,
                 "info": ACCENT_BLUE, "success": ACCENT_GREEN}.get(level, ACCENT_BLUE)
        ts = datetime.now().strftime("%H:%M:%S")
        row = ctk.CTkFrame(self._notif_frame, fg_color="transparent")
        row.pack(fill="x", pady=1)
        ctk.CTkLabel(row, text=f"[{ts}]", font=FONT_MONO,
                     text_color=TEXT_MUTED, width=70).pack(side="left")
        ctk.CTkLabel(row, text=message, font=FONT_SMALL,
                     text_color=color, anchor="w").pack(side="left")

    def _clear_notifications(self):
        for w in self._notif_frame.winfo_children():
            w.destroy()
