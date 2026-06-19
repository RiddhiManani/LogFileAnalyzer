"""
Main Application Window — Sidebar navigation + tab content area.
"""
from __future__ import annotations
import threading
import tkinter as tk
import customtkinter as ctk

from ui.theme import *
from ui.widgets import NavButton, AlertPopup
from ui.dashboard        import DashboardTab
from ui.log_analysis     import LogAnalysisTab
from ui.threat_detection import ThreatDetectionTab
from ui.visual_analytics import VisualAnalyticsTab
from ui.reports_tab      import ReportsTab
from ui.settings_tab     import SettingsTab
import database.db_manager as db


NAV_ITEMS = [
    ("Dashboard",        "[>]", "dashboard"),
    ("Log Analysis",     "[F]", "log_analysis"),
    ("Threat Detection", "[!]", "threat_detection"),
    ("Visual Analytics", "[*]", "visual_analytics"),
    ("Reports",          "[R]", "reports"),
    ("Settings",         "[S]", "settings"),
]


class CyberApp(ctk.CTk):

    def __init__(self):
        super().__init__()
        self.title("CyberLog  |  Log File Analyzer  -  Intrusion Detection System")
        self.geometry("1280x780")
        self.minsize(1100, 680)
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        self.configure(fg_color=BG_PRIMARY)

        self._current_tab = "dashboard"
        self._nav_buttons: dict[str, NavButton] = {}
        self._tabs: dict[str, ctk.CTkFrame] = {}

        self._build_layout()
        self._build_sidebar()
        self._build_tabs()
        self._navigate("dashboard")
        self._start_auto_refresh()

    # ── Layout ─────────────────────────────────────────────────────────────────
    def _build_layout(self):
        self.grid_columnconfigure(0, weight=0, minsize=SIDEBAR_WIDTH)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._sidebar = ctk.CTkFrame(
            self, width=SIDEBAR_WIDTH, fg_color=BG_SECONDARY, corner_radius=0)
        self._sidebar.grid(row=0, column=0, sticky="nsew")
        self._sidebar.grid_propagate(False)

        self._content = ctk.CTkFrame(self, fg_color=BG_PRIMARY, corner_radius=0)
        self._content.grid(row=0, column=1, sticky="nsew")
        self._content.grid_rowconfigure(0, weight=1)
        self._content.grid_columnconfigure(0, weight=1)

    def _build_sidebar(self):
        brand = ctk.CTkFrame(self._sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=12, pady=(20, 8))

        ctk.CTkLabel(brand, text="[SHIELD]",
                     font=(FONT_FAMILY, 20, "bold"),
                     text_color=ACCENT_CYAN).pack()
        ctk.CTkLabel(brand, text="CyberLog",
                     font=(FONT_FAMILY, 16, "bold"),
                     text_color=ACCENT_CYAN).pack()
        ctk.CTkLabel(brand, text="Intrusion Detection",
                     font=(FONT_FAMILY, 9),
                     text_color=TEXT_SECONDARY).pack()

        ctk.CTkFrame(self._sidebar, height=1,
                     fg_color=BORDER_COLOR).pack(fill="x", padx=12, pady=10)

        nav_frame = ctk.CTkFrame(self._sidebar, fg_color="transparent")
        nav_frame.pack(fill="x", padx=8)

        for label, icon, key in NAV_ITEMS:
            btn = NavButton(
                nav_frame, text=label, icon=icon,
                command=lambda k=key: self._navigate(k),
            )
            btn.pack(fill="x", pady=2)
            self._nav_buttons[key] = btn

        self._sidebar.pack_propagate(False)
        bottom = ctk.CTkFrame(self._sidebar, fg_color="transparent")
        bottom.pack(side="bottom", fill="x", padx=12, pady=16)

        ctk.CTkFrame(bottom, height=1,
                     fg_color=BORDER_COLOR).pack(fill="x", pady=(0, 10))

        self._db_status = ctk.CTkLabel(
            bottom, text="* DB Connected",
            font=(FONT_FAMILY, 9, "bold"), text_color=ACCENT_GREEN)
        self._db_status.pack(anchor="w")

        self._live_frame = ctk.CTkFrame(bottom, fg_color="transparent")
        self._live_frame.pack(anchor="w", pady=(4, 0))
        self._live_dot = ctk.CTkLabel(
            self._live_frame, text="*",
            font=(FONT_FAMILY, 12, "bold"), text_color=ACCENT_GREEN)
        self._live_dot.pack(side="left")
        ctk.CTkLabel(self._live_frame, text=" LIVE",
                     font=(FONT_FAMILY, 9, "bold"),
                     text_color=TEXT_SECONDARY).pack(side="left")

        self._pulse_live()

    def _build_tabs(self):
        self._tabs["dashboard"]        = DashboardTab(self._content)
        self._tabs["log_analysis"]     = LogAnalysisTab(
            self._content, on_analysis_complete=self._on_analysis_done)
        self._tabs["threat_detection"] = ThreatDetectionTab(self._content)
        self._tabs["visual_analytics"] = VisualAnalyticsTab(self._content)
        self._tabs["reports"]          = ReportsTab(self._content)
        self._tabs["settings"]         = SettingsTab(self._content)

        for tab in self._tabs.values():
            tab.grid(row=0, column=0, sticky="nsew")

    # ── Navigation ─────────────────────────────────────────────────────────────
    def _navigate(self, key: str):
        if key not in self._tabs:
            return
        self._current_tab = key
        self._tabs[key].tkraise()

        for k, btn in self._nav_buttons.items():
            btn.set_active(k == key)

        refresh_map = {
            "dashboard":        lambda: self._tabs["dashboard"].refresh(),
            "threat_detection": lambda: self._tabs["threat_detection"].refresh(),
            "reports":          lambda: self._tabs["reports"].refresh(),
            "visual_analytics": lambda: self._tabs["visual_analytics"].refresh(),
        }
        if key in refresh_map:
            threading.Thread(target=refresh_map[key], daemon=True).start()

    # ── Auto Refresh ───────────────────────────────────────────────────────────
    def _start_auto_refresh(self):
        self._auto_refresh()

    def _auto_refresh(self):
        settings = self._tabs.get("settings")
        if settings and settings.auto_refresh:
            if self._current_tab == "dashboard":
                threading.Thread(
                    target=self._tabs["dashboard"].refresh, daemon=True).start()
        self.after(30_000, self._auto_refresh)

    # ── Analysis Complete Callback ─────────────────────────────────────────────
    def _on_analysis_done(self):
        threading.Thread(
            target=self._tabs["dashboard"].refresh, daemon=True).start()
        self._tabs["dashboard"].add_notification(
            "Analysis complete - threats stored in database.", level="success")

        settings = self._tabs.get("settings")
        if settings and settings.show_alerts:
            threats = db.get_threats(severity="Critical", limit=1)
            if threats:
                t = threats[0]
                self.after(500, lambda: AlertPopup(
                    self,
                    title=f"Critical Threat: {t.get('attack_type')}",
                    message=(f"IP: {t.get('ip_address')}\n"
                             f"Score: {t.get('threat_score')}/100\n"
                             f"{t.get('details', '')}"),
                    severity="Critical",
                ))

    # ── Live Pulse Animation ───────────────────────────────────────────────────
    def _pulse_live(self):
        current = self._live_dot.cget("text_color")
        next_color = TEXT_MUTED if current == ACCENT_GREEN else ACCENT_GREEN
        self._live_dot.configure(text_color=next_color)
        self.after(800, self._pulse_live)
