"""
Reusable custom widgets for the Cyber Security Dashboard.
"""
from __future__ import annotations
import customtkinter as ctk
import tkinter as tk
from ui.theme import *


class StatCard(ctk.CTkFrame):
    """A dashboard metric card with icon, value, label, and optional trend."""

    def __init__(self, master, icon: str, label: str, value: str,
                 accent: str = ACCENT_BLUE, **kwargs):
        super().__init__(
            master,
            fg_color=BG_SECONDARY,
            corner_radius=CORNER_RADIUS,
            border_width=1,
            border_color=BORDER_COLOR,
            **kwargs,
        )
        self.accent = accent

        # Top accent bar
        self._bar = ctk.CTkFrame(self, height=3, fg_color=accent, corner_radius=2)
        self._bar.pack(fill="x", padx=0, pady=(0, 0))

        # Body
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=14, pady=12)

        # Icon + label row
        top = ctk.CTkFrame(body, fg_color="transparent")
        top.pack(fill="x")
        ctk.CTkLabel(top, text=icon, font=(FONT_FAMILY, 20), text_color=accent).pack(side="left")
        ctk.CTkLabel(
            top, text=label, font=FONT_SMALL, text_color=TEXT_SECONDARY
        ).pack(side="left", padx=(8, 0))

        # Value
        self._value_lbl = ctk.CTkLabel(
            body, text=value, font=(FONT_FAMILY, 26, "bold"), text_color=TEXT_PRIMARY
        )
        self._value_lbl.pack(anchor="w", pady=(4, 0))

    def update_value(self, value: str):
        self._value_lbl.configure(text=value)


class SectionHeader(ctk.CTkFrame):
    """Bold section header with a coloured underline."""

    def __init__(self, master, title: str, icon: str = "", **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        ctk.CTkLabel(
            self,
            text=f"{icon}  {title}" if icon else title,
            font=FONT_HEADING,
            text_color=ACCENT_CYAN,
        ).pack(side="left")
        ctk.CTkFrame(self, height=2, fg_color=ACCENT_BLUE, corner_radius=1).pack(
            fill="x", pady=(4, 0), side="bottom"
        )


class CyberButton(ctk.CTkButton):
    """Styled button with cyber theme defaults."""

    def __init__(self, master, text: str, command=None,
                 color: str = ACCENT_BLUE, **kwargs):
        super().__init__(
            master,
            text=text,
            command=command,
            fg_color=color,
            hover_color=ACCENT_CYAN,
            text_color=TEXT_PRIMARY,
            font=FONT_BODY,
            corner_radius=8,
            height=36,
            **kwargs,
        )


class NavButton(ctk.CTkButton):
    """Sidebar navigation button."""

    def __init__(self, master, text: str, icon: str = "", command=None,
                 active: bool = False, **kwargs):
        self._active = active
        super().__init__(
            master,
            text=f"  {icon}  {text}" if icon else f"  {text}",
            command=command,
            fg_color=ACCENT_BLUE if active else "transparent",
            hover_color=BG_TERTIARY,
            text_color=TEXT_PRIMARY if active else TEXT_SECONDARY,
            font=FONT_BODY,
            anchor="w",
            corner_radius=8,
            height=40,
            **kwargs,
        )

    def set_active(self, active: bool):
        self._active = active
        self.configure(
            fg_color=ACCENT_BLUE if active else "transparent",
            text_color=TEXT_PRIMARY if active else TEXT_SECONDARY,
        )


class ThreatBadge(ctk.CTkLabel):
    """Coloured severity badge."""

    def __init__(self, master, severity: str, **kwargs):
        color = SEVERITY_COLORS.get(severity, ACCENT_BLUE)
        super().__init__(
            master,
            text=f"  {severity}  ",
            font=(FONT_FAMILY, 9, "bold"),
            fg_color=color,
            text_color="#ffffff",
            corner_radius=4,
            **kwargs,
        )


class ScrollableTable(ctk.CTkScrollableFrame):
    """Generic scrollable data table with column headers."""

    HEADER_BG  = "#1c2128"
    ROW_BG_ODD = "#161b22"
    ROW_BG_EVEN= "#0d1117"

    def __init__(self, master, columns: list[str], col_widths: list[int] = None, **kwargs):
        super().__init__(master, fg_color=BG_PRIMARY, **kwargs)
        self.columns   = columns
        self.col_widths = col_widths or [150] * len(columns)
        self._build_header()

    def _build_header(self):
        hdr = ctk.CTkFrame(self, fg_color=self.HEADER_BG, corner_radius=0)
        hdr.pack(fill="x", padx=0, pady=(0, 1))
        for i, (col, w) in enumerate(zip(self.columns, self.col_widths)):
            ctk.CTkLabel(
                hdr, text=col, width=w, font=(FONT_FAMILY, 9, "bold"),
                text_color=ACCENT_CYAN, anchor="w"
            ).grid(row=0, column=i, padx=(8 if i == 0 else 4, 4), pady=5, sticky="w")

    def populate(self, rows: list):
        # Clear all children except the sticky header (first CTkFrame child)
        children = list(self.winfo_children())
        header = children[0] if children else None
        for widget in children:
            if widget is not header:
                widget.destroy()

        for row_idx, row in enumerate(rows):
            bg = self.ROW_BG_ODD if row_idx % 2 == 0 else self.ROW_BG_EVEN
            frame = ctk.CTkFrame(self, fg_color=bg, corner_radius=0)
            frame.pack(fill="x", padx=0, pady=0)
            for col_idx, (cell, w) in enumerate(zip(row, self.col_widths)):
                text = str(cell)
                text_color = TEXT_PRIMARY
                # Colour severity column if it looks like a severity value
                if text in SEVERITY_COLORS:
                    text_color = SEVERITY_COLORS[text]
                ctk.CTkLabel(
                    frame, text=text, width=w, font=FONT_SMALL,
                    text_color=text_color, anchor="w", wraplength=w - 8,
                ).grid(row=0, column=col_idx, padx=(8 if col_idx == 0 else 4, 4),
                       pady=4, sticky="w")


class GlowLabel(ctk.CTkLabel):
    """Large glowing metric label."""

    def __init__(self, master, text: str, color: str = ACCENT_CYAN, size: int = 36, **kwargs):
        super().__init__(
            master,
            text=text,
            font=(FONT_FAMILY, size, "bold"),
            text_color=color,
            **kwargs,
        )


class AlertPopup(ctk.CTkToplevel):
    """Threat alert popup."""

    def __init__(self, master, title: str, message: str, severity: str = "High"):
        super().__init__(master)
        self.title("Threat Alert")
        self.geometry("420x210")
        self.configure(fg_color=BG_SECONDARY)
        self.resizable(False, False)
        self.grab_set()

        color = SEVERITY_COLORS.get(severity, ACCENT_ORANGE)

        ctk.CTkFrame(self, height=4, fg_color=color, corner_radius=0).pack(fill="x")

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=20, pady=15)

        ctk.CTkLabel(body, text=f"[!]  {title}",
                     font=(FONT_FAMILY, 13, "bold"),
                     text_color=color).pack(anchor="w")
        ctk.CTkLabel(body, text=message, font=FONT_BODY,
                     text_color=TEXT_PRIMARY,
                     wraplength=380, justify="left").pack(anchor="w", pady=(8, 0))
        ctk.CTkButton(body, text="Dismiss", command=self.destroy,
                      fg_color=color, hover_color=ACCENT_BLUE,
                      height=32, corner_radius=8).pack(pady=(12, 0))
