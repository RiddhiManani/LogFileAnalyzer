"""
Centralised theme / style constants for the Cyber Security Dashboard UI.
"""

# ── Colours ───────────────────────────────────────────────────────────────────
BG_PRIMARY    = "#0d1117"   # Main window background
BG_SECONDARY  = "#161b22"   # Cards / sidebar
BG_TERTIARY   = "#21262d"   # Input fields, table rows
BORDER_COLOR  = "#30363d"   # Card borders

ACCENT_BLUE   = "#1f6feb"
ACCENT_CYAN   = "#00d9ff"
ACCENT_RED    = "#f85149"
ACCENT_GREEN  = "#3fb950"
ACCENT_ORANGE = "#d29922"
ACCENT_PURPLE = "#a371f7"

TEXT_PRIMARY   = "#e6edf3"
TEXT_SECONDARY = "#8b949e"
TEXT_MUTED     = "#484f58"

SEVERITY_COLORS = {
    "Critical": "#f85149",
    "High":     "#d29922",
    "Medium":   "#1f6feb",
    "Low":      "#3fb950",
}

# ── Fonts ─────────────────────────────────────────────────────────────────────
FONT_FAMILY  = "Segoe UI"
FONT_TITLE   = (FONT_FAMILY, 22, "bold")
FONT_HEADING = (FONT_FAMILY, 14, "bold")
FONT_SUBHEAD = (FONT_FAMILY, 11, "bold")
FONT_BODY    = (FONT_FAMILY, 10)
FONT_SMALL   = (FONT_FAMILY, 9)
FONT_MONO    = ("Consolas", 9)

# ── Card corner radius ────────────────────────────────────────────────────────
CORNER_RADIUS = 10

# ── Sidebar width ─────────────────────────────────────────────────────────────
SIDEBAR_WIDTH = 220
