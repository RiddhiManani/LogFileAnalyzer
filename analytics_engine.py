"""
Analytics Engine — Generates Matplotlib charts for the dashboard and reports.
"""
from __future__ import annotations
import io
import os
import matplotlib
# Force non-interactive Agg backend BEFORE any other matplotlib import
os.environ.setdefault("MPLBACKEND", "Agg")
matplotlib.use("Agg")
matplotlib.interactive(False)
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np
from matplotlib.figure import Figure
import threading

# Thread lock — matplotlib figure API is not thread-safe
_mpl_lock = threading.Lock()


# ── Colour Palette (cyber dark theme) ────────────────────────────────────────
BG_COLOR     = "#0d1117"
CARD_COLOR   = "#161b22"
ACCENT_BLUE  = "#1f6feb"
ACCENT_CYAN  = "#00d9ff"
ACCENT_RED   = "#f85149"
ACCENT_GREEN = "#3fb950"
ACCENT_ORANGE= "#d29922"
ACCENT_PURPLE= "#a371f7"
TEXT_COLOR   = "#e6edf3"
GRID_COLOR   = "#21262d"

SEVERITY_COLORS = {
    "Critical": "#f85149",
    "High":     "#d29922",
    "Medium":   "#1f6feb",
    "Low":      "#3fb950",
}

PALETTE = [ACCENT_BLUE, ACCENT_CYAN, ACCENT_RED, ACCENT_ORANGE, ACCENT_GREEN,
           ACCENT_PURPLE, "#ff7b00", "#00b4d8", "#e040fb"]


def _apply_dark_theme(fig: Figure, ax=None):
    fig.patch.set_facecolor(BG_COLOR)
    axes = [ax] if ax else fig.get_axes()
    for a in axes:
        a.set_facecolor(CARD_COLOR)
        a.tick_params(colors=TEXT_COLOR, labelsize=8)
        a.xaxis.label.set_color(TEXT_COLOR)
        a.yaxis.label.set_color(TEXT_COLOR)
        if a.get_title():
            a.title.set_color(TEXT_COLOR)
        for spine in a.spines.values():
            spine.set_edgecolor(GRID_COLOR)
        a.grid(True, color=GRID_COLOR, linewidth=0.5, linestyle="--", alpha=0.7)


def _fig_to_bytes(fig: Figure) -> bytes:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight", dpi=100,
                facecolor=BG_COLOR, edgecolor="none")
    buf.seek(0)
    data = buf.read()
    buf.close()
    return data


# ── Individual Chart Generators ───────────────────────────────────────────────

def chart_top_attacking_ips(data: list[dict], max_items: int = 8) -> bytes:
    """Horizontal bar — top attacking IPs by attack count."""
    if not data:
        return _empty_chart("No Data — Top Attacking IPs")
    data = data[:max_items]
    ips    = [d["ip_address"] for d in data]
    counts = [d["attack_count"] for d in data]

    fig, ax = plt.subplots(figsize=(6, 3.5))
    colors  = [SEVERITY_COLORS.get(d.get("severity", "Low"), ACCENT_BLUE) for d in data]
    bars = ax.barh(ips, counts, color=colors, height=0.6, edgecolor="none")

    for bar, val in zip(bars, counts):
        ax.text(bar.get_width() + 0.1, bar.get_y() + bar.get_height() / 2,
                str(val), va="center", ha="left", color=TEXT_COLOR, fontsize=8)

    ax.set_xlabel("Attack Count", color=TEXT_COLOR)
    ax.set_title("Top Attacking IPs", color=ACCENT_CYAN, fontsize=11, fontweight="bold")
    ax.invert_yaxis()
    _apply_dark_theme(fig, ax)
    plt.tight_layout(pad=0.5)
    data_bytes = _fig_to_bytes(fig)
    plt.close(fig)
    return data_bytes


def chart_login_failures_timeline(threats: list[dict]) -> bytes:
    """Line chart — login failures over time."""
    from collections import defaultdict
    by_hour: dict[str, int] = defaultdict(int)

    for t in threats:
        if t.get("attack_type") in ("Brute Force",):
            ts = t.get("first_seen", "")
            if len(ts) >= 13:
                by_hour[ts[:13]] += t.get("event_count", 1)

    if not by_hour:
        return _empty_chart("No Data — Login Failures Timeline")

    sorted_hours = sorted(by_hour.keys())
    counts = [by_hour[h] for h in sorted_hours]
    labels = [h[11:] for h in sorted_hours]  # HH portion

    fig, ax = plt.subplots(figsize=(6, 3.5))
    ax.plot(labels, counts, color=ACCENT_RED, linewidth=2, marker="o",
            markersize=5, markerfacecolor=ACCENT_ORANGE)
    ax.fill_between(range(len(labels)), counts, alpha=0.15, color=ACCENT_RED)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=45, ha="right", fontsize=7)
    ax.set_ylabel("Failed Logins", color=TEXT_COLOR)
    ax.set_title("Login Failures Timeline", color=ACCENT_CYAN, fontsize=11, fontweight="bold")
    _apply_dark_theme(fig, ax)
    plt.tight_layout(pad=0.5)
    data_bytes = _fig_to_bytes(fig)
    plt.close(fig)
    return data_bytes


def chart_requests_per_hour(records: list[dict]) -> bytes:
    """Bar chart — HTTP requests bucketed by hour."""
    from collections import defaultdict
    by_hour: dict[str, int] = defaultdict(int)

    for r in records:
        ts = r.get("timestamp", "")
        if len(ts) >= 13:
            by_hour[ts[:13]] += 1

    if not by_hour:
        return _empty_chart("No Data — Requests Per Hour")

    sorted_hours = sorted(by_hour.keys())
    counts = [by_hour[h] for h in sorted_hours]
    labels = [h[8:13] for h in sorted_hours]  # DD HH

    fig, ax = plt.subplots(figsize=(6, 3.5))
    x = range(len(labels))
    ax.bar(x, counts, color=ACCENT_BLUE, edgecolor="none", width=0.7)
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, rotation=45, ha="right", fontsize=7)
    ax.set_ylabel("Request Count", color=TEXT_COLOR)
    ax.set_title("Requests Per Hour", color=ACCENT_CYAN, fontsize=11, fontweight="bold")
    _apply_dark_theme(fig, ax)
    plt.tight_layout(pad=0.5)
    data_bytes = _fig_to_bytes(fig)
    plt.close(fig)
    return data_bytes


def chart_attack_type_distribution(data: list[dict]) -> bytes:
    """Donut chart — distribution of attack types."""
    if not data:
        return _empty_chart("No Data — Attack Types")

    labels = [d["attack_type"] for d in data]
    sizes  = [d["count"] for d in data]

    fig, ax = plt.subplots(figsize=(5.5, 4))
    wedges, texts, autotexts = ax.pie(
        sizes,
        labels=None,
        autopct="%1.0f%%",
        startangle=90,
        colors=PALETTE[:len(labels)],
        pctdistance=0.75,
        wedgeprops={"width": 0.55, "edgecolor": BG_COLOR, "linewidth": 2},
    )
    for t in autotexts:
        t.set_color(TEXT_COLOR)
        t.set_fontsize(8)

    legend = ax.legend(
        wedges, labels,
        loc="lower center",
        bbox_to_anchor=(0.5, -0.18),
        ncol=2,
        fontsize=7,
        framealpha=0,
        labelcolor=TEXT_COLOR,
    )
    ax.set_title("Attack Type Distribution", color=ACCENT_CYAN, fontsize=11, fontweight="bold")
    _apply_dark_theme(fig, ax)
    plt.tight_layout(pad=0.3)
    data_bytes = _fig_to_bytes(fig)
    plt.close(fig)
    return data_bytes


def chart_severity_distribution(data: list[dict]) -> bytes:
    """Bar chart — severity level distribution."""
    order = ["Critical", "High", "Medium", "Low"]
    counts_map = {d["severity"]: d["count"] for d in data}
    counts = [counts_map.get(s, 0) for s in order]
    colors = [SEVERITY_COLORS[s] for s in order]

    fig, ax = plt.subplots(figsize=(5.5, 3.5))
    bars = ax.bar(order, counts, color=colors, edgecolor="none", width=0.55)
    for bar, val in zip(bars, counts):
        if val:
            ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.3,
                    str(val), ha="center", va="bottom", color=TEXT_COLOR, fontsize=9)
    ax.set_ylabel("Count", color=TEXT_COLOR)
    ax.set_title("Threat Severity Distribution", color=ACCENT_CYAN, fontsize=11, fontweight="bold")
    _apply_dark_theme(fig, ax)
    plt.tight_layout(pad=0.5)
    data_bytes = _fig_to_bytes(fig)
    plt.close(fig)
    return data_bytes


def chart_threat_heatmap(threats: list[dict]) -> bytes:
    """Heatmap of threat scores by IP and attack type."""
    if not threats:
        return _empty_chart("No Data — Threat Heatmap")

    from collections import defaultdict
    ips   = list({t["ip_address"] for t in threats})[:10]
    types = list({t["attack_type"] for t in threats})[:8]

    matrix = np.zeros((len(ips), len(types)))
    score_map: dict[tuple, float] = defaultdict(float)
    for t in threats:
        ip = t["ip_address"]
        at = t["attack_type"]
        if ip in ips and at in types:
            score_map[(ip, at)] = max(score_map[(ip, at)], t.get("threat_score", 0))
    for i, ip in enumerate(ips):
        for j, at in enumerate(types):
            matrix[i][j] = score_map[(ip, at)]

    fig, ax = plt.subplots(figsize=(7, 4))
    im = ax.imshow(matrix, cmap="YlOrRd", aspect="auto", vmin=0, vmax=100)
    ax.set_xticks(range(len(types)))
    ax.set_xticklabels([t[:15] for t in types], rotation=30, ha="right",
                        fontsize=7, color=TEXT_COLOR)
    ax.set_yticks(range(len(ips)))
    ax.set_yticklabels(ips, fontsize=7, color=TEXT_COLOR)
    plt.colorbar(im, ax=ax, label="Threat Score").ax.yaxis.label.set_color(TEXT_COLOR)
    ax.set_title("Attack Heatmap", color=ACCENT_CYAN, fontsize=11, fontweight="bold")
    _apply_dark_theme(fig, ax)
    ax.grid(False)
    plt.tight_layout(pad=0.5)
    data_bytes = _fig_to_bytes(fig)
    plt.close(fig)
    return data_bytes


def chart_score_gauge(score: float) -> bytes:
    """Half-donut gauge showing the overall risk score."""
    fig, ax = plt.subplots(figsize=(4, 2.8), subplot_kw={"aspect": "equal"})
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(BG_COLOR)

    # Background arc
    theta = np.linspace(np.pi, 0, 200)
    r_outer, r_inner = 1.0, 0.6
    ax.fill_between(np.cos(theta), r_inner * np.sin(theta), r_outer * np.sin(theta),
                    color=GRID_COLOR, zorder=1)

    # Coloured arc proportional to score
    fraction = score / 100.0
    theta_fill = np.linspace(np.pi, np.pi - fraction * np.pi, 200)
    color = (ACCENT_RED if score >= 75 else
             ACCENT_ORANGE if score >= 50 else
             ACCENT_BLUE if score >= 25 else
             ACCENT_GREEN)
    ax.fill_between(np.cos(theta_fill),
                    r_inner * np.sin(theta_fill),
                    r_outer * np.sin(theta_fill),
                    color=color, zorder=2)

    # Labels
    severity = ("CRITICAL" if score >= 75 else
                "HIGH"     if score >= 50 else
                "MEDIUM"   if score >= 25 else
                "LOW")
    ax.text(0, 0.25, f"{score:.0f}", ha="center", va="center",
            fontsize=26, fontweight="bold", color=color, zorder=3)
    ax.text(0, 0.0, severity, ha="center", va="center",
            fontsize=10, fontweight="bold", color=color, zorder=3)
    ax.text(-1.0, -0.1, "0", ha="center", color=TEXT_COLOR, fontsize=8)
    ax.text(1.0,  -0.1, "100", ha="center", color=TEXT_COLOR, fontsize=8)
    ax.set_xlim(-1.2, 1.2)
    ax.set_ylim(-0.2, 1.1)
    ax.axis("off")
    plt.tight_layout(pad=0.2)
    data_bytes = _fig_to_bytes(fig)
    plt.close(fig)
    return data_bytes


def _empty_chart(title: str) -> bytes:
    fig, ax = plt.subplots(figsize=(5, 3))
    ax.text(0.5, 0.5, title, ha="center", va="center", color=TEXT_COLOR,
            fontsize=10, transform=ax.transAxes)
    ax.axis("off")
    _apply_dark_theme(fig, ax)
    data_bytes = _fig_to_bytes(fig)
    plt.close(fig)
    return data_bytes


def generate_all_charts(records: list[dict], threats: list[dict],
                         top_ips: list[dict], attack_dist: list[dict],
                         severity_dist: list[dict]) -> dict[str, bytes]:
    return {
        "top_ips":          chart_top_attacking_ips(top_ips),
        "login_timeline":   chart_login_failures_timeline(threats),
        "requests_per_hour": chart_requests_per_hour(records),
        "attack_dist":      chart_attack_type_distribution(attack_dist),
        "severity_dist":    chart_severity_distribution(severity_dist),
        "heatmap":          chart_threat_heatmap(threats),
    }
