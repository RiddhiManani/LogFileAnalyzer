"""
Log Parser — Parses Apache, Nginx, and SSH log files into structured records.
"""
from __future__ import annotations
import re
from datetime import datetime
from typing import Optional


# ── Regex Patterns ────────────────────────────────────────────────────────────

# Apache / Nginx combined log format
APACHE_NGINX_PATTERN = re.compile(
    r'(?P<ip>\S+)\s+'           # IP address
    r'\S+\s+\S+\s+'             # ident / authuser
    r'\[(?P<time>[^\]]+)\]\s+'  # timestamp
    r'"(?P<request>[^"]*?)"\s+' # request line
    r'(?P<status>\d{3})\s+'     # status code
    r'(?P<size>\S+)'            # response size
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'  # referer + UA
)

# SSH log pattern (syslog-style)
SSH_PATTERN = re.compile(
    r'(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s+(?P<message>.+)'
)

SSH_IP_PATTERN = re.compile(r'from\s+(\d+\.\d+\.\d+\.\d+)')
SSH_PORT_PATTERN = re.compile(r'port\s+(\d+)')
SSH_USER_PATTERN = re.compile(r'(?:for|user)\s+(?:invalid user\s+)?(\w+)\s+(?:from|$)')

APACHE_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
CURRENT_YEAR = datetime.now().year

MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5,  "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _parse_apache_timestamp(ts: str) -> Optional[str]:
    try:
        dt = datetime.strptime(ts, APACHE_TIME_FORMAT)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ts


def _parse_ssh_timestamp(month: str, day: str, time_str: str) -> str:
    try:
        m = MONTH_MAP.get(month, 1)
        d = int(day)
        h, mi, s = map(int, time_str.split(":"))
        dt = datetime(CURRENT_YEAR, m, d, h, mi, s)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return f"{CURRENT_YEAR} {month} {day} {time_str}"


# ── Public Parsers ────────────────────────────────────────────────────────────

def parse_apache(lines: list[str]) -> list[dict]:
    records = []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        m = APACHE_NGINX_PATTERN.match(raw)
        if not m:
            continue
        request = m.group("request")
        method = uri = ""
        parts = request.split(" ", 2)
        if len(parts) >= 2:
            method, uri = parts[0], parts[1]
        try:
            status = int(m.group("status"))
        except ValueError:
            status = 0
        records.append({
            "log_type":    "Apache",
            "ip_address":  m.group("ip"),
            "timestamp":   _parse_apache_timestamp(m.group("time")),
            "method":      method,
            "uri":         uri,
            "status_code": status,
            "user_agent":  m.group("ua") or "",
            "raw_line":    raw,
        })
    return records


def parse_nginx(lines: list[str]) -> list[dict]:
    """Nginx uses the same combined log format as Apache."""
    records = parse_apache(lines)
    for r in records:
        r["log_type"] = "Nginx"
    return records


def parse_ssh(lines: list[str]) -> list[dict]:
    records = []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        m = SSH_PATTERN.match(raw)
        if not m:
            continue
        message = m.group("message")
        ip_match   = SSH_IP_PATTERN.search(message)
        user_match = SSH_USER_PATTERN.search(message)
        ip   = ip_match.group(1)   if ip_match   else ""
        user = user_match.group(1) if user_match else ""
        ts = _parse_ssh_timestamp(m.group("month"), m.group("day"), m.group("time"))
        records.append({
            "log_type":    "SSH",
            "ip_address":  ip,
            "timestamp":   ts,
            "method":      "SSH",
            "uri":         message[:200],
            "status_code": 401 if "Failed" in message or "Invalid" in message else 200,
            "user_agent":  user,
            "raw_line":    raw,
        })
    return records


def parse_file(filepath: str, log_type: str = "auto") -> list[dict]:
    """
    Parse a log file. log_type can be 'Apache', 'Nginx', 'SSH', or 'auto'
    (auto-detects from content).
    """
    with open(filepath, "r", encoding="utf-8", errors="ignore") as fh:
        lines = fh.readlines()

    if not lines:
        return []

    # Auto-detect
    if log_type == "auto":
        sample = " ".join(lines[:10]).lower()
        if "sshd[" in sample or "failed password" in sample or "accepted password" in sample:
            log_type = "SSH"
        elif "nginx" in sample or "masscan" in sample:
            log_type = "Nginx"
        else:
            log_type = "Apache"

    parsers = {"Apache": parse_apache, "Nginx": parse_nginx, "SSH": parse_ssh}
    parser = parsers.get(log_type, parse_apache)
    return parser(lines)
