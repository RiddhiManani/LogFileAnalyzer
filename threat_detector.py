"""
Threat Detection Engine — Identifies attack patterns and scores threats.
"""
from __future__ import annotations
import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Optional


# ── Suspicious User Agents ───────────────────────────────────────────────────

MALICIOUS_UA_PATTERNS = [
    r"sqlmap",
    r"nikto",
    r"masscan",
    r"hydra",
    r"nmap",
    r"metasploit",
    r"acunetix",
    r"nessus",
    r"openvas",
    r"burpsuite",
    r"dirbuster",
    r"gobuster",
    r"wfuzz",
    r"python-requests",
    r"go-http-client",
    r"curl/\d",
    r"wget/\d",
    r"zgrab",
    r"zgrab2",
    r"nuclei",
    r"havij",
    r"skipfish",
    r"w3af",
    r"wordpress.scanner",
    r"dotbot",
]
MALICIOUS_UA_RE = re.compile("|".join(MALICIOUS_UA_PATTERNS), re.IGNORECASE)

# ── Attack Payload Patterns ───────────────────────────────────────────────────

SQL_INJECTION_RE = re.compile(
    r"(union\s+select|select\s+\*|insert\s+into|drop\s+table|'--\s*|or\s+'?1'?='?1|"
    r"and\s+1=1|benchmark\(|sleep\(|waitfor\s+delay|xp_cmdshell|information_schema)",
    re.IGNORECASE,
)

XSS_RE = re.compile(
    r"(<script|<img[^>]+onerror|javascript:|alert\s*\(|document\.cookie|"
    r"on(?:load|error|click|mouseover)\s*=)",
    re.IGNORECASE,
)

PATH_TRAVERSAL_RE = re.compile(
    r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\./etc/passwd|/etc/shadow|/proc/self)",
    re.IGNORECASE,
)

CMD_INJECTION_RE = re.compile(
    r"(;|\||\$\(|`|\bexec\b|\bsystem\b|\bpassthru\b|\bshell_exec\b|/bin/bash|/bin/sh|cmd\.exe)",
    re.IGNORECASE,
)

# Known sensitive paths often targeted by scanners
SENSITIVE_PATH_RE = re.compile(
    r"/(phpmyadmin|wp-admin|wp-login|admin|\.git/|\.env|backup|dump\.sql|"
    r"config\.php|etc/passwd|proc/self|\.htaccess|web\.config)",
    re.IGNORECASE,
)


# ── Severity Mapping ─────────────────────────────────────────────────────────

def score_to_severity(score: float) -> str:
    if score >= 75:
        return "Critical"
    elif score >= 50:
        return "High"
    elif score >= 25:
        return "Medium"
    return "Low"


def calculate_risk_score(
    failed_count: int = 0,
    suspicious_count: int = 0,
    attack_count: int = 0,
    high_freq: bool = False,
) -> float:
    score = (
        min(failed_count * 3, 30) +
        min(suspicious_count * 2, 20) +
        min(attack_count * 10, 40) +
        (10 if high_freq else 0)
    )
    return min(round(score, 1), 100.0)


# ── Core Detection Functions ──────────────────────────────────────────────────

def detect_brute_force(records: list[dict], threshold: int = 5, window_minutes: int = 10) -> list[dict]:
    """Detect brute-force login attempts — repeated failures from same IP."""
    threats = []
    by_ip: dict[str, list] = defaultdict(list)

    for r in records:
        ip = r.get("ip_address", "")
        ts = r.get("timestamp", "")
        status = r.get("status_code", 0)
        raw = r.get("raw_line", "")
        is_fail = (
            status in (401, 403) or
            "failed password" in raw.lower() or
            "invalid user" in raw.lower() or
            "authentication failure" in raw.lower()
        )
        if ip and is_fail:
            by_ip[ip].append(ts)

    for ip, timestamps in by_ip.items():
        sorted_ts = sorted(timestamps)
        # Sliding window check
        for i, ts_str in enumerate(sorted_ts):
            try:
                t0 = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
            except Exception:
                continue
            window_end = t0 + timedelta(minutes=window_minutes)
            count = sum(
                1 for t in sorted_ts[i:]
                if _ts_in_range(t, t0, window_end)
            )
            if count >= threshold:
                score = calculate_risk_score(failed_count=count, attack_count=1)
                threats.append({
                    "ip_address":   ip,
                    "attack_type":  "Brute Force",
                    "severity":     score_to_severity(score),
                    "threat_score": score,
                    "event_count":  count,
                    "first_seen":   sorted_ts[0],
                    "last_seen":    sorted_ts[-1],
                    "details":      f"{count} failed login attempts within {window_minutes} minutes",
                    "log_type":     records[0].get("log_type", "Unknown") if records else "Unknown",
                })
                break  # One threat per IP
    return threats


def detect_high_frequency(records: list[dict], threshold: int = 50, window_minutes: int = 60) -> list[dict]:
    """Detect unusually high request frequency from a single IP (DDoS/scraping)."""
    threats = []
    by_ip: dict[str, list] = defaultdict(list)

    for r in records:
        ip = r.get("ip_address", "")
        ts = r.get("timestamp", "")
        if ip and ts:
            by_ip[ip].append(ts)

    for ip, timestamps in by_ip.items():
        if len(timestamps) < threshold:
            continue
        sorted_ts = sorted(timestamps)
        for i, ts_str in enumerate(sorted_ts):
            try:
                t0 = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
            except Exception:
                continue
            window_end = t0 + timedelta(minutes=window_minutes)
            count = sum(1 for t in sorted_ts[i:] if _ts_in_range(t, t0, window_end))
            if count >= threshold:
                score = calculate_risk_score(suspicious_count=count, high_freq=True)
                threats.append({
                    "ip_address":   ip,
                    "attack_type":  "High Frequency Traffic",
                    "severity":     score_to_severity(score),
                    "threat_score": score,
                    "event_count":  count,
                    "first_seen":   sorted_ts[0],
                    "last_seen":    sorted_ts[-1],
                    "details":      f"{count} requests in {window_minutes} minutes",
                    "log_type":     records[0].get("log_type", "Unknown") if records else "Unknown",
                })
                break
    return threats


def detect_suspicious_ua(records: list[dict]) -> list[dict]:
    """Detect requests from known malicious/scanner user agents."""
    threats = []
    seen: dict[str, dict] = {}

    for r in records:
        ua = r.get("user_agent", "")
        ip = r.get("ip_address", "")
        if not ua or not ip:
            continue
        if MALICIOUS_UA_RE.search(ua):
            key = f"{ip}_{ua[:30]}"
            if key not in seen:
                seen[key] = {
                    "ip": ip,
                    "ua": ua,
                    "count": 0,
                    "first": r.get("timestamp", ""),
                    "last": r.get("timestamp", ""),
                    "log_type": r.get("log_type", "Unknown"),
                }
            seen[key]["count"] += 1
            seen[key]["last"] = r.get("timestamp", "")

    for key, info in seen.items():
        score = calculate_risk_score(suspicious_count=info["count"], attack_count=1)
        threats.append({
            "ip_address":   info["ip"],
            "attack_type":  "Suspicious User Agent",
            "severity":     score_to_severity(score),
            "threat_score": score,
            "event_count":  info["count"],
            "first_seen":   info["first"],
            "last_seen":    info["last"],
            "details":      f'Malicious UA detected: "{info["ua"][:80]}"',
            "log_type":     info["log_type"],
        })
    return threats


def detect_sql_injection(records: list[dict]) -> list[dict]:
    """Detect SQL injection payloads in request URIs."""
    return _detect_payload(records, SQL_INJECTION_RE, "SQL Injection")


def detect_xss(records: list[dict]) -> list[dict]:
    """Detect XSS payloads in request URIs."""
    return _detect_payload(records, XSS_RE, "XSS Attack")


def detect_path_traversal(records: list[dict]) -> list[dict]:
    """Detect directory / path traversal attempts."""
    return _detect_payload(records, PATH_TRAVERSAL_RE, "Path Traversal")


def detect_command_injection(records: list[dict]) -> list[dict]:
    """Detect command injection payloads."""
    return _detect_payload(records, CMD_INJECTION_RE, "Command Injection")


def detect_sensitive_path_scan(records: list[dict]) -> list[dict]:
    """Detect automated scans targeting sensitive paths."""
    by_ip: dict[str, list] = defaultdict(list)
    for r in records:
        uri = r.get("uri", "")
        ip = r.get("ip_address", "")
        if ip and uri and SENSITIVE_PATH_RE.search(uri):
            by_ip[ip].append(r)

    threats = []
    for ip, hits in by_ip.items():
        if len(hits) < 2:
            continue
        score = calculate_risk_score(suspicious_count=len(hits), attack_count=1)
        threats.append({
            "ip_address":   ip,
            "attack_type":  "Sensitive Path Scan",
            "severity":     score_to_severity(score),
            "threat_score": score,
            "event_count":  len(hits),
            "first_seen":   hits[0].get("timestamp", ""),
            "last_seen":    hits[-1].get("timestamp", ""),
            "details":      f"Accessed {len(hits)} sensitive paths",
            "log_type":     hits[0].get("log_type", "Unknown"),
        })
    return threats


def detect_port_scan(records: list[dict]) -> list[dict]:
    """Detect port/path scanning — many 404s from same IP."""
    by_ip: dict[str, list] = defaultdict(list)
    for r in records:
        ip = r.get("ip_address", "")
        status = r.get("status_code", 0)
        if ip and status in (400, 404, 403):
            by_ip[ip].append(r)

    threats = []
    for ip, hits in by_ip.items():
        if len(hits) < 5:
            continue
        score = calculate_risk_score(suspicious_count=len(hits), attack_count=1)
        threats.append({
            "ip_address":   ip,
            "attack_type":  "Port/Path Scan",
            "severity":     score_to_severity(score),
            "threat_score": score,
            "event_count":  len(hits),
            "first_seen":   hits[0].get("timestamp", ""),
            "last_seen":    hits[-1].get("timestamp", ""),
            "details":      f"{len(hits)} error responses (400/403/404) detected",
            "log_type":     hits[0].get("log_type", "Unknown"),
        })
    return threats


# ── Master Runner ─────────────────────────────────────────────────────────────

def run_all_detections(records: list[dict]) -> list[dict]:
    """Run all detection algorithms and return deduplicated threat list."""
    all_threats: list[dict] = []
    all_threats.extend(detect_brute_force(records))
    all_threats.extend(detect_high_frequency(records))
    all_threats.extend(detect_suspicious_ua(records))
    all_threats.extend(detect_sql_injection(records))
    all_threats.extend(detect_xss(records))
    all_threats.extend(detect_path_traversal(records))
    all_threats.extend(detect_command_injection(records))
    all_threats.extend(detect_sensitive_path_scan(records))
    all_threats.extend(detect_port_scan(records))

    # Deduplicate by (ip, attack_type) keeping highest score
    best: dict[tuple, dict] = {}
    for t in all_threats:
        key = (t["ip_address"], t["attack_type"])
        if key not in best or t["threat_score"] > best[key]["threat_score"]:
            best[key] = t
    return list(best.values())


def compute_overall_score(threats: list[dict]) -> float:
    if not threats:
        return 0.0
    scores = [t["threat_score"] for t in threats]
    return min(round(sum(scores) / len(scores), 1), 100.0)


# ── Helpers ────────────────────────────────────────────────────────────────────

def _ts_in_range(ts_str: str, start: datetime, end: datetime) -> bool:
    try:
        dt = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
        return start <= dt <= end
    except Exception:
        return False


def _detect_payload(records: list[dict], pattern: re.Pattern, attack_name: str) -> list[dict]:
    by_ip: dict[str, list] = defaultdict(list)
    for r in records:
        uri = r.get("uri", "") + " " + r.get("raw_line", "")
        ip  = r.get("ip_address", "")
        if ip and pattern.search(uri):
            by_ip[ip].append(r)

    threats = []
    for ip, hits in by_ip.items():
        score = calculate_risk_score(suspicious_count=len(hits), attack_count=len(hits))
        threats.append({
            "ip_address":   ip,
            "attack_type":  attack_name,
            "severity":     score_to_severity(score),
            "threat_score": score,
            "event_count":  len(hits),
            "first_seen":   hits[0].get("timestamp", ""),
            "last_seen":    hits[-1].get("timestamp", ""),
            "details":      f"{attack_name} payload detected in {len(hits)} request(s)",
            "log_type":     hits[0].get("log_type", "Unknown"),
        })
    return threats
