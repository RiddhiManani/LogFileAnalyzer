"""
Database Manager — SQLite operations for Log File Analyzer
"""
import sqlite3
import os
import json
from datetime import datetime


DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "analyzer.db")


def get_connection():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_db():
    """Create all tables if they do not exist."""
    conn = get_connection()
    cur = conn.cursor()

    cur.executescript("""
        CREATE TABLE IF NOT EXISTS log_records (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            log_type    TEXT NOT NULL,
            ip_address  TEXT,
            timestamp   TEXT,
            method      TEXT,
            uri         TEXT,
            status_code INTEGER,
            user_agent  TEXT,
            raw_line    TEXT,
            imported_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS threats (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address    TEXT NOT NULL,
            attack_type   TEXT NOT NULL,
            severity      TEXT NOT NULL,
            threat_score  REAL DEFAULT 0,
            event_count   INTEGER DEFAULT 1,
            first_seen    TEXT,
            last_seen     TEXT,
            details       TEXT,
            log_type      TEXT,
            detected_at   TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS reports (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            report_type TEXT NOT NULL,
            file_path   TEXT,
            created_at  TEXT DEFAULT (datetime('now')),
            summary     TEXT
        );

        CREATE TABLE IF NOT EXISTS analysis_sessions (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            files        TEXT,
            total_logs   INTEGER DEFAULT 0,
            total_threats INTEGER DEFAULT 0,
            risk_score   REAL DEFAULT 0,
            started_at   TEXT DEFAULT (datetime('now')),
            completed_at TEXT
        );
    """)

    conn.commit()
    conn.close()


# ── Log Records ──────────────────────────────────────────────────────────────

def insert_log_records(records: list[dict]):
    """Bulk-insert parsed log records."""
    if not records:
        return
    conn = get_connection()
    cur = conn.cursor()
    cur.executemany(
        """INSERT INTO log_records
           (log_type, ip_address, timestamp, method, uri, status_code, user_agent, raw_line)
           VALUES (:log_type, :ip_address, :timestamp, :method, :uri, :status_code, :user_agent, :raw_line)""",
        records,
    )
    conn.commit()
    conn.close()


def get_log_records(log_type=None, limit=1000):
    conn = get_connection()
    cur = conn.cursor()
    if log_type:
        cur.execute("SELECT * FROM log_records WHERE log_type=? LIMIT ?", (log_type, limit))
    else:
        cur.execute("SELECT * FROM log_records LIMIT ?", (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_total_logs():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM log_records")
    count = cur.fetchone()[0]
    conn.close()
    return count


def get_unique_ips():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(DISTINCT ip_address) FROM log_records WHERE ip_address IS NOT NULL")
    count = cur.fetchone()[0]
    conn.close()
    return count


def get_failed_logins():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT COUNT(*) FROM log_records WHERE status_code IN (401, 403) OR raw_line LIKE '%Failed password%'"
    )
    count = cur.fetchone()[0]
    conn.close()
    return count


# ── Threats ──────────────────────────────────────────────────────────────────

def insert_threats(threats: list[dict]):
    if not threats:
        return
    conn = get_connection()
    cur = conn.cursor()
    cur.executemany(
        """INSERT INTO threats
           (ip_address, attack_type, severity, threat_score, event_count, first_seen, last_seen, details, log_type)
           VALUES (:ip_address, :attack_type, :severity, :threat_score, :event_count, :first_seen, :last_seen, :details, :log_type)""",
        threats,
    )
    conn.commit()
    conn.close()


def get_threats(severity=None, attack_type=None, ip_filter=None, limit=500):
    conn = get_connection()
    cur = conn.cursor()
    query = "SELECT * FROM threats WHERE 1=1"
    params = []
    if severity:
        query += " AND severity=?"
        params.append(severity)
    if attack_type:
        query += " AND attack_type LIKE ?"
        params.append(f"%{attack_type}%")
    if ip_filter:
        query += " AND ip_address LIKE ?"
        params.append(f"%{ip_filter}%")
    query += " ORDER BY threat_score DESC LIMIT ?"
    params.append(limit)
    cur.execute(query, params)
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_threat_count():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM threats")
    count = cur.fetchone()[0]
    conn.close()
    return count


def get_suspicious_ip_count():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(DISTINCT ip_address) FROM threats")
    count = cur.fetchone()[0]
    conn.close()
    return count


def get_top_attacking_ips(limit=10):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """SELECT ip_address, COUNT(*) as attack_count, MAX(threat_score) as max_score, MAX(severity) as severity
           FROM threats GROUP BY ip_address ORDER BY attack_count DESC LIMIT ?""",
        (limit,),
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_attack_type_distribution():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT attack_type, COUNT(*) as count FROM threats GROUP BY attack_type ORDER BY count DESC"
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_severity_distribution():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT severity, COUNT(*) as count FROM threats GROUP BY severity"
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_threats_over_time():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """SELECT substr(first_seen,1,13) as hour_bucket, COUNT(*) as count
           FROM threats WHERE first_seen IS NOT NULL
           GROUP BY hour_bucket ORDER BY hour_bucket"""
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_overall_risk_score():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT AVG(threat_score) FROM threats")
    avg = cur.fetchone()[0] or 0
    conn.close()
    return round(avg, 1)


# ── Reports ───────────────────────────────────────────────────────────────────

def insert_report(report_type: str, file_path: str, summary: str):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO reports (report_type, file_path, summary) VALUES (?,?,?)",
        (report_type, file_path, summary),
    )
    conn.commit()
    conn.close()


def get_reports(limit=50):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM reports ORDER BY created_at DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


# ── Housekeeping ──────────────────────────────────────────────────────────────

def clear_all_data():
    conn = get_connection()
    cur = conn.cursor()
    cur.executescript(
        "DELETE FROM log_records; DELETE FROM threats; DELETE FROM reports; DELETE FROM analysis_sessions;"
    )
    conn.commit()
    conn.close()


# Initialise on import
initialize_db()
