# 🛡️ Log File Analyzer for Intrusion Detection

A professional cybersecurity desktop application for analyzing Apache, Nginx, and SSH log files to detect suspicious activities, identify potential attacks, and generate security reports.

---

## 📸 Features

- **Modern Dark UI** — Cybersecurity-themed dashboard built with CustomTkinter
- **Multi-Log Support** — Parses Apache, Nginx, and SSH log formats
- **Threat Detection Engine** — Detects brute force, port scans, suspicious user agents, high-frequency traffic
- **Risk Scoring** — Assigns severity levels (Low / Medium / High / Critical) with a 0–100 risk score
- **Visual Analytics** — Charts for top attacking IPs, login failure timelines, attack type distribution
- **Report Generation** — PDF and CSV reports with charts and security recommendations
- **SQLite Database** — Persistent storage for logs, threats, and reports
- **Real-Time Monitoring** — Auto-refresh dashboard with threat alerts
- **Search & Filter** — Filter threats by IP, date, severity, and attack type

---

## 🗂️ Project Structure

```
LogFileAnalyzer/
├── main.py                  # Application entry point
├── requirements.txt
├── README.md
├── sample_logs/
│   ├── apache_sample.log
│   ├── nginx_sample.log
│   └── ssh_sample.log
├── database/
│   └── db_manager.py        # SQLite database operations
├── parser/
│   └── log_parser.py        # Log file parsers (Apache, Nginx, SSH)
├── detection/
│   └── threat_detector.py   # Threat detection & risk scoring engine
├── analytics/
│   └── analytics_engine.py  # Chart generation with Matplotlib
├── reports/
│   └── report_generator.py  # PDF & CSV report generation
└── ui/
    ├── app.py               # Main application window
    ├── dashboard.py         # Dashboard tab with cards
    ├── log_analysis.py      # Log upload & analysis tab
    ├── threat_detection.py  # Threat intelligence tab
    ├── visual_analytics.py  # Charts & graphs tab
    ├── reports_tab.py       # Report generation tab
    └── settings_tab.py      # Settings & configuration tab
```

---

## 🚀 Installation

1. **Install Python 3.9+**

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the application:**
   ```bash
   python main.py
   ```

---

## 📋 Usage

1. Launch the app — the dashboard loads automatically with demo data
2. Go to **Log Analysis** → Upload your Apache/Nginx/SSH log files (or use sample logs)
3. Click **Analyze** to run the threat detection engine
4. View threats in the **Threat Detection** tab
5. Explore charts in **Visual Analytics**
6. Generate PDF/CSV reports from the **Reports** tab

---

## 🧪 Sample Log Files

Pre-generated sample log files are located in `sample_logs/`:
- `apache_sample.log` — Apache combined log format
- `nginx_sample.log` — Nginx access log format  
- `ssh_sample.log` — OpenSSH authentication log format

---

## 🔍 Threat Detection Rules

| Attack Type | Detection Method |
|---|---|
| Brute Force | 5+ failed logins from same IP within 10 minutes |
| High Frequency | 100+ requests from same IP within 1 hour |
| Port Scan | Multiple 404/connection errors from same IP |
| Suspicious UA | Known malicious user agent strings |
| SQL Injection | SQL keywords in request URIs |
| XSS Attack | Script tags / XSS payloads in URIs |
| Directory Traversal | Path traversal patterns (`../`) |

---

## 📊 Risk Score Formula

```
Risk Score = (failed_logins × 3 + suspicious_requests × 2 + attack_count × 10) / max_possible × 100
```
Capped at 100. Severity mapped as: 0–25 Low, 26–50 Medium, 51–75 High, 76–100 Critical.

---

## 📄 License

MIT License — Free for educational and professional use.
