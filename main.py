"""
Log File Analyzer for Intrusion Detection
Entry point — initialises the database and launches the GUI.
"""
import sys
import os

# ── UTF-8 output so emoji labels render correctly on Windows ──────────────────
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
os.environ["PYTHONIOENCODING"] = "utf-8"
os.environ["PYTHONUTF8"] = "1"

# Force non-interactive matplotlib backend BEFORE any import that might pull it
os.environ["MPLBACKEND"] = "Agg"

# Ensure project root is on the Python path
ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# Initialise DB before anything UI-related
import database.db_manager as db
db.initialize_db()

# Launch app
from ui.app import CyberApp

if __name__ == "__main__":
    app = CyberApp()
    app.mainloop()
