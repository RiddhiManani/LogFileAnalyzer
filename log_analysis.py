"""
Log Analysis Tab — File upload, parsing progress, log viewer.
"""
from __future__ import annotations
import os
import threading
import tkinter as tk
from tkinter import filedialog, messagebox
import customtkinter as ctk

from ui.theme import *
from ui.widgets import CyberButton, ScrollableTable
import database.db_manager as db
from parser.log_parser import parse_file
from detection.threat_detector import run_all_detections


SAMPLE_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "sample_logs")


class LogAnalysisTab(ctk.CTkFrame):

    def __init__(self, master, on_analysis_complete=None, **kwargs):
        super().__init__(master, fg_color=BG_PRIMARY, **kwargs)
        self.on_analysis_complete = on_analysis_complete
        self._loaded_files = []
        self._records = []
        self._build_ui()

    def _build_ui(self):
        ctk.CTkLabel(self, text="[FOLDER]  Log Analysis",
                     font=FONT_TITLE, text_color=ACCENT_CYAN).pack(
            anchor="w", padx=20, pady=(16, 4))

        # ── Upload Panel ──────────────────────────────────────────────────────
        upload_panel = ctk.CTkFrame(self, fg_color=BG_SECONDARY,
                                    corner_radius=CORNER_RADIUS,
                                    border_width=1, border_color=BORDER_COLOR)
        upload_panel.pack(fill="x", padx=20, pady=6)
        ctk.CTkFrame(upload_panel, height=3,
                     fg_color=ACCENT_BLUE, corner_radius=2).pack(fill="x")
        ctk.CTkLabel(upload_panel, text="  Upload Log Files",
                     font=FONT_SUBHEAD, text_color=ACCENT_CYAN).pack(
            anchor="w", padx=14, pady=(10, 4))

        btn_row = ctk.CTkFrame(upload_panel, fg_color="transparent")
        btn_row.pack(fill="x", padx=14, pady=(0, 10))
        CyberButton(btn_row, text="+ Apache Log",
                    command=lambda: self._browse("Apache"),
                    color=ACCENT_BLUE).pack(side="left", padx=(0, 8))
        CyberButton(btn_row, text="+ SSH Log",
                    command=lambda: self._browse("SSH"),
                    color=ACCENT_ORANGE).pack(side="left", padx=(0, 8))
        CyberButton(btn_row, text="+ Nginx Log",
                    command=lambda: self._browse("Nginx"),
                    color=ACCENT_GREEN).pack(side="left", padx=(0, 8))
        CyberButton(btn_row, text="Load Sample Logs",
                    command=self._load_samples,
                    color=ACCENT_PURPLE).pack(side="left", padx=(0, 8))
        CyberButton(btn_row, text="Clear",
                    command=self._clear_files,
                    color=BG_TERTIARY).pack(side="left")

        # Drop zone
        self._dropzone = ctk.CTkFrame(
            upload_panel, fg_color=BG_TERTIARY, corner_radius=8,
            border_width=1, border_color=BORDER_COLOR, height=60)
        self._dropzone.pack(fill="x", padx=14, pady=(0, 10))
        self._dropzone.pack_propagate(False)
        ctk.CTkLabel(self._dropzone,
                     text="Drag & Drop log files here  (or use buttons above)",
                     font=FONT_BODY, text_color=TEXT_SECONDARY).place(
            relx=0.5, rely=0.5, anchor="center")
        self._enable_drop(self._dropzone)

        # File list
        self._file_list_frame = ctk.CTkScrollableFrame(
            upload_panel, fg_color="transparent", height=70)
        self._file_list_frame.pack(fill="x", padx=14, pady=(0, 8))

        # ── Analyse Button + Progress ─────────────────────────────────────────
        ctrl = ctk.CTkFrame(self, fg_color="transparent")
        ctrl.pack(fill="x", padx=20, pady=4)
        CyberButton(ctrl, text=">> Analyse Logs",
                    command=self._start_analysis, color=ACCENT_RED).pack(side="left")
        self._status_lbl = ctk.CTkLabel(ctrl, text="", font=FONT_SMALL,
                                         text_color=TEXT_SECONDARY)
        self._status_lbl.pack(side="left", padx=14)
        self._progress = ctk.CTkProgressBar(ctrl, width=200,
                                             fg_color=BG_TERTIARY,
                                             progress_color=ACCENT_BLUE)
        self._progress.set(0)
        self._progress.pack(side="left")

        # ── Log Viewer ────────────────────────────────────────────────────────
        viewer_panel = ctk.CTkFrame(self, fg_color=BG_SECONDARY,
                                    corner_radius=CORNER_RADIUS,
                                    border_width=1, border_color=BORDER_COLOR)
        viewer_panel.pack(fill="both", expand=True, padx=20, pady=(4, 12))
        ctk.CTkFrame(viewer_panel, height=3,
                     fg_color=ACCENT_GREEN, corner_radius=2).pack(fill="x")

        head = ctk.CTkFrame(viewer_panel, fg_color="transparent")
        head.pack(fill="x", padx=14, pady=(8, 4))
        ctk.CTkLabel(head, text="  Parsed Log Records",
                     font=FONT_SUBHEAD, text_color=ACCENT_CYAN).pack(side="left")
        self._count_lbl = ctk.CTkLabel(head, text="0 records",
                                        font=FONT_SMALL, text_color=TEXT_SECONDARY)
        self._count_lbl.pack(side="right")

        filter_row = ctk.CTkFrame(viewer_panel, fg_color="transparent")
        filter_row.pack(fill="x", padx=14, pady=(0, 4))
        ctk.CTkLabel(filter_row, text="Filter IP:", font=FONT_SMALL,
                     text_color=TEXT_SECONDARY).pack(side="left")
        self._ip_filter = ctk.CTkEntry(
            filter_row, placeholder_text="e.g. 10.0.0", width=160,
            fg_color=BG_TERTIARY, border_color=BORDER_COLOR,
            text_color=TEXT_PRIMARY, font=FONT_SMALL)
        self._ip_filter.pack(side="left", padx=(6, 8))
        CyberButton(filter_row, text="Apply", width=80,
                    command=self._apply_filter, color=ACCENT_BLUE).pack(side="left")
        CyberButton(filter_row, text="Reset", width=80,
                    command=self._reset_filter, color=BG_TERTIARY).pack(side="left", padx=6)

        self._table = ScrollableTable(
            viewer_panel,
            columns=["#", "Log Type", "IP Address", "Timestamp",
                     "Method", "URI", "Status", "User Agent"],
            col_widths=[36, 70, 120, 140, 60, 200, 55, 180],
        )
        self._table.pack(fill="both", expand=True, padx=14, pady=(0, 10))

    # ── File Management ────────────────────────────────────────────────────────
    def _browse(self, log_type: str):
        path = filedialog.askopenfilename(
            title=f"Select {log_type} Log File",
            filetypes=[("Log files", "*.log *.txt"), ("All files", "*.*")],
        )
        if path:
            self._loaded_files.append({"path": path, "type": log_type})
            self._render_file_list()

    def _load_samples(self):
        if not os.path.isdir(SAMPLE_DIR):
            messagebox.showwarning("Not Found",
                                   f"Sample logs not found in:\n{SAMPLE_DIR}")
            return
        mapping = {"apache_sample.log": "Apache",
                   "nginx_sample.log":  "Nginx",
                   "ssh_sample.log":    "SSH"}
        added = 0
        for fname, ltype in mapping.items():
            fpath = os.path.join(SAMPLE_DIR, fname)
            if os.path.isfile(fpath):
                self._loaded_files.append({"path": fpath, "type": ltype})
                added += 1
        self._render_file_list()
        self.after(0, lambda: self._status_lbl.configure(
            text=f"Loaded {added} sample log files"))

    def _clear_files(self):
        self._loaded_files.clear()
        self._records.clear()
        self._render_file_list()
        self._table.populate([])
        self._count_lbl.configure(text="0 records")
        self._status_lbl.configure(text="")
        self._progress.set(0)

    def _render_file_list(self):
        for w in self._file_list_frame.winfo_children():
            w.destroy()
        color_map = {"Apache": ACCENT_BLUE, "Nginx": ACCENT_GREEN,
                     "SSH": ACCENT_ORANGE, "auto": TEXT_SECONDARY}
        for entry in self._loaded_files:
            row = ctk.CTkFrame(self._file_list_frame, fg_color="transparent")
            row.pack(fill="x", pady=1)
            c = color_map.get(entry["type"], TEXT_SECONDARY)
            ctk.CTkLabel(row, text=f"[{entry['type']}]",
                         font=(FONT_FAMILY, 9, "bold"),
                         text_color=c, width=70).pack(side="left")
            ctk.CTkLabel(row, text=os.path.basename(entry["path"]),
                         font=FONT_MONO, text_color=TEXT_PRIMARY).pack(side="left")

    def _enable_drop(self, widget):
        try:
            widget.drop_target_register("DND_Files")
            widget.dnd_bind("<<Drop>>", self._on_drop)
        except Exception:
            pass

    def _on_drop(self, event):
        for p in self.tk.splitlist(event.data):
            self._loaded_files.append({"path": p, "type": "auto"})
        self._render_file_list()

    # ── Analysis ───────────────────────────────────────────────────────────────
    def _start_analysis(self):
        if not self._loaded_files:
            messagebox.showwarning("No Files", "Please add log files first.")
            return
        threading.Thread(target=self._run_analysis, daemon=True).start()

    def _run_analysis(self):
        def status(msg):
            self.after(0, lambda m=msg: self._status_lbl.configure(text=m))
        def prog(v):
            self.after(0, lambda val=v: self._progress.set(val))

        status("Parsing log files...")
        prog(0.1)
        self._records.clear()

        total = len(self._loaded_files)
        for i, entry in enumerate(self._loaded_files, 1):
            try:
                parsed = parse_file(entry["path"], entry["type"])
                self._records.extend(parsed)
            except Exception as e:
                status(f"Error: {os.path.basename(entry['path'])}: {e}")
            prog(0.1 + 0.4 * (i / total))

        status(f"Storing {len(self._records)} records...")
        prog(0.5)
        db.insert_log_records(self._records)

        status("Running threat detection...")
        prog(0.6)
        threats = run_all_detections(self._records)

        status(f"Saving {len(threats)} threats...")
        prog(0.85)
        db.insert_threats(threats)

        prog(1.0)
        status(f"Done  -  {len(self._records):,} logs parsed, {len(threats)} threats found")

        self._show_records(self._records[:500])

        if self.on_analysis_complete:
            self.after(0, self.on_analysis_complete)

    def _show_records(self, records):
        rows = [[i,
                 r.get("log_type", ""),
                 r.get("ip_address", ""),
                 (r.get("timestamp") or "")[:16],
                 r.get("method", ""),
                 (r.get("uri") or "")[:40],
                 r.get("status_code", ""),
                 (r.get("user_agent") or "")[:35]]
                for i, r in enumerate(records, 1)]
        self.after(0, lambda: self._table.populate(rows))
        self.after(0, lambda: self._count_lbl.configure(
            text=f"{len(records):,} records"))

    def _apply_filter(self):
        ip_f = self._ip_filter.get().strip()
        self._show_records(
            [r for r in self._records if ip_f in (r.get("ip_address") or "")][:500])

    def _reset_filter(self):
        self._ip_filter.delete(0, "end")
        self._show_records(self._records[:500])
