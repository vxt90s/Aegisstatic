#!/usr/bin/env python3
from __future__ import annotations

import os
import platform
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Optional

from aegisstatic.analyzer import analyze_file
from aegisstatic.models import AnalysisReport
from aegisstatic.report import format_terminal_report, to_json, write_html_report
from aegisstatic.yara_scanner import detect_yara_backend, discover_rule_files

def _resolve_assets_dir() -> Path:
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass and (Path(meipass) / "assets").exists():
            return Path(meipass) / "assets"
        return Path(sys.executable).resolve().parent / "assets"
    return Path(__file__).resolve().parent / "assets"

ASSETS_DIR = _resolve_assets_dir()


class AegisstaticGUI(tk.Tk):
    def __init__(self, initial_file: Optional[str] = None) -> None:
        super().__init__()
        self.title("Aegisstatic v1.0 - Static Malware Analyzer")
        self.geometry("1120x800")
        self.minsize(940, 660)
        self.configure(bg="#0b1120")
        self.current_report: Optional[AnalysisReport] = None
        self._window_icon_img: Optional[tk.PhotoImage] = None
        self._header_logo_img: Optional[tk.PhotoImage] = None
        self._scanning = False
        self._scan_start_time = 0.0
        self._timer_after_id: Optional[str] = None

        self._apply_window_icon()
        self._build_styles()
        self._build_layout()
        if initial_file and Path(initial_file).is_file():
            self.path_var.set(str(Path(initial_file).resolve()))
            self.after(200, self._start_scan)

    def _apply_window_icon(self) -> None:
        ico_path = ASSETS_DIR / "aegis.ico"
        png_path = ASSETS_DIR / "aegis.png"
        if platform.system() == "Windows" and ico_path.exists():
            try:
                self.iconbitmap(default=str(ico_path))
            except Exception:
                pass
        if png_path.exists():
            try:
                self._window_icon_img = tk.PhotoImage(file=str(png_path))
                self.iconphoto(True, self._window_icon_img)
            except Exception:
                pass

    def _build_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background="#0b1120")
        style.configure("TLabel", background="#0b1120", foreground="#e2e8f0", font=("Segoe UI", 10))
        style.configure("Title.TLabel", background="#0b1120", foreground="#f8fafc", font=("Segoe UI", 17, "bold"))
        style.configure("Subtitle.TLabel", background="#0b1120", foreground="#f59e0b", font=("Segoe UI", 9, "bold"))
        style.configure("Muted.TLabel", background="#0b1120", foreground="#94a3b8", font=("Segoe UI", 9))
        style.configure("Stage.TLabel", background="#0b1120", foreground="#f59e0b", font=("Consolas", 9))
        style.configure("TButton", font=("Segoe UI", 10, "bold"), padding=6)
        style.configure("TNotebook", background="#0b1120", borderwidth=0)
        style.configure("TNotebook.Tab", background="#111827", foreground="#cbd5e1", padding=(12, 6))
        style.map("TNotebook.Tab", background=[("selected", "#d97706")], foreground=[("selected", "#ffffff")])
        style.configure(
            "Aegis.Horizontal.TProgressbar",
            troughcolor="#111827",
            background="#f59e0b",
            bordercolor="#1e293b",
            lightcolor="#fcd34d",
            darkcolor="#d97706",
            thickness=10,
        )
        style.configure(
            "Treeview",
            background="#111827",
            foreground="#e2e8f0",
            fieldbackground="#111827",
            rowheight=26,
            font=("Consolas", 9),
        )
        style.configure("Treeview.Heading", background="#1e293b", foreground="#f59e0b", font=("Segoe UI", 9, "bold"))

    def _make_scrolled_tree(self, parent: ttk.Notebook, columns: list) -> ttk.Treeview:
        frame = ttk.Frame(parent)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings")
        for col, heading, w in columns:
            tree.heading(col, text=heading)
            tree.column(col, width=w, minwidth=60, stretch=True)

        vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        hsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)
        return tree

    def _build_layout(self) -> None:
        top = ttk.Frame(self, padding=(16, 12))
        top.pack(fill="x")

        brand = ttk.Frame(top)
        brand.pack(side="left")

        logo_36 = ASSETS_DIR / "aegis_36.png"
        if logo_36.exists():
            try:
                self._header_logo_img = tk.PhotoImage(file=str(logo_36))
                tk.Label(brand, image=self._header_logo_img, bg="#0b1120").pack(side="left", padx=(0, 10))
            except Exception:
                pass

        title_col = ttk.Frame(brand)
        title_col.pack(side="left")
        ttk.Label(title_col, text="Aegisstatic", style="Title.TLabel").pack(anchor="w")
        ttk.Label(title_col, text="STATIC PE & YARA-X MALWARE ANALYZER", style="Subtitle.TLabel").pack(anchor="w")

        yara_backend = detect_yara_backend()
        pack_cnt = len(discover_rule_files())
        init_status = f"Ready  |  YARA Engine: {yara_backend} ({pack_cnt} rule pack(s))"
        self.status_lbl = ttk.Label(top, text=init_status, style="Muted.TLabel")
        self.status_lbl.pack(side="right", anchor="s")

        bar = ttk.Frame(self, padding=(16, 4))
        bar.pack(fill="x")

        self.path_var = tk.StringVar()
        entry = tk.Entry(
            bar,
            textvariable=self.path_var,
            bg="#111827",
            fg="#f8fafc",
            insertbackground="#f59e0b",
            relief="flat",
            font=("Consolas", 10),
        )
        entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))

        self.browse_btn = ttk.Button(bar, text="Browse...", command=self._browse)
        self.browse_btn.pack(side="left", padx=4)
        self.scan_btn = ttk.Button(bar, text="Analyze File", command=self._start_scan)
        self.scan_btn.pack(side="left", padx=4)

        self.mb_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            bar,
            text="MalwareBazaar Hash Check",
            variable=self.mb_var,
            bg="#0b1120",
            fg="#cbd5e1",
            selectcolor="#111827",
            activebackground="#0b1120",
            activeforeground="#ffffff",
        ).pack(side="left", padx=8)

        ttk.Button(bar, text="Export HTML", command=self._export_html).pack(side="right", padx=4)
        ttk.Button(bar, text="Export JSON", command=self._export_json).pack(side="right", padx=4)

        # Live Progress Bar Row (hidden when idle, displayed during scans)
        self.progress_frame = ttk.Frame(self, padding=(16, 4))
        self.progress_var = tk.IntVar(value=0)
        self.progress_bar = ttk.Progressbar(
            self.progress_frame,
            orient="horizontal",
            mode="determinate",
            maximum=100,
            variable=self.progress_var,
            style="Aegis.Horizontal.TProgressbar",
        )
        self.progress_bar.pack(fill="x", pady=(2, 3))
        prog_meta = ttk.Frame(self.progress_frame)
        prog_meta.pack(fill="x")
        self.stage_lbl = ttk.Label(prog_meta, text="Starting scan...", style="Stage.TLabel")
        self.stage_lbl.pack(side="left")
        self.timer_lbl = ttk.Label(prog_meta, text="0.0s", style="Muted.TLabel")
        self.timer_lbl.pack(side="right")

        # Two-row Verdict Banner
        banner = tk.Frame(self, bg="#111827", padx=16, pady=12, highlightbackground="#1e293b", highlightthickness=1)
        banner.pack(fill="x", padx=16, pady=(8, 10))
        self.banner_frame = banner

        row1 = tk.Frame(banner, bg="#111827")
        row1.pack(fill="x")

        self.verdict_lbl = tk.Label(
            row1, text="NO FILE SCANNED", bg="#1e293b", fg="#f8fafc", font=("Segoe UI", 11, "bold"), padx=14, pady=5
        )
        self.verdict_lbl.pack(side="left")

        self.sig_pill = tk.Label(
            row1, text="", bg="#111827", fg="#f59e0b", font=("Segoe UI", 10, "bold"), padx=12, anchor="w"
        )
        self.sig_pill.pack(side="left", fill="x", expand=True)

        self.arch_pill = tk.Label(
            row1, text="", bg="#111827", fg="#94a3b8", font=("Consolas", 9), anchor="e"
        )
        self.arch_pill.pack(side="right")

        row2 = tk.Frame(banner, bg="#111827", pady=6)
        row2.pack(fill="x")

        self.meta_lbl = tk.Label(
            row2,
            text="Select a Windows executable (.exe, .dll, .sys) and click Analyze File.",
            bg="#111827",
            fg="#cbd5e1",
            font=("Consolas", 9),
            justify="left",
            anchor="w",
        )
        self.meta_lbl.pack(fill="x", anchor="w")

        # Tabs
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=16, pady=(0, 14))

        ov_frame = ttk.Frame(nb)
        self.summary_txt = tk.Text(
            ov_frame, bg="#111827", fg="#e2e8f0", font=("Consolas", 10), relief="flat", padx=12, pady=10, wrap="none"
        )
        ov_vsb = ttk.Scrollbar(ov_frame, orient="vertical", command=self.summary_txt.yview)
        ov_hsb = ttk.Scrollbar(ov_frame, orient="horizontal", command=self.summary_txt.xview)
        self.summary_txt.configure(yscrollcommand=ov_vsb.set, xscrollcommand=ov_hsb.set)
        self.summary_txt.grid(row=0, column=0, sticky="nsew")
        ov_vsb.grid(row=0, column=1, sticky="ns")
        ov_hsb.grid(row=1, column=0, sticky="ew")
        ov_frame.grid_rowconfigure(0, weight=1)
        ov_frame.grid_columnconfigure(0, weight=1)
        nb.add(ov_frame, text="Overview & Score Breakdown")

        self.yara_tree = self._make_scrolled_tree(
            nb,
            [
                ("sev", "Severity", 85),
                ("rule", "YARA Rule", 260),
                ("fam", "Detected Family", 190),
                ("pack", "Rule Pack", 140),
                ("desc", "Description", 380),
            ],
        )
        nb.add(self.yara_tree.master, text="YARA-X Signatures")

        self.sec_tree = self._make_scrolled_tree(
            nb,
            [
                ("name", "Section", 95),
                ("flags", "Flags", 65),
                ("raw", "Raw Size", 105),
                ("virt", "Virtual Size", 105),
                ("ent", "Entropy", 80),
                ("peak", "Peak Window", 95),
                ("status", "Anomalies / Notes", 520),
            ],
        )
        nb.add(self.sec_tree.master, text="PE Sections")

        self.cap_tree = self._make_scrolled_tree(
            nb,
            [
                ("sev", "Severity", 85),
                ("mitre", "MITRE ATT&CK", 110),
                ("name", "Behavior Chain", 310),
                ("apis", "Correlated APIs / Evidence", 520),
            ],
        )
        nb.add(self.cap_tree.master, text="ATT&CK Capabilities")

        self.ioc_tree = self._make_scrolled_tree(
            nb,
            [
                ("sev", "Severity", 85),
                ("cat", "Category", 210),
                ("val", "Matched Value", 360),
                ("desc", "Description", 380),
            ],
        )
        nb.add(self.ioc_tree.master, text="Indicators & IOCs")

    def _browse(self) -> None:
        fp = filedialog.askopenfilename(
            title="Select Executable / PE File",
            filetypes=[("Windows Executables", "*.exe *.dll *.sys *.scr *.ocx"), ("All Files", "*.*")],
        )
        if fp:
            self.path_var.set(fp)

    def _clear_results_for_scan(self, target_path: Path) -> None:
        size_mb = target_path.stat().st_size / (1024 * 1024)
        self.verdict_lbl.configure(text="ANALYZING...", bg="#d97706")
        self.sig_pill.configure(text=f"Scanning {target_path.name} ({size_mb:.2f} MB)...", fg="#f59e0b")
        self.arch_pill.configure(text="")
        self.meta_lbl.configure(text="Streaming hashes, inspecting PE structure, verifying signatures & YARA-X rules...")
        self.summary_txt.delete("1.0", "end")
        self.summary_txt.insert("1.0", f"Analyzing {target_path.name} ({size_mb:.2f} MB)...\nPlease wait.")
        for tree in (self.yara_tree, self.sec_tree, self.cap_tree, self.ioc_tree):
            for item in tree.get_children():
                tree.delete(item)

    def _tick_timer(self) -> None:
        if not self._scanning:
            return
        elapsed = time.perf_counter() - self._scan_start_time
        self.timer_lbl.configure(text=f"{elapsed:.1f}s")
        self._timer_after_id = self.after(100, self._tick_timer)

    def _update_progress(self, pct: int, stage: str) -> None:
        if not self._scanning:
            return
        self.progress_var.set(pct)
        self.stage_lbl.configure(text=f"[{pct:>3}%] {stage}")
        self.status_lbl.configure(text=stage)

    def _finish_scan_ui(self) -> None:
        self._scanning = False
        if self._timer_after_id is not None:
            try:
                self.after_cancel(self._timer_after_id)
            except Exception:
                pass
            self._timer_after_id = None
        self.progress_frame.pack_forget()
        self.scan_btn.configure(state="normal")
        self.browse_btn.configure(state="normal")

    def _start_scan(self) -> None:
        fp = self.path_var.get().strip()
        target = Path(fp)
        if not fp or not target.is_file():
            messagebox.showwarning("Invalid File", "Please select an existing file to analyze.")
            return

        self._scanning = True
        self._scan_start_time = time.perf_counter()
        self.scan_btn.configure(state="disabled")
        self.browse_btn.configure(state="disabled")
        self._clear_results_for_scan(target)

        self.progress_var.set(2)
        self.stage_lbl.configure(text="[  2%] Initializing scan...")
        self.timer_lbl.configure(text="0.0s")
        self.progress_frame.pack(fill="x", before=self.banner_frame)
        self._tick_timer()

        vt_key = os.environ.get("VT_API_KEY")
        use_mb = self.mb_var.get()

        def on_progress(pct: int, stage: str) -> None:
            self.after(0, lambda p=pct, s=stage: self._update_progress(p, s))

        def worker() -> None:
            try:
                rep = analyze_file(
                    fp,
                    vt_api_key=vt_key,
                    use_malwarebazaar=use_mb,
                    progress_cb=on_progress,
                )
                self.after(0, lambda: self._render_report(rep))
            except Exception as exc:
                self.after(0, lambda e=exc: self._handle_scan_error(e))
            finally:
                self.after(0, self._finish_scan_ui)

        threading.Thread(target=worker, daemon=True).start()

    def _handle_scan_error(self, exc: Exception) -> None:
        self.verdict_lbl.configure(text="SCAN ERROR", bg="#dc2626")
        self.sig_pill.configure(text=str(exc), fg="#f87171")
        messagebox.showerror("Analysis Error", str(exc))

    def _render_report(self, rep: AnalysisReport) -> None:
        self.current_report = rep
        r = rep.risk
        assert r is not None

        color = "#16a34a" if r.score < 20 else "#d97706" if r.score < 45 else "#ea580c" if r.score < 70 else "#dc2626"
        self.verdict_lbl.configure(text=f"{r.verdict}  ({r.score}/100)", bg=color)
        sig_color = (
            "#4ade80"
            if rep.signature.status == "VALID"
            else "#f87171"
            if rep.signature.status in ("HASH_MISMATCH", "NOT_TRUSTED")
            else "#cbd5e1"
        )
        self.sig_pill.configure(
            text=f"Signature: {rep.signature.status} ({rep.signature.signature_type}{' [EV]' if rep.signature.is_ev_cert else ''})",
            fg=sig_color,
        )
        self.arch_pill.configure(
            text=f"{rep.pe.architecture}  |  Imports: {rep.pe.total_import_count}  |  YARA: {rep.yara_info.engine}"
        )
        fam_line = f"  |  Families: {', '.join(rep.yara_info.detected_families)}" if rep.yara_info.detected_families else ""
        self.meta_lbl.configure(
            text=f"Signer : {rep.signature.signer_subject or 'None'}{fam_line}\nSHA-256: {rep.hashes.sha256}"
        )
        self.status_lbl.configure(
            text=(
                f"Done in {rep.scan_duration_secs:.2f}s — {rep.file_name}  |  "
                f"PE: {rep.pe.parser_backend}  |  YARA: {rep.yara_info.engine} ({rep.yara_info.rule_files_loaded} packs)"
            )
        )

        self.summary_txt.delete("1.0", "end")
        self.summary_txt.insert("1.0", format_terminal_report(rep))

        for tree in (self.yara_tree, self.sec_tree, self.cap_tree, self.ioc_tree):
            for item in tree.get_children():
                tree.delete(item)

        if rep.yara_matches:
            for ym in rep.yara_matches:
                self.yara_tree.insert(
                    "",
                    "end",
                    values=(
                        ym.get("severity", "HIGH"),
                        ym["rule"],
                        ym.get("family") or "—",
                        ym.get("namespace", "default"),
                        ym.get("description", ""),
                    ),
                )
        elif rep.yara_info.engine == "none":
            self.yara_tree.insert(
                "",
                "end",
                values=(
                    "INFO",
                    "YARA engine not installed",
                    "—",
                    "—",
                    "Run 'pip install -r requirements.txt' to activate VirusTotal's Rust YARA-X engine.",
                ),
            )
        else:
            self.yara_tree.insert(
                "",
                "end",
                values=(
                    "INFO",
                    "No YARA signatures matched",
                    "—",
                    f"{rep.yara_info.rule_files_loaded} pack(s)",
                    f"Scanned cleanly with {rep.yara_info.engine}."
                    + (f" ({rep.yara_info.warnings[0]})" if rep.yara_info.warnings else ""),
                ),
            )

        for s in rep.pe.sections:
            self.sec_tree.insert(
                "",
                "end",
                values=(
                    s.name,
                    s.flags_text,
                    f"{s.raw_size:,}",
                    f"{s.virtual_size:,}",
                    f"{s.entropy:.2f}",
                    f"{s.max_window_entropy:.2f}",
                    "; ".join(s.anomalies) or "OK",
                ),
            )

        for c in rep.capabilities:
            self.cap_tree.insert(
                "",
                "end",
                values=(c.severity, c.mitre_id, c.name, ", ".join(c.matched_apis[:8])),
            )

        for ind in rep.indicators:
            self.ioc_tree.insert("", "end", values=(ind.severity, ind.category, ind.value, ind.description))
        for u in rep.suspicious_urls[:20]:
            self.ioc_tree.insert("", "end", values=("INFO", "External URL", u, "Non-allowlisted URL string"))

    def _export_html(self) -> None:
        if not self.current_report:
            messagebox.showinfo("Export", "Analyze a file first.")
            return
        fp = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML Report", "*.html")])
        if fp:
            write_html_report(self.current_report, fp)
            messagebox.showinfo("Exported", f"HTML report saved to:\n{fp}")

    def _export_json(self) -> None:
        if not self.current_report:
            messagebox.showinfo("Export", "Analyze a file first.")
            return
        fp = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON Report", "*.json")])
        if fp:
            Path(fp).write_text(to_json(self.current_report), encoding="utf-8")
            messagebox.showinfo("Exported", f"JSON report saved to:\n{fp}")


if __name__ == "__main__":
    arg_file = sys.argv[1] if len(sys.argv) > 1 else None
    app = AegisstaticGUI(initial_file=arg_file)
    app.mainloop()
