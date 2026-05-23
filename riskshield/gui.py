import os
import threading
import tkinter as tk
from tkinter import ttk, messagebox

from scanner import run_scan
from risk_engine import build_risk_register
from reporting import write_outputs
from utils import ensure_output_dir, log_action, is_windows, is_linux, is_admin, run_self_tests, safe_read_json
from firewall.windows_fw import WindowsFirewallManager
from firewall.linux_fw import LinuxFirewallManager


class RiskShieldApp:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("RiskShield (MVP)")
        self.root.geometry("1100x700")

        self.output_dir = ensure_output_dir()

        self.scan_bundle = None
        self.risk_register = []
        self.firewall_plan = None

        self.wfw = WindowsFirewallManager()
        self.lfw = LinuxFirewallManager()

        self._build_ui()

        failures = run_self_tests()
        if failures:
            self._set_status(f"Self-tests: {', '.join(failures)}")
        else:
            self._set_status("Ready. DRY RUN is ON for firewall changes.")

    def run(self):
        self.root.mainloop()

    def _admin_text(self):
        return "Privilege: Admin/Root ✅" if is_admin() else "Privilege: Standard user ⚠️ (needed to apply firewall)"

    def _build_ui(self):
        top = ttk.Frame(self.root)
        top.pack(fill="x", padx=10, pady=8)

        title = ttk.Label(top, text="RiskShield", font=("Segoe UI", 16, "bold"))
        title.pack(side="left")

        self.admin_label = ttk.Label(top, text=self._admin_text(), foreground="#444")
        self.admin_label.pack(side="right")

        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=10, pady=10)

        self.tab_scan = ttk.Frame(self.nb)
        self.tab_findings = ttk.Frame(self.nb)
        self.tab_firewall = ttk.Frame(self.nb)
        self.tab_reports = ttk.Frame(self.nb)

        self.nb.add(self.tab_scan, text="Scan")
        self.nb.add(self.tab_findings, text="Findings")
        self.nb.add(self.tab_firewall, text="Firewall")
        self.nb.add(self.tab_reports, text="Reports")

        self._build_scan_tab()
        self._build_findings_tab()
        self._build_firewall_tab()
        self._build_reports_tab()

        bottom = ttk.Frame(self.root)
        bottom.pack(fill="x", side="bottom")

        self.progress = ttk.Progressbar(bottom, mode="determinate", maximum=100)
        self.progress.pack(side="left", fill="x", expand=True, padx=8, pady=6)

        self.status = ttk.Label(bottom, text="Ready.", anchor="w")
        self.status.pack(side="right", padx=8)

    def _build_scan_tab(self):
        frm = self.tab_scan
        btns = ttk.Frame(frm)
        btns.pack(fill="x", padx=10, pady=10)

        self.btn_scan = ttk.Button(btns, text="Start Scan", command=self.start_scan)
        self.btn_scan.pack(side="left")

        self.scan_info = tk.Text(frm, height=24, wrap="word")
        self.scan_info.pack(fill="both", expand=True, padx=10, pady=10)
        self.scan_info.insert("end", "Click 'Start Scan' to analyze this system.\n")

    def _build_findings_tab(self):
        frm = self.tab_findings
        cols = ("Risk", "Severity", "Evidence", "Recommendation")
        self.tree = ttk.Treeview(frm, columns=cols, show="headings", height=18)
        for c in cols:
            self.tree.heading(c, text=c)
            self.tree.column(c, width=240 if c != "Evidence" else 320, anchor="w")
        self.tree.pack(fill="both", expand=True, padx=10, pady=10)

        hint = ttk.Label(frm, text="Tip: Export a report from Reports tab.", foreground="#555")
        hint.pack(anchor="w", padx=10, pady=(0, 10))

    def _build_firewall_tab(self):
        frm = self.tab_firewall
        top = ttk.Frame(frm)
        top.pack(fill="x", padx=10, pady=10)

        self.dry_run_var = tk.BooleanVar(value=True)
        self.chk_dry = ttk.Checkbutton(top, text="DRY RUN (default ON) — preview only", variable=self.dry_run_var)
        self.chk_dry.pack(side="left")

        self.btn_preview = ttk.Button(top, text="Preview Firewall Changes", command=self.preview_firewall)
        self.btn_preview.pack(side="left", padx=8)

        self.btn_apply = ttk.Button(top, text="Apply", command=self.apply_firewall)
        self.btn_apply.pack(side="left", padx=8)

        self.btn_revert = ttk.Button(top, text="Revert", command=self.revert_firewall)
        self.btn_revert.pack(side="left", padx=8)

        opts = ttk.LabelFrame(frm, text="Hardening options (tick to include)")
        opts.pack(fill="x", padx=10, pady=6)

        self.opt_block_rdp = tk.BooleanVar(value=True)
        self.opt_block_smb = tk.BooleanVar(value=False)
        self.opt_default_deny = tk.BooleanVar(value=False)

        ttk.Checkbutton(opts, text="Block inbound RDP (3389)", variable=self.opt_block_rdp).grid(row=0, column=0, sticky="w", padx=8, pady=6)
        ttk.Checkbutton(opts, text="Block inbound SMB (445)", variable=self.opt_block_smb).grid(row=0, column=1, sticky="w", padx=8, pady=6)
        ttk.Checkbutton(opts, text="Default deny inbound (WARNING: can break access)", variable=self.opt_default_deny).grid(row=1, column=0, sticky="w", padx=8, pady=6)

        ttk.Label(opts, text="Allow inbound SSH only from allowlist (comma-separated IP/CIDR):").grid(row=2, column=0, sticky="w", padx=8, pady=6)
        self.ssh_allowlist = ttk.Entry(opts, width=70)
        self.ssh_allowlist.grid(row=2, column=1, sticky="w", padx=8, pady=6)

        self.fw_preview = tk.Text(frm, height=18, wrap="word")
        self.fw_preview.pack(fill="both", expand=True, padx=10, pady=10)
        self.fw_preview.insert("end", "Preview will show exact commands that would run.\n")

    def _build_reports_tab(self):
        frm = self.tab_reports
        top = ttk.Frame(frm)
        top.pack(fill="x", padx=10, pady=10)

        self.btn_export = ttk.Button(top, text="Export Report (JSON + HTML)", command=self.export_report)
        self.btn_export.pack(side="left")

        self.report_path_lbl = ttk.Label(top, text=f"Output folder: {self.output_dir}", foreground="#555")
        self.report_path_lbl.pack(side="left", padx=10)

        self.report_box = tk.Text(frm, height=26, wrap="word")
        self.report_box.pack(fill="both", expand=True, padx=10, pady=10)
        self.report_box.insert("end", "Export will write ./output/report.json and ./output/report.html\n")

    def _set_status(self, msg: str):
        self.status.config(text=msg)
        self.root.update_idletasks()

    def _set_progress(self, pct: int, msg: str):
        self.progress["value"] = max(0, min(100, int(pct)))
        self._set_status(msg)

    def start_scan(self):
        self.btn_scan.config(state="disabled")
        self._set_progress(0, "Starting scan...")
        self.scan_info.delete("1.0", "end")
        self.scan_info.insert("end", "Scanning...\n")

        def worker():
            try:
                bundle = run_scan(progress_cb=self._set_progress)
                risks = build_risk_register(bundle)

                self.scan_bundle = bundle
                self.risk_register = risks

                self._render_scan_summary()
                self._render_findings()
                self._set_progress(100, "Scan complete.")
            finally:
                self.btn_scan.config(state="normal")
                self.admin_label.config(text=self._admin_text())

        threading.Thread(target=worker, daemon=True).start()

    def _render_scan_summary(self):
        b = self.scan_bundle or {}
        meta = b.get("meta", {})
        errs = b.get("errors", [])
        signals = b.get("signals", {})

        self.scan_info.delete("1.0", "end")
        self.scan_info.insert("end", f"Scan time: {meta.get('ts')}\n")
        self.scan_info.insert("end", f"OS: {meta.get('os')} ({meta.get('platform')})\n")
        self.scan_info.insert("end", f"Hostname: {meta.get('hostname')}\n\n")

        if errs:
            self.scan_info.insert("end", "Warnings/Errors:\n")
            for e in errs:
                self.scan_info.insert("end", f"  - {e}\n")
            self.scan_info.insert("end", "\n")

        acc = signals.get("accounts", {})
        ports = signals.get("listening_ports", {}).get("listener_ports") or signals.get("listening_ports", {}).get("tcp_listener_ports") or []
        self.scan_info.insert("end", f"Admin-equivalent accounts (count): {acc.get('admins_count', 'unknown')}\n")
        self.scan_info.insert("end", f"Listening ports (sample): {ports[:25]}\n\n")
        self.scan_info.insert("end", f"Risks generated: {len(self.risk_register)}\n")

    def _render_findings(self):
        for row in self.tree.get_children():
            self.tree.delete(row)

        for r in self.risk_register:
            evid = "; ".join((r.get("evidence") or [])[:3])
            rec = (r.get("recommendation") or "")
            self.tree.insert("", "end", values=(r.get("title"), f"{r.get('severity_label')} ({r.get('severity_score')})", evid, rec))

    def _collect_fw_options(self):
        return {
            "block_rdp": bool(self.opt_block_rdp.get()),
            "block_smb": bool(self.opt_block_smb.get()),
            "allow_ssh_allowlist": self.ssh_allowlist.get().strip(),
            "default_deny_inbound": bool(self.opt_default_deny.get()),
        }

    def _build_firewall_plan(self, opts):
        if is_windows():
            plan = self.wfw.build_plan(opts)
            plan["backend"] = "netsh"
            return plan
        if is_linux():
            return self.lfw.build_plan(opts)
        return {"platform": "unsupported", "backend": "none", "apply_cmds": [], "revert_cmds": [], "notes": ["Unsupported OS."]}

    def _preview_lines(self, plan):
        if is_windows():
            return self.wfw.preview_commands(plan)
        if is_linux():
            return self.lfw.preview_commands(plan)
        return []

    def preview_firewall(self):
        opts = self._collect_fw_options()
        self.firewall_plan = self._build_firewall_plan(opts)

        self.fw_preview.delete("1.0", "end")
        self.fw_preview.insert("end", f"Backend: {self.firewall_plan.get('backend', self.firewall_plan.get('platform'))}\n\n")
        self.fw_preview.insert("end", "Commands (APPLY):\n")
        for line in self._preview_lines(self.firewall_plan):
            self.fw_preview.insert("end", f"  {line}\n")
        self.fw_preview.insert("end", "\nNotes:\n")
        for n in self.firewall_plan.get("notes", []):
            self.fw_preview.insert("end", f"  - {n}\n")

        log_action("firewall_preview", {"opts": opts, "backend": self.firewall_plan.get("backend", "windows")})
        self._set_status("Firewall preview ready.")

    def apply_firewall(self):
        if self.dry_run_var.get():
            messagebox.showinfo("DRY RUN", "DRY RUN is ON — no commands will be applied.\nTurn OFF DRY RUN to apply.")
            return

        if not is_admin():
            messagebox.showwarning("Insufficient Privilege", "Applying firewall changes requires Admin/Root.\n\nRun as Administrator (Windows) or with sudo (Linux).")
            return

        if not self.firewall_plan:
            self.preview_firewall()

        if self.opt_default_deny.get():
            ok = messagebox.askyesno(
                "WARNING: Default Deny Inbound",
                "You selected 'Default deny inbound'. This can break remote access (RDP/SSH/services).\n\nApply anyway?"
            )
            if not ok:
                return

        ok = messagebox.askyesno("Confirm Apply", "Apply the previewed firewall changes now?\n\nChanges will be logged and can be reverted using the saved snapshot.")
        if not ok:
            return

        self._set_status("Applying firewall changes...")
        if is_windows():
            res = self.wfw.apply(self.firewall_plan, self.output_dir)
        elif is_linux():
            res = self.lfw.apply(self.firewall_plan, self.output_dir)
        else:
            res = {"ok": False, "error": "Unsupported OS"}

        self._render_fw_results(res)
        self._set_status("Firewall apply done." if res.get("ok") else "Firewall apply finished with errors.")

    def revert_firewall(self):
        if not is_admin():
            messagebox.showwarning("Insufficient Privilege", "Reverting firewall changes requires Admin/Root.")
            return

        ok = messagebox.askyesno("Confirm Revert", "Revert using the last saved firewall snapshot in ./output/?")
        if not ok:
            return

        self._set_status("Reverting firewall changes...")
        try:
            if is_windows():
                res = self.wfw.revert(self.output_dir)
            elif is_linux():
                res = self.lfw.revert(self.output_dir)
            else:
                res = {"ok": False, "error": "Unsupported OS"}
        except Exception as e:
            res = {"ok": False, "error": str(e)}

        self._render_fw_results(res, revert=True)
        self._set_status("Firewall revert done." if res.get("ok") else "Firewall revert finished with errors.")

    def _render_fw_results(self, res, revert=False):
        self.fw_preview.insert("end", "\n\n--- RESULT ---\n")
        if res.get("error"):
            self.fw_preview.insert("end", f"Error: {res['error']}\n")
            return
        self.fw_preview.insert("end", f"{'REVERT' if revert else 'APPLY'} OK: {res.get('ok')}\n")
        for r in res.get("results", []):
            cmd = " ".join(r.get("cmd", []))
            self.fw_preview.insert("end", f"  cmd: {cmd}\n")
            self.fw_preview.insert("end", f"    rc: {r.get('rc')}\n")
            if r.get("out"):
                self.fw_preview.insert("end", f"    out: {r.get('out')[:300]}\n")
            if r.get("err"):
                self.fw_preview.insert("end", f"    err: {r.get('err')[:300]}\n")

    def export_report(self):
        if not self.scan_bundle:
            messagebox.showinfo("No scan", "Run a scan first.")
            return

        fw_snap = None
        try:
            if is_windows():
                p = os.path.join(self.output_dir, self.wfw.SNAPSHOT_FILE)
                if os.path.exists(p):
                    fw_snap = safe_read_json(p)
            elif is_linux():
                p = os.path.join(self.output_dir, self.lfw.SNAPSHOT_FILE)
                if os.path.exists(p):
                    fw_snap = safe_read_json(p)
        except Exception:
            fw_snap = None

        paths = write_outputs(self.output_dir, self.scan_bundle, self.risk_register, fw_snap)
        self.report_box.delete("1.0", "end")
        self.report_box.insert("end", "Export complete.\n\n")
        self.report_box.insert("end", f"JSON: {paths['json']}\n")
        self.report_box.insert("end", f"HTML: {paths['html']}\n")
        self.report_box.insert("end", "\nActivity log: ./output/activity.log\n")
        self._set_status("Report exported.")
