#!/usr/bin/env python3
"""
RiskShield MVP bootstrapper
- Creates ./riskshield project with full source code
- No external deps
Usage:
  python setup_riskshield.py
Then:
  cd riskshield
  python main.py
"""
from __future__ import annotations
import os
import sys
from pathlib import Path
import textwrap

ROOT = Path.cwd() / "riskshield"

FILES: dict[str, str] = {}

FILES["main.py"] = r'''from gui import RiskShieldApp

def main():
    app = RiskShieldApp()
    app.run()

if __name__ == "__main__":
    main()
'''

FILES["utils.py"] = r'''import json
import os
import platform
import subprocess
import sys
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple


TOOL_NAME = "RiskShield"
TOOL_VERSION = "0.1.0"
OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "output")


def ensure_output_dir() -> str:
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    return OUTPUT_DIR


def now_iso() -> str:
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def activity_log_path() -> str:
    ensure_output_dir()
    return os.path.join(OUTPUT_DIR, "activity.log")


def log_action(action: str, details: Optional[Dict[str, Any]] = None) -> None:
    line = {
        "ts": now_iso(),
        "action": action,
        "details": details or {}
    }
    p = activity_log_path()
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(line, ensure_ascii=False) + "\n")


def is_windows() -> bool:
    return platform.system().lower().startswith("win")


def is_linux() -> bool:
    return platform.system().lower() == "linux"


def is_admin() -> bool:
    """
    Least privilege: detect whether we can apply firewall changes.
    - Windows: check admin via 'net session' (requires elevation).
    - Linux: check euid==0.
    """
    if is_windows():
        try:
            cp = subprocess.run(
                ["cmd.exe", "/c", "net", "session"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=8,
                text=True
            )
            return cp.returncode == 0
        except Exception:
            return False
    else:
        try:
            return os.geteuid() == 0
        except Exception:
            return False


def run_cmd(cmd: List[str], timeout: int = 20) -> Tuple[int, str, str]:
    """
    Safe command runner: no shell by default. Captures stdout/stderr.
    """
    try:
        cp = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            text=True,
            shell=False
        )
        return cp.returncode, cp.stdout.strip(), cp.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", f"Timeout after {timeout}s"
    except FileNotFoundError:
        return 127, "", "Command not found"
    except Exception as e:
        return 1, "", f"Error: {e}"


def which_exists(binary: str) -> bool:
    paths = os.environ.get("PATH", "").split(os.pathsep)
    exts = [""]
    if is_windows():
        exts = os.environ.get("PATHEXT", ".EXE;.BAT;.CMD").split(";")
    for p in paths:
        for ext in exts:
            cand = os.path.join(p, binary + ext)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return True
    return False


def severity_label(score_0_10: float) -> str:
    s = float(score_0_10)
    if s >= 9.0:
        return "Critical"
    if s >= 7.0:
        return "High"
    if s >= 4.0:
        return "Medium"
    return "Low"


def safe_write_json(path: str, obj: Any) -> None:
    ensure_output_dir()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)


def safe_read_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def human_uptime(seconds: int) -> str:
    if seconds < 0:
        return "unknown"
    m, s = divmod(seconds, 60)
    h, m = divmod(m, 60)
    d, h = divmod(h, 24)
    parts = []
    if d:
        parts.append(f"{d}d")
    if h:
        parts.append(f"{h}h")
    if m:
        parts.append(f"{m}m")
    if not parts:
        parts.append(f"{s}s")
    return " ".join(parts)


# -------- unit-test-like helpers (simple parsing sanity) --------

def _test_severity_label() -> None:
    assert severity_label(0) == "Low"
    assert severity_label(4) == "Medium"
    assert severity_label(7) == "High"
    assert severity_label(9) == "Critical"


def run_self_tests() -> List[str]:
    failed = []
    try:
        _test_severity_label()
    except Exception as e:
        failed.append(f"severity_label: {e}")
    return failed
'''

FILES["reporting.py"] = r'''import html
import os
from typing import Any, Dict, List, Optional

from utils import ensure_output_dir, safe_write_json, now_iso, TOOL_NAME, TOOL_VERSION, log_action


def write_outputs(output_dir: str, scan_bundle: Dict[str, Any], risks: List[Dict[str, Any]], firewall_snapshot: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    """
    Writes:
      ./output/report.json
      ./output/report.html
    """
    ensure_output_dir()
    report = {
        "meta": {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "generated_ts": now_iso(),
            "scan_meta": scan_bundle.get("meta", {}),
        },
        "scan": scan_bundle,
        "risk_register": risks,
        "firewall_snapshot": firewall_snapshot,
    }

    json_path = os.path.join(output_dir, "report.json")
    html_path = os.path.join(output_dir, "report.html")

    safe_write_json(json_path, report)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(render_html(report))

    log_action("report_export", {"json": json_path, "html": html_path})
    return {"json": json_path, "html": html_path}


def render_html(report: Dict[str, Any]) -> str:
    meta = report.get("meta", {})
    scan_meta = meta.get("scan_meta", {})
    risks = report.get("risk_register", [])

    def esc(x: Any) -> str:
        return html.escape(str(x))

    rows = []
    for r in risks:
        evid = "<br/>".join(esc(e) for e in (r.get("evidence") or []))
        rows.append(
            "<tr>"
            f"<td>{esc(r.get('id'))}</td>"
            f"<td>{esc(r.get('title'))}</td>"
            f"<td>{esc(r.get('severity_label'))} ({esc(r.get('severity_score'))})</td>"
            f"<td>{esc(r.get('description'))}</td>"
            f"<td>{evid}</td>"
            f"<td>{esc(r.get('recommendation'))}</td>"
            "</tr>"
        )

    return f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8"/>
  <title>RiskShield Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 20px; }}
    .meta {{ margin-bottom: 16px; padding: 12px; background: #f5f5f5; border-radius: 8px; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ border: 1px solid #ddd; padding: 8px; vertical-align: top; }}
    th {{ background: #fafafa; }}
    .small {{ color: #555; font-size: 12px; }}
  </style>
</head>
<body>
  <h1>RiskShield Report</h1>
  <div class="meta">
    <div><b>Tool:</b> {esc(meta.get("tool"))} v{esc(meta.get("version"))}</div>
    <div><b>Generated:</b> {esc(meta.get("generated_ts"))}</div>
    <div><b>OS:</b> {esc(scan_meta.get("os"))} ({esc(scan_meta.get("platform"))})</div>
    <div><b>Hostname:</b> {esc(scan_meta.get("hostname"))}</div>
    <div class="small">Note: Findings are best-effort signals. Review evidence before making changes.</div>
  </div>

  <h2>Risk Register</h2>
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Risk</th>
        <th>Severity</th>
        <th>Description</th>
        <th>Evidence</th>
        <th>Recommendation</th>
      </tr>
    </thead>
    <tbody>
      {''.join(rows) if rows else '<tr><td colspan="6">No risks generated.</td></tr>'}
    </tbody>
  </table>
</body>
</html>
"""
'''

FILES["risk_engine.py"] = r'''from typing import Any, Dict, List, Optional

from utils import severity_label


def build_risk_register(scan_bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Convert scan signals into a structured risk register.
    Important: No malware claims. "Suspicious service state" here means "unknown/unverified"
    or "non-standard" entries that need review.
    """
    signals = scan_bundle.get("signals", {})
    risks: List[Dict[str, Any]] = []

    listening_ports = signals.get("listening_ports", {})
    ports = set(listening_ports.get("listener_ports", []) or listening_ports.get("tcp_listener_ports", []) or [])
    os_name = (scan_bundle.get("meta", {}).get("os") or "").lower()

    # --- Risk: Exposed Remote Admin Port (based on listening ports only) ---
    if 3389 in ports:
        score = 8.5
        risks.append(_risk(
            "RSK-001",
            "Exposed Remote Admin Port (RDP listening)",
            score,
            "RDP (TCP/3389) appears to be listening on this host. If reachable from untrusted networks, this increases remote attack surface.",
            evidence=[f"Listening port detected: 3389/TCP"],
            recommendation="If RDP is not required, disable it. If required, restrict inbound access via firewall allowlist, use strong authentication, and limit exposure to trusted networks/VPN."
        ))

    if 22 in ports:
        score = 6.5
        risks.append(_risk(
            "RSK-002",
            "Remote Admin Port (SSH listening)",
            score,
            "SSH (TCP/22) appears to be listening on this host. If reachable from untrusted networks, restrict access and harden authentication.",
            evidence=[f"Listening port detected: 22/TCP"],
            recommendation="Restrict SSH to a trusted allowlist, disable password auth where feasible, and enforce strong key-based authentication."
        ))

    if 445 in ports:
        score = 7.5
        risks.append(_risk(
            "RSK-003",
            "SMB Port Exposed (TCP/445 listening)",
            score,
            "SMB (TCP/445) appears to be listening. Exposure beyond trusted LANs can increase risk.",
            evidence=[f"Listening port detected: 445/TCP"],
            recommendation="If SMB sharing is not required, block inbound 445. If required, restrict to trusted subnets and ensure SMB is patched and configured securely."
        ))

    # --- Risk: Firewall disabled / inactive (best-effort) ---
    sec = signals.get("security", {}) or {}
    if "windows" in os_name:
        wf = (sec.get("windows_firewall_profiles") or {})
        disabled_profiles = []
        for prof, kv in wf.items():
            # netsh key often: "State" : "ON/OFF"
            state = (kv.get("State") or "").strip().lower()
            if state in ("off", "disabled"):
                disabled_profiles.append(prof)
        if disabled_profiles:
            score = 9.2
            risks.append(_risk(
                "RSK-010",
                "Windows Firewall Disabled (one or more profiles)",
                score,
                "Windows Firewall appears disabled for one or more profiles. This reduces host-level network protection.",
                evidence=[f"Disabled profiles: {', '.join(disabled_profiles)}"],
                recommendation="Enable Windows Firewall profiles and review inbound rules. Use least-necessary inbound exposure."
            ))
    else:
        ufw = (sec.get("ufw") or {}).get("raw") if isinstance(sec.get("ufw"), dict) else None
        firewalld = sec.get("firewalld") or {}
        fw_inactive = False
        evid = []
        if ufw and "Status: inactive" in ufw:
            fw_inactive = True
            evid.append("ufw status: inactive")
        if isinstance(firewalld, dict) and (firewalld.get("state") == "not running"):
            fw_inactive = True
            evid.append("firewalld state: not running")
        if fw_inactive:
            score = 8.8
            risks.append(_risk(
                "RSK-011",
                "Host Firewall Not Active (best-effort detection)",
                score,
                "A host firewall does not appear to be active (ufw/firewalld). This may increase exposure if the host is network-reachable.",
                evidence=evid or ["No active firewall signal detected"],
                recommendation="Enable and configure a host firewall (ufw or firewalld). Start with a default-deny inbound posture if safe for your environment."
            ))

    # --- Risk: High privilege accounts count ---
    accounts = signals.get("accounts", {}) or {}
    admins_count = int(accounts.get("admins_count") or 0)
    if admins_count >= 5:
        score = 7.2
        risks.append(_risk(
            "RSK-020",
            "High Privilege Accounts Count",
            score,
            "A higher number of privileged/admin accounts can increase risk if accounts are not strictly managed.",
            evidence=[f"Admin-equivalent accounts (count): {admins_count}"],
            recommendation="Review admin group membership; remove unnecessary privileged accounts; enforce MFA/strong auth and auditing for admin accounts."
        ))
    elif admins_count >= 2:
        score = 5.0
        risks.append(_risk(
            "RSK-021",
            "Multiple Privileged Accounts",
            score,
            "Multiple privileged/admin accounts were detected. Ensure all are required and secured.",
            evidence=[f"Admin-equivalent accounts (count): {admins_count}"],
            recommendation="Validate necessity of each privileged account; use least privilege and strong authentication."
        ))

    # --- Risk: Outdated OS indicator (best-effort) ---
    os_info = (signals.get("os_info") or {})
    os_release = os_info.get("os_release") if isinstance(os_info, dict) else {}
    if isinstance(os_release, dict):
        # Very mild heuristic: if distro ID is EOL-ish keywords; no strict claims.
        name = (os_release.get("PRETTY_NAME") or os_release.get("NAME") or "").lower()
        if any(k in name for k in ["ubuntu 18.04", "debian 9", "centos linux 7", "fedora 3", "kali 2020"]):
            score = 6.8
            risks.append(_risk(
                "RSK-030",
                "Potentially Outdated OS (heuristic)",
                score,
                "The OS version string suggests it may be older. This is a heuristic signal, not a definitive EOL determination.",
                evidence=[f"OS release: {os_release.get('PRETTY_NAME') or os_release.get('NAME') or 'unknown'}"],
                recommendation="Confirm OS support status and patch level. If EOL or near-EOL, plan an upgrade and ensure security updates are applied."
            ))

    # --- Risk: “Suspicious service state” (review list; no malware claims) ---
    services = signals.get("services", {}) or {}
    sample = services.get("running_sample") or []
    if sample and len(sample) >= 60:
        score = 4.5
        risks.append(_risk(
            "RSK-040",
            "Large Number of Running Services (review recommended)",
            score,
            "A larger set of running services can increase attack surface. This does not imply malicious activity; it indicates a need for review.",
            evidence=[f"Running services sample size: {len(sample)} (shown subset)"],
            recommendation="Review running services; disable/stop unnecessary services; ensure required services are patched and configured securely."
        ))

    return sorted(risks, key=lambda r: r["severity_score"], reverse=True)


def _risk(rid: str, title: str, score: float, description: str, evidence: list[str], recommendation: str, references: Optional[list[str]] = None) -> Dict[str, Any]:
    return {
        "id": rid,
        "title": title,
        "severity_score": round(float(score), 1),
        "severity_label": severity_label(score),
        "description": description,
        "evidence": evidence or [],
        "recommendation": recommendation,
        "references": references or [],
    }
'''

FILES["gui.py"] = r'''import os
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
'''

# scanner package
FILES["scanner/__init__.py"] = r'''from .common import run_scan

__all__ = ["run_scan"]
'''

FILES["scanner/common.py"] = r'''import platform
from typing import Any, Dict

from utils import is_linux, is_windows, log_action, now_iso, TOOL_NAME, TOOL_VERSION
from scanner.windows import WindowsScanner
from scanner.linux import LinuxScanner


def run_scan(progress_cb=None) -> Dict[str, Any]:
    log_action("scan_start", {"tool": TOOL_NAME, "version": TOOL_VERSION})
    if progress_cb:
        progress_cb(0, "Preparing scan...")

    if is_windows():
        scanner = WindowsScanner(progress_cb=progress_cb)
    elif is_linux():
        scanner = LinuxScanner(progress_cb=progress_cb)
    else:
        scanner = None

    bundle: Dict[str, Any] = {
        "meta": {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "ts": now_iso(),
            "platform": platform.platform(),
            "os": platform.system(),
            "hostname": platform.node(),
        },
        "signals": {},
        "raw": {},
        "errors": [],
    }

    if scanner is None:
        bundle["errors"].append("Unsupported OS for deep scan (Windows/Linux supported).")
        if progress_cb:
            progress_cb(100, "Scan finished (unsupported OS).")
        log_action("scan_end", {"status": "unsupported"})
        return bundle

    try:
        out = scanner.scan()
        bundle["signals"] = out.get("signals", {})
        bundle["raw"] = out.get("raw", {})
        bundle["errors"] = out.get("errors", [])
    except Exception as e:
        bundle["errors"].append(f"Scan failed: {e}")

    if progress_cb:
        progress_cb(100, "Scan complete.")
    log_action("scan_end", {"status": "ok" if not bundle["errors"] else "partial", "errors": bundle["errors"]})
    return bundle
'''

FILES["scanner/windows.py"] = r'''import re
from typing import Any, Dict, List, Optional, Tuple

from utils import run_cmd, which_exists


class WindowsScanner:
    def __init__(self, progress_cb=None):
        self.progress_cb = progress_cb
        self.errors: List[str] = []
        self.raw: Dict[str, Any] = {}
        self.signals: Dict[str, Any] = {}

    def _p(self, pct: int, msg: str) -> None:
        if self.progress_cb:
            self.progress_cb(pct, msg)

    def scan(self) -> Dict[str, Any]:
        self._p(5, "Collecting OS info...")
        self._os_info()

        self._p(15, "Collecting uptime...")
        self._uptime()

        self._p(25, "Enumerating local users/admin group...")
        self._users_and_admins()

        self._p(40, "Summarizing running services...")
        self._services()

        self._p(55, "Checking listening ports...")
        self._listening_ports()

        self._p(70, "Summarizing installed software (best-effort)...")
        self._installed_software()

        self._p(85, "Checking Windows security posture...")
        self._security_posture()

        return {"signals": self.signals, "raw": self.raw, "errors": self.errors}

    def _os_info(self) -> None:
        rc, out, err = run_cmd(["cmd.exe", "/c", "ver"], timeout=10)
        self.raw["os_ver"] = out or err
        self.signals["os_info"] = {"ver": out or "unknown", "rc": rc}

    def _uptime(self) -> None:
        if which_exists("wmic"):
            rc, out, err = run_cmd(["cmd.exe", "/c", "wmic os get lastbootuptime /value"], timeout=12)
            self.raw["lastboot_wmic"] = out or err
            lastboot = self._parse_wmic_lastboot(out)
            self.signals["uptime"] = {"last_boot": lastboot, "method": "wmic", "rc": rc}
        else:
            ps = "(get-date) - (gcim Win32_OperatingSystem).LastBootUpTime | % TotalSeconds"
            rc, out, err = run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=12)
            self.raw["uptime_ps"] = out or err
            try:
                seconds = int(float(out.strip()))
            except Exception:
                seconds = -1
            self.signals["uptime"] = {"seconds": seconds, "method": "powershell", "rc": rc}

    def _parse_wmic_lastboot(self, text: str) -> Optional[str]:
        m = re.search(r"LastBootUpTime=(\d{14})\.", text or "")
        if not m:
            return None
        return m.group(1)

    def _users_and_admins(self) -> None:
        rc_u, out_u, err_u = run_cmd(["cmd.exe", "/c", "net user"], timeout=12)
        self.raw["net_user"] = out_u or err_u
        users = self._parse_net_user(out_u)

        rc_a, out_a, err_a = run_cmd(["cmd.exe", "/c", "net localgroup administrators"], timeout=12)
        self.raw["net_localgroup_admins"] = out_a or err_a
        admins = self._parse_net_localgroup(out_a)

        self.signals["accounts"] = {
            "users_count": len(users),
            "users_sample": users[:30],
            "admins_count": len(admins),
            "admins": admins,
            "rc_users": rc_u,
            "rc_admins": rc_a,
        }

    def _parse_net_user(self, text: str) -> List[str]:
        lines = (text or "").splitlines()
        names: List[str] = []
        capture = False
        for ln in lines:
            if "----" in ln:
                capture = True
                continue
            if capture:
                if "The command completed successfully" in ln:
                    break
                names.extend([x.strip() for x in ln.split() if x.strip()])
        return [n for n in names if n]

    def _parse_net_localgroup(self, text: str) -> List[str]:
        lines = (text or "").splitlines()
        members: List[str] = []
        capture = False
        for ln in lines:
            if "----" in ln:
                capture = True
                continue
            if capture:
                if "The command completed successfully" in ln:
                    break
                ln = ln.strip()
                if ln:
                    members.append(ln)
        return members

    def _services(self) -> None:
        ps = "Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object -First 80 Name,DisplayName"
        rc, out, err = run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=18)
        self.raw["services_running"] = out or err
        services = self._parse_ps_table(out)
        self.signals["services"] = {
            "running_count_est": len(services),
            "running_sample": services,
            "rc": rc,
        }

    def _parse_ps_table(self, text: str) -> List[Dict[str, str]]:
        rows = []
        lines = (text or "").splitlines()
        for ln in lines:
            ln = ln.rstrip()
            if not ln or ln.strip().startswith("Name") or set(ln.strip()) == {"-"}:
                continue
            parts = re.split(r"\s{2,}", ln.strip(), maxsplit=1)
            if len(parts) == 2:
                rows.append({"name": parts[0], "display": parts[1]})
            elif len(parts) == 1:
                rows.append({"name": parts[0], "display": ""})
        return rows

    def _listening_ports(self) -> None:
        rc, out, err = run_cmd(["cmd.exe", "/c", "netstat -ano -p tcp"], timeout=20)
        self.raw["netstat_tcp"] = out or err
        ports = self._parse_netstat_listeners(out)
        self.signals["listening_ports"] = {
            "tcp_listeners": ports[:200],
            "tcp_listener_ports": sorted({p["local_port"] for p in ports if p.get("local_port")}),
            "rc": rc,
        }

    def _parse_netstat_listeners(self, text: str) -> List[Dict[str, Any]]:
        listeners = []
        for ln in (text or "").splitlines():
            ln = ln.strip()
            if not ln.startswith("TCP"):
                continue
            parts = re.split(r"\s+", ln)
            if len(parts) < 5:
                continue
            local = parts[1]
            state = parts[3]
            pid = parts[4] if len(parts) >= 5 else ""
            if state.upper() != "LISTENING":
                continue
            host, port = self._split_host_port(local)
            listeners.append({"local_host": host, "local_port": port, "pid": pid})
        return listeners

    def _split_host_port(self, hp: str) -> Tuple[str, int]:
        if hp.count(":") >= 1:
            host, port_s = hp.rsplit(":", 1)
            try:
                return host, int(port_s)
            except Exception:
                return host, -1
        return hp, -1

    def _installed_software(self) -> None:
        ps = r"""
$paths = @(
 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$items = foreach ($p in $paths) { Get-ItemProperty $p -ErrorAction SilentlyContinue }
$items | Where-Object { $_.DisplayName } |
 Select-Object -First 120 DisplayName,DisplayVersion,Publisher |
 Format-Table -HideTableHeaders
"""
        rc, out, err = run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=25)
        self.raw["installed_software"] = out or err
        sw = self._parse_installed_sw(out)
        self.signals["installed_software"] = {
            "count_est": len(sw),
            "sample": sw,
            "rc": rc,
        }

    def _parse_installed_sw(self, text: str) -> List[Dict[str, str]]:
        rows = []
        for ln in (text or "").splitlines():
            ln = ln.strip()
            if not ln:
                continue
            parts = re.split(r"\s{2,}", ln, maxsplit=2)
            if not parts:
                continue
            d = {"name": parts[0]}
            if len(parts) > 1:
                d["version"] = parts[1]
            if len(parts) > 2:
                d["publisher"] = parts[2]
            rows.append(d)
        return rows

    def _security_posture(self) -> None:
        ps_def = "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled | Format-List"
        rc_d, out_d, err_d = run_cmd(["powershell", "-NoProfile", "-Command", ps_def], timeout=18)
        self.raw["defender_status"] = out_d or err_d
        defender = self._parse_ps_keyvals(out_d)

        rc_f, out_f, err_f = run_cmd(["cmd.exe", "/c", "netsh advfirewall show allprofiles"], timeout=18)
        self.raw["netsh_firewall_profiles"] = out_f or err_f
        fw = self._parse_netsh_profiles(out_f)

        self.signals["security"] = {
            "defender": defender,
            "defender_rc": rc_d,
            "windows_firewall_profiles": fw,
            "firewall_rc": rc_f,
        }

        rc_p, out_p, err_p = run_cmd(["cmd.exe", "/c", "net accounts"], timeout=12)
        self.raw["net_accounts"] = out_p or err_p
        self.signals["password_policy"] = {"raw": out_p[:4000], "rc": rc_p}

    def _parse_ps_keyvals(self, text: str) -> Dict[str, str]:
        d = {}
        for ln in (text or "").splitlines():
            if ":" in ln:
                k, v = ln.split(":", 1)
                d[k.strip()] = v.strip()
        return d

    def _parse_netsh_profiles(self, text: str) -> Dict[str, Any]:
        profiles: Dict[str, Any] = {}
        current = None
        for ln in (text or "").splitlines():
            ln = ln.strip()
            if ln.endswith("Profile Settings"):
                current = ln.replace("Profile Settings", "").strip()
                profiles[current] = {}
            elif current and ":" in ln:
                k, v = ln.split(":", 1)
                profiles[current][k.strip()] = v.strip()
        return profiles
'''

FILES["scanner/linux.py"] = r'''import re
from typing import Any, Dict, List, Optional, Tuple

from utils import run_cmd, which_exists


class LinuxScanner:
    def __init__(self, progress_cb=None):
        self.progress_cb = progress_cb
        self.errors: List[str] = []
        self.raw: Dict[str, Any] = {}
        self.signals: Dict[str, Any] = {}

    def _p(self, pct: int, msg: str) -> None:
        if self.progress_cb:
            self.progress_cb(pct, msg)

    def scan(self) -> Dict[str, Any]:
        self._p(5, "Collecting OS info...")
        self._os_info()

        self._p(15, "Collecting uptime...")
        self._uptime()

        self._p(25, "Enumerating local users/admin group (best-effort)...")
        self._users_and_admins()

        self._p(40, "Summarizing running services...")
        self._services()

        self._p(55, "Checking listening ports...")
        self._listening_ports()

        self._p(70, "Summarizing installed software (best-effort)...")
        self._installed_software()

        self._p(85, "Checking Linux firewall status (ufw/firewalld)...")
        self._security_posture()

        return {"signals": self.signals, "raw": self.raw, "errors": self.errors}

    def _os_info(self) -> None:
        rc, out, err = run_cmd(["uname", "-a"], timeout=8)
        self.raw["uname_a"] = out or err
        osr = {}
        try:
            with open("/etc/os-release", "r", encoding="utf-8") as f:
                for ln in f:
                    ln = ln.strip()
                    if "=" in ln:
                        k, v = ln.split("=", 1)
                        osr[k] = v.strip().strip('"')
        except Exception:
            pass
        self.signals["os_info"] = {"uname": out, "os_release": osr, "rc": rc}

    def _uptime(self) -> None:
        try:
            with open("/proc/uptime", "r", encoding="utf-8") as f:
                s = f.read().split()
            seconds = int(float(s[0]))
        except Exception:
            seconds = -1
        self.signals["uptime"] = {"seconds": seconds, "method": "/proc/uptime"}

    def _users_and_admins(self) -> None:
        users = []
        try:
            with open("/etc/passwd", "r", encoding="utf-8") as f:
                for ln in f:
                    parts = ln.split(":")
                    if len(parts) >= 3:
                        name = parts[0]
                        uid = int(parts[2])
                        users.append({"name": name, "uid": uid})
        except Exception as e:
            self.errors.append(f"Failed to read /etc/passwd: {e}")

        admins = []
        for grp in ("sudo", "wheel"):
            rc, out, err = run_cmd(["getent", "group", grp], timeout=6)
            if rc == 0 and out:
                self.raw[f"getent_group_{grp}"] = out
                parts = out.split(":")
                if len(parts) >= 4 and parts[3].strip():
                    admins.extend([u.strip() for u in parts[3].split(",") if u.strip()])

        self.signals["accounts"] = {
            "users_count": len(users),
            "users_sample": users[:50],
            "admins_count": len(set(admins)),
            "admins": sorted(set(admins)),
        }

    def _services(self) -> None:
        if which_exists("systemctl"):
            rc, out, err = run_cmd(
                ["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"],
                timeout=18
            )
            self.raw["systemctl_services_running"] = out or err
            services = self._parse_systemctl(out)
            self.signals["services"] = {"running_count_est": len(services), "running_sample": services[:120], "rc": rc}
        else:
            rc, out, err = run_cmd(["ps", "-eo", "pid,comm", "--no-headers"], timeout=12)
            self.raw["ps_processes"] = out or err
            procs = [{"pid": ln.split()[0], "name": " ".join(ln.split()[1:])} for ln in out.splitlines()[:120] if ln.strip()]
            self.signals["services"] = {"running_count_est": len(procs), "running_sample": procs, "rc": rc}

    def _parse_systemctl(self, text: str) -> List[Dict[str, str]]:
        rows = []
        for ln in (text or "").splitlines():
            ln = ln.strip()
            if not ln:
                continue
            parts = re.split(r"\s+", ln, maxsplit=4)
            if len(parts) >= 1:
                rows.append({"unit": parts[0]})
        return rows

    def _listening_ports(self) -> None:
        if which_exists("ss"):
            rc, out, err = run_cmd(["ss", "-lntup"], timeout=18)
            self.raw["ss_lntup"] = out or err
            listeners = self._parse_ss(out)
        else:
            rc, out, err = run_cmd(["netstat", "-lntup"], timeout=18)
            self.raw["netstat_lntup"] = out or err
            listeners = self._parse_netstat(out)
        ports = sorted({x["local_port"] for x in listeners if x.get("local_port") is not None})
        self.signals["listening_ports"] = {
            "listeners": listeners[:300],
            "listener_ports": ports,
            "rc": rc
        }

    def _parse_ss(self, text: str) -> List[Dict[str, Any]]:
        rows = []
        for ln in (text or "").splitlines():
            if ln.strip().startswith("Netid") or not ln.strip():
                continue
            parts = re.split(r"\s+", ln.strip())
            if len(parts) < 5:
                continue
            local = parts[4]
            host, port = self._split_host_port(local)
            if port is None:
                continue
            rows.append({"proto": parts[0], "local_host": host, "local_port": port})
        return rows

    def _parse_netstat(self, text: str) -> List[Dict[str, Any]]:
        rows = []
        for ln in (text or "").splitlines():
            ln = ln.strip()
            if ln.startswith("Proto") or not ln:
                continue
            parts = re.split(r"\s+", ln)
            if len(parts) < 4:
                continue
            local = parts[3]
            host, port = self._split_host_port(local)
            if port is None:
                continue
            rows.append({"proto": parts[0], "local_host": host, "local_port": port})
        return rows

    def _split_host_port(self, hp: str) -> Tuple[str, Optional[int]]:
        if hp.count(":") >= 1:
            host, port_s = hp.rsplit(":", 1)
            try:
                return host, int(port_s)
            except Exception:
                return host, None
        return hp, None

    def _installed_software(self) -> None:
        if which_exists("dpkg-query"):
            rc, out, err = run_cmd(["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\n"], timeout=25)
            self.raw["dpkg_query"] = (out or err)[:200000]
            pkgs = []
            for ln in (out or "").splitlines()[:200]:
                if "\t" in ln:
                    n, v = ln.split("\t", 1)
                    pkgs.append({"name": n.strip(), "version": v.strip()})
            self.signals["installed_software"] = {"manager": "dpkg", "count_est": len((out or "").splitlines()), "sample": pkgs, "rc": rc}
        elif which_exists("rpm"):
            rc, out, err = run_cmd(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"], timeout=25)
            self.raw["rpm_qa"] = (out or err)[:200000]
            pkgs = []
            for ln in (out or "").splitlines()[:200]:
                if "\t" in ln:
                    n, v = ln.split("\t", 1)
                    pkgs.append({"name": n.strip(), "version": v.strip()})
            self.signals["installed_software"] = {"manager": "rpm", "count_est": len((out or "").splitlines()), "sample": pkgs, "rc": rc}
        else:
            self.signals["installed_software"] = {"manager": "unknown", "count_est": 0, "sample": [], "rc": 127}
            self.errors.append("No dpkg-query or rpm found; installed software summary unavailable.")

    def _security_posture(self) -> None:
        status = {"ufw": None, "firewalld": None}
        if which_exists("ufw"):
            rc, out, err = run_cmd(["ufw", "status", "verbose"], timeout=15)
            self.raw["ufw_status"] = out or err
            status["ufw"] = {"rc": rc, "raw": (out or err)[:6000]}
        if which_exists("firewall-cmd"):
            rc, out, err = run_cmd(["firewall-cmd", "--state"], timeout=10)
            self.raw["firewalld_state"] = out or err
            status["firewalld"] = {"rc": rc, "state": out.strip() if out else "unknown", "err": err}

        rc, out, err = run_cmd(["sh", "-lc", "chage -l $(whoami) 2>/dev/null | head -n 8"], timeout=10)
        self.raw["password_policy_hint"] = out or err
        self.signals["password_policy"] = {"raw": (out or err)[:2000], "rc": rc}

        self.signals["security"] = status
'''

# firewall package
FILES["firewall/__init__.py"] = r'''from .windows_fw import WindowsFirewallManager
from .linux_fw import LinuxFirewallManager

__all__ = ["WindowsFirewallManager", "LinuxFirewallManager"]
'''

FILES["firewall/windows_fw.py"] = r'''from typing import Any, Dict, List, Optional

from utils import run_cmd, log_action, safe_write_json, safe_read_json, ensure_output_dir


class WindowsFirewallManager:
    SNAPSHOT_FILE = "firewall_snapshot_windows.json"
    RULE_PREFIX = "RiskShield - "

    def __init__(self):
        ensure_output_dir()

    def snapshot_path(self, output_dir: str) -> str:
        return f"{output_dir}/{self.SNAPSHOT_FILE}"

    def build_plan(self, options: Dict[str, Any]) -> Dict[str, Any]:
        cmds_apply: List[List[str]] = []
        cmds_revert: List[List[str]] = []
        created_rule_names: List[str] = []
        prev_policy = self._get_current_policy()

        if options.get("block_rdp"):
            name = self.RULE_PREFIX + "Block RDP 3389 Inbound"
            created_rule_names.append(name)
            cmds_apply.append(["netsh", "advfirewall", "firewall", "add", "rule",
                              f"name={name}", "dir=in", "action=block", "protocol=TCP", "localport=3389"])
            cmds_revert.append(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])

        if options.get("block_smb"):
            name = self.RULE_PREFIX + "Block SMB 445 Inbound"
            created_rule_names.append(name)
            cmds_apply.append(["netsh", "advfirewall", "firewall", "add", "rule",
                              f"name={name}", "dir=in", "action=block", "protocol=TCP", "localport=445"])
            cmds_revert.append(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])

        allowlist = (options.get("allow_ssh_allowlist") or "").strip()
        if allowlist:
            allow_name = self.RULE_PREFIX + "Allow SSH 22 Inbound (Allowlist)"
            block_name = self.RULE_PREFIX + "Block SSH 22 Inbound (All)"
            created_rule_names.extend([allow_name, block_name])

            cmds_apply.append(["netsh", "advfirewall", "firewall", "add", "rule",
                              f"name={allow_name}", "dir=in", "action=allow", "protocol=TCP", "localport=22",
                              f"remoteip={allowlist}"])
            cmds_apply.append(["netsh", "advfirewall", "firewall", "add", "rule",
                              f"name={block_name}", "dir=in", "action=block", "protocol=TCP", "localport=22"])

            cmds_revert.append(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={allow_name}"])
            cmds_revert.append(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={block_name}"])

        if options.get("default_deny_inbound"):
            cmds_apply.append(["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"])
            cmds_revert.append(["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", prev_policy or "allowinbound,allowoutbound"])

        plan = {
            "platform": "windows",
            "apply_cmds": cmds_apply,
            "revert_cmds": cmds_revert,
            "created_rule_names": created_rule_names,
            "prev_policy": prev_policy,
            "notes": [
                "Commands will be run with least privilege; elevation is required to apply.",
                "Revert removes RiskShield-created rules and restores previous default policy (best-effort)."
            ]
        }
        return plan

    def preview_commands(self, plan: Dict[str, Any]) -> List[str]:
        return [" ".join(cmd) for cmd in plan.get("apply_cmds", [])]

    def apply(self, plan: Dict[str, Any], output_dir: str) -> Dict[str, Any]:
        snap = {
            "platform": "windows",
            "created_rule_names": plan.get("created_rule_names", []),
            "prev_policy": plan.get("prev_policy"),
            "revert_cmds": plan.get("revert_cmds", []),
        }
        safe_write_json(self.snapshot_path(output_dir), snap)
        log_action("firewall_apply_start", {"platform": "windows", "rules": snap["created_rule_names"]})

        results = []
        for cmd in plan.get("apply_cmds", []):
            rc, out, err = run_cmd(cmd, timeout=30)
            results.append({"cmd": cmd, "rc": rc, "out": out, "err": err})

        log_action("firewall_apply_end", {"platform": "windows", "results": [{"rc": r["rc"]} for r in results]})
        return {"ok": all(r["rc"] == 0 for r in results), "results": results, "snapshot_file": self.SNAPSHOT_FILE}

    def revert(self, output_dir: str) -> Dict[str, Any]:
        path = self.snapshot_path(output_dir)
        snap = safe_read_json(path)
        log_action("firewall_revert_start", {"platform": "windows"})
        results = []
        for cmd in snap.get("revert_cmds", []):
            rc, out, err = run_cmd(cmd, timeout=30)
            results.append({"cmd": cmd, "rc": rc, "out": out, "err": err})
        log_action("firewall_revert_end", {"platform": "windows", "results": [{"rc": r["rc"]} for r in results]})
        return {"ok": all(r["rc"] == 0 for r in results), "results": results}

    def _get_current_policy(self) -> Optional[str]:
        rc, out, err = run_cmd(["netsh", "advfirewall", "show", "allprofiles"], timeout=18)
        txt = out or ""
        for ln in txt.splitlines():
            if "Firewall Policy" in ln:
                parts = [p for p in ln.split() if p]
                if parts:
                    return parts[-1].strip()
        return None
'''

FILES["firewall/linux_fw.py"] = r'''from typing import Any, Dict, List

from utils import which_exists, run_cmd, safe_write_json, safe_read_json, log_action, ensure_output_dir


class LinuxFirewallManager:
    SNAPSHOT_FILE = "firewall_snapshot_linux.json"

    def __init__(self):
        ensure_output_dir()

    def snapshot_path(self, output_dir: str) -> str:
        return f"{output_dir}/{self.SNAPSHOT_FILE}"

    def detect_backend(self) -> str:
        if which_exists("ufw"):
            return "ufw"
        if which_exists("firewall-cmd"):
            return "firewalld"
        return "none"

    def build_plan(self, options: Dict[str, Any]) -> Dict[str, Any]:
        backend = self.detect_backend()
        if backend == "ufw":
            return self._plan_ufw(options)
        if backend == "firewalld":
            return self._plan_firewalld(options)
        return {
            "platform": "linux",
            "backend": "none",
            "apply_cmds": [],
            "revert_cmds": [],
            "notes": ["No ufw/firewalld detected. RiskShield will not attempt iptables changes. Use recommendations only."]
        }

    def preview_commands(self, plan: Dict[str, Any]) -> List[str]:
        if plan.get("backend") == "none":
            return ["(No supported firewall backend detected — no commands will run.)"]
        return [" ".join(cmd) for cmd in plan.get("apply_cmds", [])]

    def apply(self, plan: Dict[str, Any], output_dir: str) -> Dict[str, Any]:
        if plan.get("backend") == "none":
            return {"ok": False, "results": [], "error": "No supported firewall backend detected."}

        snap = {
            "platform": "linux",
            "backend": plan.get("backend"),
            "revert_cmds": plan.get("revert_cmds", []),
            "prev_defaults": plan.get("prev_defaults"),
            "context": plan.get("context", {}),
        }
        safe_write_json(self.snapshot_path(output_dir), snap)
        log_action("firewall_apply_start", {"platform": "linux", "backend": snap["backend"]})

        results = []
        for cmd in plan.get("apply_cmds", []):
            rc, out, err = run_cmd(cmd, timeout=35)
            results.append({"cmd": cmd, "rc": rc, "out": out, "err": err})

        log_action("firewall_apply_end", {"platform": "linux", "backend": snap["backend"], "results": [{"rc": r["rc"]} for r in results]})
        return {"ok": all(r["rc"] == 0 for r in results), "results": results, "snapshot_file": self.SNAPSHOT_FILE}

    def revert(self, output_dir: str) -> Dict[str, Any]:
        snap = safe_read_json(self.snapshot_path(output_dir))
        log_action("firewall_revert_start", {"platform": "linux", "backend": snap.get("backend")})

        results = []
        for cmd in snap.get("revert_cmds", []):
            rc, out, err = run_cmd(cmd, timeout=35)
            results.append({"cmd": cmd, "rc": rc, "out": out, "err": err})

        log_action("firewall_revert_end", {"platform": "linux", "backend": snap.get("backend"), "results": [{"rc": r["rc"]} for r in results]})
        return {"ok": all(r["rc"] == 0 for r in results), "results": results}

    # ----- UFW -----

    def _ufw_defaults(self) -> Dict[str, str]:
        rc, out, err = run_cmd(["ufw", "status", "verbose"], timeout=15)
        txt = out or ""
        defaults = {}
        for ln in txt.splitlines():
            if ln.strip().startswith("Default:"):
                defaults["raw"] = ln.strip()
        return defaults

    def _plan_ufw(self, options: Dict[str, Any]) -> Dict[str, Any]:
        apply_cmds: List[List[str]] = []
        revert_cmds: List[List[str]] = []
        prev_defaults = self._ufw_defaults()

        if options.get("block_rdp"):
            apply_cmds.append(["ufw", "deny", "in", "3389/tcp"])
            revert_cmds.append(["ufw", "delete", "deny", "in", "3389/tcp"])

        if options.get("block_smb"):
            apply_cmds.append(["ufw", "deny", "in", "445/tcp"])
            revert_cmds.append(["ufw", "delete", "deny", "in", "445/tcp"])

        allowlist = (options.get("allow_ssh_allowlist") or "").strip()
        if allowlist:
            for ip in [x.strip() for x in allowlist.split(",") if x.strip()]:
                apply_cmds.append(["ufw", "allow", "from", ip, "to", "any", "port", "22", "proto", "tcp"])
                revert_cmds.append(["ufw", "delete", "allow", "from", ip, "to", "any", "port", "22", "proto", "tcp"])
            apply_cmds.append(["ufw", "deny", "in", "22/tcp"])
            revert_cmds.append(["ufw", "delete", "deny", "in", "22/tcp"])

        if options.get("default_deny_inbound"):
            apply_cmds.append(["ufw", "default", "deny", "incoming"])
            prev_raw = (prev_defaults.get("raw") or "").lower()
            if "allow (incoming)" in prev_raw:
                revert_cmds.append(["ufw", "default", "allow", "incoming"])
            elif "deny (incoming)" in prev_raw:
                revert_cmds.append(["ufw", "default", "deny", "incoming"])
            else:
                revert_cmds.append(["sh", "-lc", "echo 'RiskShield: previous UFW defaults unknown; please review manually.'"])

        return {
            "platform": "linux",
            "backend": "ufw",
            "apply_cmds": apply_cmds,
            "revert_cmds": revert_cmds,
            "prev_defaults": prev_defaults,
            "context": {},
            "notes": [
                "RiskShield will not auto-enable ufw. If ufw is inactive, enable manually after reviewing rules: sudo ufw enable",
                "Default deny inbound can break access; confirm carefully."
            ]
        }

    # ----- firewalld -----

    def _firewalld_context(self) -> Dict[str, str]:
        rc1, zone, _ = run_cmd(["firewall-cmd", "--get-default-zone"], timeout=10)
        zone = zone.strip() if zone else "public"
        return {"zone": zone}

    def _plan_firewalld(self, options: Dict[str, Any]) -> Dict[str, Any]:
        ctx = self._firewalld_context()
        zone = ctx["zone"]
        apply_cmds: List[List[str]] = []
        revert_cmds: List[List[str]] = []

        def add_rich(rule: str) -> None:
            apply_cmds.append(["firewall-cmd", "--permanent", f"--zone={zone}", f"--add-rich-rule={rule}"])
            revert_cmds.append(["firewall-cmd", "--permanent", f"--zone={zone}", f"--remove-rich-rule={rule}"])

        if options.get("block_rdp"):
            rule = 'rule family="ipv4" port port="3389" protocol="tcp" reject'
            add_rich(rule)

        if options.get("block_smb"):
            rule = 'rule family="ipv4" port port="445" protocol="tcp" reject'
            add_rich(rule)

        allowlist = (options.get("allow_ssh_allowlist") or "").strip()
        if allowlist:
            for ip in [x.strip() for x in allowlist.split(",") if x.strip()]:
                rule_allow = f'rule family="ipv4" source address="{ip}" port port="22" protocol="tcp" accept'
                add_rich(rule_allow)
            rule_block = 'rule family="ipv4" port port="22" protocol="tcp" reject'
            add_rich(rule_block)

        if options.get("default_deny_inbound"):
            apply_cmds.append(["sh", "-lc", "echo 'RiskShield: default-deny inbound on firewalld is environment-specific; review zone target/services manually.'"])
            revert_cmds.append(["sh", "-lc", "echo 'RiskShield: no automatic revert needed for recommendation-only step.'"])

        if any(cmd[0] == "firewall-cmd" for cmd in apply_cmds):
            apply_cmds.append(["firewall-cmd", "--reload"])
            revert_cmds.append(["firewall-cmd", "--reload"])

        return {
            "platform": "linux",
            "backend": "firewalld",
            "apply_cmds": apply_cmds,
            "revert_cmds": revert_cmds,
            "prev_defaults": None,
            "context": ctx,
            "notes": [
                f"Using firewalld default zone: {zone}",
                "Default deny inbound is not automated for firewalld in this MVP; recommendations only."
            ]
        }
'''

def write_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # normalize line endings
    path.write_text(content.replace("\r\n", "\n"), encoding="utf-8")

def main() -> int:
    if ROOT.exists():
        print(f"[!] {ROOT} already exists. Delete/rename it first if you want a fresh setup.")
        return 1

    print(f"[*] Creating project at: {ROOT}")
    ROOT.mkdir(parents=True, exist_ok=True)

    # Create output directory placeholder (runtime)
    (ROOT / "output").mkdir(parents=True, exist_ok=True)

    for rel, content in FILES.items():
        p = ROOT / rel
        write_file(p, content)
        print(f"[+] Wrote {rel}")

    # Quick import check
    print("[*] Quick check: importing RiskShield modules...")
    sys.path.insert(0, str(ROOT))
    try:
        import utils  # noqa
        import scanner  # noqa
        import firewall  # noqa
        import risk_engine  # noqa
        import reporting  # noqa
        print("[+] Imports OK.")
        fails = utils.run_self_tests()
        if fails:
            print("[!] Self-tests reported issues:", fails)
        else:
            print("[+] Self-tests OK.")
    except Exception as e:
        print("[!] Import/self-test failed:", e)
        return 2

    print("\nDone ✅")
    print("Next:")
    print("  cd riskshield")
    print("  python main.py")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
