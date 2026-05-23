from typing import Any, Dict, List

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
