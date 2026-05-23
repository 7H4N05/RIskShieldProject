from typing import Any, Dict, List, Optional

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
