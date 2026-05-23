import re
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
