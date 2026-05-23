import re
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
