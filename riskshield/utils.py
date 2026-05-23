import json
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
