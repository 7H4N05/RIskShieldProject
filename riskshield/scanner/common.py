import platform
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
