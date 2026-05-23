import html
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
