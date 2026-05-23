from typing import Any, Dict, List, Optional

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
