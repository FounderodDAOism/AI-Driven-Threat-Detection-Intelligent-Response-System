# engines/rules.py
from datetime import datetime
from typing import Optional
from collections import Counter, defaultdict
from .buffer import AlertBuffer
from .models import Finding

# ── Wazuh Rule IDs ────────────────────────────────────────────────────────
# SSH failures      : 5710, 40704
# SSH success       : 5715, 5501, 5502
# Port scan         : 40101, 40102
# Sudo escalation   : 5902, 5903
# New file          : 554
# Suspicious proc   : 5104
# ─────────────────────────────────────────────────────────────────────────


def _ssh_failures(buffer: AlertBuffer) -> list:
    """All SSH authentication failure alerts."""
    return buffer.get_by_rule_id(5710) + buffer.get_by_rule_id(40704)


def _ssh_successes(buffer: AlertBuffer) -> list:
    """All SSH authentication success alerts."""
    return (
        buffer.get_by_rule_id(5715) +
        buffer.get_by_rule_id(5501) +
        buffer.get_by_rule_id(5502)
    )


def _port_scans(buffer: AlertBuffer) -> list:
    """All port scan alerts."""
    return buffer.get_by_rule_id(40101) + buffer.get_by_rule_id(40102)


def _escalations(buffer: AlertBuffer) -> list:
    """All privilege escalation alerts."""
    return buffer.get_by_rule_id(5902) + buffer.get_by_rule_id(5903)


# ── Rules ─────────────────────────────────────────────────────────────────

def rule_brute_force_success(buffer: AlertBuffer):
    """
    Fires when: 5+ failed SSH logins from same IP
    followed by a successful login — within 5 minutes.
    MITRE: Credential Access > Brute Force (T1110)
    """
    failed = _ssh_failures(buffer)
    ip_counts = Counter(a.src_ip for a in failed if a.src_ip)

    for ip, count in ip_counts.items():
        if count >= 5:
            successes = [a for a in _ssh_successes(buffer) if a.src_ip == ip]
            if successes:
                matched = [a for a in failed if a.src_ip == ip] + successes
                return Finding(
                    rule_name="Brute force followed by successful login",
                    mitre_tactic="Credential Access",
                    mitre_technique="T1110 - Brute Force",
                    severity="critical",
                    matched_alerts=matched,
                    summary=f"{ip} failed {count} times then logged in successfully"
                )
    return None


def rule_port_scan_detected(buffer: AlertBuffer):
    """
    Fires when: port scan alert detected.
    MITRE: Reconnaissance > Active Scanning (T1595)
    """
    scans = _port_scans(buffer)
    if scans:
        src_ips = list(set(a.src_ip for a in scans if a.src_ip))
        return Finding(
            rule_name="Port scan detected",
            mitre_tactic="Reconnaissance",
            mitre_technique="T1595 - Active Scanning",
            severity="medium",
            matched_alerts=scans,
            summary=f"Port scan from {', '.join(src_ips)}"
        )
    return None


def rule_scan_then_bruteforce(buffer: AlertBuffer):
    """
    Fires when: port scan followed by brute force from same IP.
    MITRE: Credential Access (chained with Reconnaissance)
    """
    scans = _port_scans(buffer)
    scan_ips = set(a.src_ip for a in scans if a.src_ip)

    for ip in scan_ips:
        failed_logins = [a for a in _ssh_failures(buffer) if a.src_ip == ip]
        if len(failed_logins) >= 3:
            return Finding(
                rule_name="Reconnaissance followed by brute force",
                mitre_tactic="Credential Access",
                mitre_technique="T1110 - Brute Force",
                severity="high",
                matched_alerts=scans + failed_logins,
                summary=f"{ip} scanned ports then launched brute force attack"
            )
    return None


def rule_privilege_escalation(buffer: AlertBuffer):
    """
    Fires when: sudo escalation detected after login.
    MITRE: Privilege Escalation > Sudo and Sudo Caching (T1548)
    """
    esc     = _escalations(buffer)
    logins  = _ssh_successes(buffer)

    if esc and logins:
        return Finding(
            rule_name="Privilege escalation after login",
            mitre_tactic="Privilege Escalation",
            mitre_technique="T1548 - Sudo and Sudo Caching",
            severity="high",
            matched_alerts=logins + esc,
            summary="Successful login followed by privilege escalation attempt"
        )
    return None


def rule_new_file_after_login(buffer: AlertBuffer):
    """
    Fires when: new file created after successful login.
    MITRE: Persistence > Server Software Component (T1505)
    """
    logins    = _ssh_successes(buffer)
    new_files = buffer.get_by_rule_id(554)

    if logins and new_files:
        return Finding(
            rule_name="Suspicious file created after login",
            mitre_tactic="Persistence",
            mitre_technique="T1505 - Server Software Component",
            severity="high",
            matched_alerts=logins + new_files,
            summary="New file added to system following a successful login"
        )
    return None


def rule_rapid_successive_failures(buffer: AlertBuffer):
    """
    Fires when: 10+ failed logins within the buffer window.
    MITRE: Credential Access > Password Spraying (T1110.003)
    """
    failed = _ssh_failures(buffer)
    if len(failed) >= 10:
        src_ips = list(set(a.src_ip for a in failed if a.src_ip))
        return Finding(
            rule_name="Distributed brute force / password spraying",
            mitre_tactic="Credential Access",
            mitre_technique="T1110.003 - Password Spraying",
            severity="high",
            matched_alerts=failed,
            summary=f"{len(failed)} failed login attempts from {len(src_ips)} IP(s)"
        )
    return None


def rule_lateral_movement(buffer: AlertBuffer):
    """
    Fires when: successful logins to multiple agents from same IP.
    MITRE: Lateral Movement > Remote Services (T1021)
    """
    logins    = _ssh_successes(buffer)
    ip_agents = defaultdict(set)

    for a in logins:
        if a.src_ip:
            ip_agents[a.src_ip].add(a.agent_name)

    for ip, agents in ip_agents.items():
        if len(agents) >= 2:
            matched = [a for a in logins if a.src_ip == ip]
            return Finding(
                rule_name="Lateral movement detected",
                mitre_tactic="Lateral Movement",
                mitre_technique="T1021 - Remote Services",
                severity="high",
                matched_alerts=matched,
                summary=f"{ip} logged into {len(agents)} different machines: {', '.join(agents)}"
            )
    return None


def rule_privilege_escalation_after_bruteforce(buffer: AlertBuffer):
    """
    Fires when: brute force followed by privilege escalation.
    MITRE: Privilege Escalation > Valid Accounts (T1078)
    """
    failed = _ssh_failures(buffer)
    logins = _ssh_successes(buffer)
    esc    = _escalations(buffer)

    if failed and logins and esc:
        ip_counts = Counter(a.src_ip for a in failed if a.src_ip)
        for ip, count in ip_counts.items():
            if count >= 3:
                matched = [a for a in failed if a.src_ip == ip] + logins + esc
                return Finding(
                    rule_name="Brute force leading to privilege escalation",
                    mitre_tactic="Privilege Escalation",
                    mitre_technique="T1078 - Valid Accounts",
                    severity="critical",
                    matched_alerts=matched,
                    summary=f"{ip} brute forced entry then escalated privileges"
                )
    return None


def rule_exfiltration_indicator(buffer: AlertBuffer):
    """
    Fires when: multiple files created after successful login.
    MITRE: Exfiltration > Exfiltration Over C2 Channel (T1041)
    """
    logins    = _ssh_successes(buffer)
    new_files = buffer.get_by_rule_id(554)

    if logins and len(new_files) >= 2:
        return Finding(
            rule_name="Possible data staging / exfiltration",
            mitre_tactic="Exfiltration",
            mitre_technique="T1041 - Exfiltration Over C2 Channel",
            severity="high",
            matched_alerts=logins + new_files,
            summary="Multiple files created after login — possible data staging"
        )
    return None


def rule_persistence_attempt(buffer: AlertBuffer):
    """
    Fires when: new file or suspicious process after escalation.
    MITRE: Persistence > Server Software Component (T1505)
    """
    esc              = _escalations(buffer)
    new_files        = buffer.get_by_rule_id(554)
    suspicious_procs = buffer.get_by_rule_id(5104)

    if esc and (new_files or suspicious_procs):
        matched = esc + new_files + suspicious_procs
        return Finding(
            rule_name="Persistence mechanism detected",
            mitre_tactic="Persistence",
            mitre_technique="T1505 - Server Software Component",
            severity="high",
            matched_alerts=matched,
            summary="Privilege escalation followed by file/process creation — possible backdoor"
        )
    return None


# ── Rule registry ─────────────────────────────────────────────────────────
ALL_RULES = [
    rule_brute_force_success,
    rule_port_scan_detected,
    rule_scan_then_bruteforce,
    rule_privilege_escalation,
    rule_new_file_after_login,
    rule_rapid_successive_failures,
    rule_lateral_movement,
    rule_privilege_escalation_after_bruteforce,
    rule_exfiltration_indicator,
    rule_persistence_attempt,
]