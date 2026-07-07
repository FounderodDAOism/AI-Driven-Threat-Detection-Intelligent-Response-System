"""
engines/threat_hunting_rules.py — Intelligent Threat Hunting Rules

These rules differ from rules.py in a fundamental way:
  - rules.py matches Wazuh rule_id integers (passive relay of Wazuh detections)
  - These rules do their OWN detection from raw alert fields, log text,
    timing patterns, and cross-alert behavioral heuristics.

Each rule receives the full AlertBuffer and returns a Finding or None.
They are appended to ALL_RULES in server.py so they run on every alert.

Rules implemented:
  1. rule_hunt_beaconing_behavior      — periodic outbound contact (C2 beaconing)
  2. rule_hunt_off_hours_login         — logins during anomalous hours (0100–0500 UTC)
  3. rule_hunt_user_agent_anomaly      — curl/python/wget user-agents in web logs
  4. rule_hunt_internal_recon          — same src_ip hitting many agents rapidly
  5. rule_hunt_cron_persistence        — crontab / at / systemd timer in log text
  6. rule_hunt_high_volume_outbound    — high-level alerts with repeated dst_ip
  7. rule_hunt_encoding_obfuscation    — base64 / hex strings in command logs
  8. rule_hunt_credential_dumping      — /etc/shadow, /etc/passwd, mimikatz patterns
"""

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Optional

from .buffer import AlertBuffer
from .models import Alert, Finding


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _log(alert: Alert) -> str:
    """Return full_log text lowercased for pattern matching."""
    return (alert.full_log or "").lower()


def _desc(alert: Alert) -> str:
    """Return rule_description lowercased."""
    return (alert.rule_description or "").lower()


def _recent(alerts: list[Alert], minutes: int = 5) -> list[Alert]:
    """Filter to alerts within the last N minutes."""
    cutoff = datetime.utcnow() - timedelta(minutes=minutes)
    return [a for a in alerts if a.timestamp >= cutoff]


def _mark(rule_name: str, finding: Finding) -> Finding:
    """Tag finding with rule_source = 'threat_hunt' so the dashboard can distinguish it."""
    finding.rule_source = "threat_hunt"
    return finding


# ─────────────────────────────────────────────────────────────────────────────
# Rule 1 — C2 Beaconing Behavior
# ─────────────────────────────────────────────────────────────────────────────

_BEACON_MIN_HITS = 6          # minimum alert count from same src_ip
_BEACON_JITTER_THRESHOLD = 4  # max std-dev seconds for timing regularity check

def rule_hunt_beaconing_behavior(buffer: AlertBuffer) -> Optional[Finding]:
    """
    Detect regular, periodic outbound connection attempts from a single source IP.
    Real beacons have very low timing jitter — we approximate with alert timestamp
    regularity (std-dev of inter-arrival seconds).

    MITRE: Command and Control > Application Layer Protocol (T1071)
    """
    alerts = buffer.get_all()
    if len(alerts) < _BEACON_MIN_HITS:
        return None

    ip_groups: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        if a.src_ip and a.src_ip not in ("—", "0.0.0.0", "127.0.0.1"):
            ip_groups[a.src_ip].append(a)

    for ip, group in ip_groups.items():
        if len(group) < _BEACON_MIN_HITS:
            continue

        # Sort by timestamp, compute inter-arrival deltas
        sorted_g = sorted(group, key=lambda a: a.timestamp)
        deltas = [
            (sorted_g[i+1].timestamp - sorted_g[i].timestamp).total_seconds()
            for i in range(len(sorted_g) - 1)
        ]
        if not deltas:
            continue

        mean_delta = sum(deltas) / len(deltas)
        variance   = sum((d - mean_delta) ** 2 for d in deltas) / len(deltas)
        std_dev    = variance ** 0.5

        # Low jitter + regular interval = beacon signature
        if std_dev < _BEACON_JITTER_THRESHOLD and 10 <= mean_delta <= 300:
            return _mark("Possible C2 Beaconing Behavior", Finding(
                rule_name="Possible C2 Beaconing Behavior",
                mitre_tactic="Command and Control",
                mitre_technique="T1071 - Application Layer Protocol",
                severity="high",
                matched_alerts=group,
                summary=(
                    f"{ip} sent {len(group)} alerts with highly regular "
                    f"~{mean_delta:.0f}s interval (jitter={std_dev:.1f}s) — "
                    "consistent with automated C2 beacon"
                ),
            ))
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Rule 2 — Off-Hours Login
# ─────────────────────────────────────────────────────────────────────────────

_OFF_HOURS_START = 1   # 01:00 UTC
_OFF_HOURS_END   = 5   # 05:00 UTC

def rule_hunt_off_hours_login(buffer: AlertBuffer) -> Optional[Finding]:
    """
    Flag successful authentication events that occur during anomalous hours
    (0100–0500 UTC).  Combines with any privilege escalation to upgrade severity.

    MITRE: Initial Access > Valid Accounts (T1078)
    """
    alerts = buffer.get_all()
    off_hours_logins = []

    for a in alerts:
        hour = a.timestamp.hour
        if hour < _OFF_HOURS_START or hour >= _OFF_HOURS_END:
            continue
        # Detect any success-flavoured alert by log text or rule description
        log  = _log(a)
        desc = _desc(a)
        if any(kw in log or kw in desc for kw in (
            "accepted password", "accepted publickey", "session opened",
            "authentication success", "logged in", "login successful"
        )):
            off_hours_logins.append(a)

    if not off_hours_logins:
        return None

    src_ips = list({a.src_ip for a in off_hours_logins if a.src_ip})
    agents  = list({a.agent_name for a in off_hours_logins})
    return _mark("Off-Hours Authentication Detected", Finding(
        rule_name="Off-Hours Authentication Detected",
        mitre_tactic="Initial Access",
        mitre_technique="T1078 - Valid Accounts",
        severity="high",
        matched_alerts=off_hours_logins,
        summary=(
            f"{len(off_hours_logins)} login(s) between 01:00–05:00 UTC "
            f"from {', '.join(src_ips or ['unknown'])} "
            f"on host(s): {', '.join(agents)}"
        ),
    ))


# ─────────────────────────────────────────────────────────────────────────────
# Rule 3 — Suspicious User-Agent / Tool Fingerprint
# ─────────────────────────────────────────────────────────────────────────────

_SUSPICIOUS_UA_PATTERNS = [
    r"\bcurl\b", r"\bwget\b", r"\bpython-requests\b", r"\bpython/\d",
    r"\bgo-http-client\b", r"\bnmap\b", r"\bnikto\b", r"\bsqlmap\b",
    r"\bhydra\b", r"\bmetasploit\b", r"\bmsfconsole\b", r"\bdirsearch\b",
    r"\bgobuster\b", r"\bfuzz\b", r"\bburpsuite\b", r"\bscapy\b",
]
_UA_RE = re.compile("|".join(_SUSPICIOUS_UA_PATTERNS), re.IGNORECASE)

def rule_hunt_user_agent_anomaly(buffer: AlertBuffer) -> Optional[Finding]:
    """
    Detect scripted/tool-based HTTP access by scanning full_log for known
    offensive tool user-agent strings. These never appear in normal browser traffic.

    MITRE: Reconnaissance > Active Scanning (T1595)
    """
    alerts = buffer.get_all()
    matched = [a for a in alerts if _UA_RE.search(a.full_log or "")]

    if len(matched) < 2:
        return None

    tools_found = set()
    for a in matched:
        m = _UA_RE.search(a.full_log or "")
        if m:
            tools_found.add(m.group(0).lower().split("/")[0])

    src_ips = list({a.src_ip for a in matched if a.src_ip})
    return _mark("Offensive Tool User-Agent Detected", Finding(
        rule_name="Offensive Tool User-Agent Detected",
        mitre_tactic="Reconnaissance",
        mitre_technique="T1595 - Active Scanning",
        severity="high",
        matched_alerts=matched,
        summary=(
            f"Offensive tool signatures detected in HTTP logs: "
            f"{', '.join(sorted(tools_found))} "
            f"from {', '.join(src_ips or ['unknown'])}"
        ),
    ))


# ─────────────────────────────────────────────────────────────────────────────
# Rule 4 — Internal Host Reconnaissance
# ─────────────────────────────────────────────────────────────────────────────

_RECON_AGENT_THRESHOLD = 3   # same IP hitting N+ different agents
_RECON_WINDOW_MIN      = 3   # within 3 minutes

def rule_hunt_internal_recon(buffer: AlertBuffer) -> Optional[Finding]:
    """
    Detect a single source IP that generates alerts across 3+ distinct Wazuh
    agents within a short window — signature of internal network reconnaissance
    or worm-like lateral probe.

    MITRE: Discovery > Network Service Discovery (T1046)
    """
    alerts = _recent(buffer.get_all(), minutes=_RECON_WINDOW_MIN)

    ip_to_agents: dict[str, set] = defaultdict(set)
    ip_to_alerts: dict[str, list] = defaultdict(list)
    for a in alerts:
        if a.src_ip and a.src_ip not in ("—", "0.0.0.0", "127.0.0.1"):
            ip_to_agents[a.src_ip].add(a.agent_name)
            ip_to_alerts[a.src_ip].append(a)

    for ip, agents in ip_to_agents.items():
        if len(agents) >= _RECON_AGENT_THRESHOLD:
            matched = ip_to_alerts[ip]
            return _mark("Internal Network Reconnaissance Detected", Finding(
                rule_name="Internal Network Reconnaissance Detected",
                mitre_tactic="Discovery",
                mitre_technique="T1046 - Network Service Discovery",
                severity="high",
                matched_alerts=matched,
                summary=(
                    f"{ip} probed {len(agents)} distinct hosts in {_RECON_WINDOW_MIN} min: "
                    f"{', '.join(sorted(agents))}"
                ),
            ))
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Rule 5 — Cron / Scheduled Task Persistence
# ─────────────────────────────────────────────────────────────────────────────

_CRON_PATTERNS = [
    r"\bcrontab\b", r"\bcron\.d\b", r"/etc/cron", r"\bat\s+now\b",
    r"\bat\s+-f\b", r"systemctl\s+enable", r"\.service\s+enabled",
    r"\btimer\b.*systemd", r"\brc\.local\b", r"\b\.bashrc\b.*exec",
    r"\b\.profile\b.*exec", r"~/.config/autostart",
]
_CRON_RE = re.compile("|".join(_CRON_PATTERNS), re.IGNORECASE)

def rule_hunt_cron_persistence(buffer: AlertBuffer) -> Optional[Finding]:
    """
    Detect persistence mechanisms by scanning log text for crontab manipulation,
    systemd timer creation, rc.local modifications, and autostart entries.
    This catches persistence even when Wazuh's FIM rule ID isn't triggered.

    MITRE: Persistence > Scheduled Task/Job (T1053)
    """
    alerts = buffer.get_all()
    matched = [a for a in alerts if _CRON_RE.search(a.full_log or "")]

    if not matched:
        return None

    methods = set()
    for a in matched:
        m = _CRON_RE.search(a.full_log or "")
        if m:
            methods.add(m.group(0).strip().split()[0].lower())

    agents = list({a.agent_name for a in matched})
    return _mark("Scheduled Task / Persistence Mechanism Detected", Finding(
        rule_name="Scheduled Task / Persistence Mechanism Detected",
        mitre_tactic="Persistence",
        mitre_technique="T1053 - Scheduled Task/Job",
        severity="high",
        matched_alerts=matched,
        summary=(
            f"Persistence mechanism activity in logs on {', '.join(agents)}: "
            f"{', '.join(sorted(methods))}"
        ),
    ))


# ─────────────────────────────────────────────────────────────────────────────
# Rule 6 — High-Volume Repeated Outbound Contact
# ─────────────────────────────────────────────────────────────────────────────

_OUTBOUND_DST_THRESHOLD = 5   # same dst_ip appearing N+ times in high-level alerts
_OUTBOUND_MIN_LEVEL     = 7   # only look at Wazuh severity level ≥ 7

def rule_hunt_high_volume_outbound(buffer: AlertBuffer) -> Optional[Finding]:
    """
    Detect repeated high-level alerts all sharing the same destination IP —
    a pattern consistent with data exfiltration, C2 keep-alive, or DDoS participation.
    Operates purely on alert metadata (level + dst_ip), no rule_id dependency.

    MITRE: Exfiltration > Exfiltration Over C2 Channel (T1041)
    """
    alerts = [a for a in buffer.get_all() if a.level >= _OUTBOUND_MIN_LEVEL and a.dst_ip]
    dst_counter = Counter(a.dst_ip for a in alerts)

    for dst_ip, count in dst_counter.most_common():
        if count >= _OUTBOUND_DST_THRESHOLD and dst_ip not in ("—", "0.0.0.0"):
            matched = [a for a in alerts if a.dst_ip == dst_ip]
            src_ips = list({a.src_ip for a in matched if a.src_ip})
            return _mark("Repeated High-Volume Outbound Contact", Finding(
                rule_name="Repeated High-Volume Outbound Contact",
                mitre_tactic="Exfiltration",
                mitre_technique="T1041 - Exfiltration Over C2 Channel",
                severity="high",
                matched_alerts=matched,
                summary=(
                    f"{count} high-severity alerts targeting {dst_ip} "
                    f"from {len(src_ips)} internal source(s) — possible exfil or C2"
                ),
            ))
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Rule 7 — Command Obfuscation / Encoding
# ─────────────────────────────────────────────────────────────────────────────

# Base64 blob (≥40 chars of b64 alphabet), hex string, common obfuscation terms
_OBFUS_RE = re.compile(
    r"(?:"
    r"[A-Za-z0-9+/]{40,}={0,2}"            # base64 blob ≥40 chars
    r"|\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2})+"  # hex escape chain
    r"|\beval\s*\("                          # eval() call
    r"|\bexec\s*\("                          # exec() call
    r"|\bbase64\s+(?:-d|--decode)"           # base64 -d shell decode
    r"|\bpowershell.*-enc\b"                 # PS encoded command
    r"|\bcertutil\s+-decode\b"               # certutil lolbin decode
    r"|\biex\s*\("                           # PowerShell IEX
    r")",
    re.IGNORECASE,
)

def rule_hunt_encoding_obfuscation(buffer: AlertBuffer) -> Optional[Finding]:
    """
    Detect command obfuscation: base64 blobs, hex-escaped payloads, eval/exec
    calls, PowerShell encoded commands, and certutil LOLBIN abuse.
    These appear in logs when attackers try to evade signature detection.

    MITRE: Defense Evasion > Obfuscated Files or Information (T1027)
    """
    alerts = buffer.get_all()
    matched = [a for a in alerts if _OBFUS_RE.search(a.full_log or "")]

    if not matched:
        return None

    techniques = set()
    for a in matched:
        m = _OBFUS_RE.search(a.full_log or "")
        if m:
            snippet = m.group(0)[:30]
            if re.match(r"[A-Za-z0-9+/]{10}", snippet):
                techniques.add("base64-payload")
            elif "\\x" in snippet:
                techniques.add("hex-encoding")
            elif "eval" in snippet.lower():
                techniques.add("eval()")
            elif "exec" in snippet.lower():
                techniques.add("exec()")
            elif "-enc" in snippet.lower() or "iex" in snippet.lower():
                techniques.add("PS-encoded-cmd")
            elif "certutil" in snippet.lower():
                techniques.add("certutil-lolbin")
            else:
                techniques.add("obfuscation")

    agents = list({a.agent_name for a in matched})
    return _mark("Command Obfuscation / Encoding Detected", Finding(
        rule_name="Command Obfuscation / Encoding Detected",
        mitre_tactic="Defense Evasion",
        mitre_technique="T1027 - Obfuscated Files or Information",
        severity="high",
        matched_alerts=matched,
        summary=(
            f"Obfuscation techniques in commands on {', '.join(agents)}: "
            f"{', '.join(sorted(techniques))}"
        ),
    ))


# ─────────────────────────────────────────────────────────────────────────────
# Rule 8 — Credential Dumping Indicators
# ─────────────────────────────────────────────────────────────────────────────

_CREDDUMP_PATTERNS = [
    r"/etc/shadow",          r"/etc/passwd",        r"\bshadow\b.*read",
    r"\bhashdump\b",         r"\bmimikatz\b",       r"\blsass\b",
    r"\bsekurlsa\b",         r"\bwce\.exe\b",       r"\bpwdump\b",
    r"\bprocdump\b.*lsass",  r"\bntds\.dit\b",      r"\bsam\b.*hive",
    r"reg\s+save\s+hklm",   r"\bvssadmin\b",       r"\bvolume\s+shadow",
    r"\bsecretsdump\b",      r"\bimpacket\b",
]
_CREDDUMP_RE = re.compile("|".join(_CREDDUMP_PATTERNS), re.IGNORECASE)

def rule_hunt_credential_dumping(buffer: AlertBuffer) -> Optional[Finding]:
    """
    Detect credential dumping by scanning logs for known dumper tool names,
    sensitive file reads (/etc/shadow), Windows SAM/NTDS access, and
    LSASS memory access patterns.  Works on Linux and Windows agents.

    MITRE: Credential Access > OS Credential Dumping (T1003)
    """
    alerts = buffer.get_all()
    matched = [a for a in alerts if _CREDDUMP_RE.search(a.full_log or "")]

    if not matched:
        return None

    indicators = set()
    for a in matched:
        m = _CREDDUMP_RE.search(a.full_log or "")
        if m:
            indicators.add(m.group(0).strip().lower()[:25])

    agents = list({a.agent_name for a in matched})
    src_ips = list({a.src_ip for a in matched if a.src_ip})
    return _mark("Credential Dumping Activity Detected", Finding(
        rule_name="Credential Dumping Activity Detected",
        mitre_tactic="Credential Access",
        mitre_technique="T1003 - OS Credential Dumping",
        severity="critical",
        matched_alerts=matched,
        summary=(
            f"Credential dumping indicators on {', '.join(agents)}: "
            f"{', '.join(sorted(indicators)[:4])}"
            + (f" (from {', '.join(src_ips)})" if src_ips else "")
        ),
    ))


# ─────────────────────────────────────────────────────────────────────────────
# Registry — append to this list in server.py
# ─────────────────────────────────────────────────────────────────────────────

THREAT_HUNT_RULES = [
    rule_hunt_beaconing_behavior,
    rule_hunt_off_hours_login,
    rule_hunt_user_agent_anomaly,
    rule_hunt_internal_recon,
    rule_hunt_cron_persistence,
    rule_hunt_high_volume_outbound,
    rule_hunt_encoding_obfuscation,
    rule_hunt_credential_dumping,
]