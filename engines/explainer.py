# engines/explainer.py
"""
SHAP-based finding explainer.

Changes from v1:
- 20 features (was 12) — covers more attack patterns
- Only features with |shap| > threshold are returned (dynamic, not fixed top-4)
- Each feature carries a human-readable 'reason' field for the UI
- Training data loaded from training_data.json so you can grow the dataset
    without touching this file. Falls back to inline seed data if the file
    is missing (so the engine still starts in a fresh clone).
- Returns up to MAX_FEATURES results (default 6), skipping near-zero contributors
"""

from __future__ import annotations

import json
import pathlib
import numpy as np
import shap
from sklearn.ensemble import RandomForestClassifier

from .models import Finding

# ─────────────────────────────────────────────────────────────
# Feature registry
# Each entry:  name, raises-explanation, lowers-explanation
# Add new features here AND in extract_features() below.
# ─────────────────────────────────────────────────────────────
FEATURE_REGISTRY: list[dict] = [
    {
        "name": "failed_login_count",
        "raises": "Multiple failed logins detected — consistent with a brute-force or credential-stuffing attack against this host.",
        "lowers": "No significant failed login activity — authentication attacks are unlikely to be the cause.",
    },
    {
        "name": "successful_login_count",
        "raises": "Successful logins following failures suggest credentials were eventually compromised.",
        "lowers": "Very few successful logins — no sign of a completed authentication breach.",
    },
    {
        "name": "port_scan_count",
        "raises": "Port-scan rule hits indicate active network reconnaissance — an attacker is mapping open services.",
        "lowers": "No port scanning observed — lateral movement via service discovery is not evident.",
    },
    {
        "name": "privilege_esc_count",
        "raises": "Privilege escalation attempts recorded — the actor may be trying to gain root or SYSTEM access.",
        "lowers": "No privilege escalation attempts — activity appears confined to normal user context.",
    },
    {
        "name": "new_file_count",
        "raises": "New files created on the system — could indicate dropper/implant deployment or data staging.",
        "lowers": "No unexpected file creation — persistence via file-drop is not indicated.",
    },
    {
        "name": "deleted_file_count",
        "raises": "Files deleted during this window — attackers often remove tools or logs to cover their tracks.",
        "lowers": "No file deletions observed — anti-forensics activity is not present.",
    },
    {
        "name": "unique_src_ips",
        "raises": "Traffic originating from multiple source IPs — may indicate a distributed attack or botnet.",
        "lowers": "Single source IP — the activity is concentrated and easier to attribute.",
    },
    {
        "name": "unique_dst_ports",
        "raises": "Connections to many distinct destination ports — characteristic of scanning or service enumeration.",
        "lowers": "Traffic focused on a small number of ports — targeted rather than broad scanning.",
    },
    {
        "name": "unique_rule_ids",
        "raises": "Many distinct rule IDs fired — the activity spans multiple attack categories, raising overall concern.",
        "lowers": "Rules triggered are narrowly focused — the event matches a single tactic rather than a chain.",
    },
    {
        "name": "unique_agents",
        "raises": "Alerts correlated across multiple agents — the attack may be spreading laterally across hosts.",
        "lowers": "Activity confined to a single agent — lateral movement is not yet observed.",
    },
    {
        "name": "time_span_seconds",
        "raises": "Events are spread over a long time window — consistent with slow, low-and-slow adversary behaviour.",
        "lowers": "Events clustered in a short burst — more consistent with a scan or automated tool than manual intrusion.",
    },
    {
        "name": "avg_alert_level",
        "raises": "The average Wazuh alert severity is high — the underlying rules indicate genuinely dangerous activity.",
        "lowers": "Average alert level is low — individual signals are informational rather than high-confidence detections.",
    },
    {
        "name": "total_alert_count",
        "raises": "A large volume of alerts corroborates the finding — many independent signals point to the same threat.",
        "lowers": "The finding rests on only a handful of alerts — isolated signals reduce confidence.",
    },
    {
        "name": "same_ip_repeated",
        "raises": "All alerts share a single source IP — repeated targeting from one address strongly suggests intentional attack.",
        "lowers": "Source IPs vary — the pattern does not match a single persistent attacker.",
    },
    {
        "name": "outbound_connection_count",
        "raises": "Unusual outbound connections detected — potential command-and-control (C2) beaconing or data exfiltration.",
        "lowers": "Outbound connection volume is normal — C2 communication is not a strong indicator here.",
    },
    {
        "name": "dns_query_count",
        "raises": "Elevated DNS queries observed — may indicate DNS tunnelling or C2 domain generation algorithm (DGA) activity.",
        "lowers": "DNS query volume is within normal bounds — covert channel via DNS is not indicated.",
    },
    {
        "name": "process_spawn_count",
        "raises": "Abnormal process creation rate detected — attackers commonly spawn shells or utilities after gaining access.",
        "lowers": "Process creation rate is normal — malicious execution chains are not present.",
    },
    {
        "name": "config_change_count",
        "raises": "System configuration changes recorded — attackers modify configs to disable defences or establish persistence.",
        "lowers": "No configuration tampering observed — defence-evasion via config modification is unlikely.",
    },
    {
        "name": "lateral_movement_count",
        "raises": "Lateral movement indicators present — the attacker appears to be pivoting to additional hosts.",
        "lowers": "No lateral movement signals — the compromise appears contained to the initial host.",
    },
    {
        "name": "exfil_volume_mb",
        "raises": "Significant outbound data volume detected — data exfiltration may be in progress.",
        "lowers": "Outbound data volume is negligible — exfiltration is not a primary concern for this finding.",
    },
]

FEATURE_NAMES: list[str] = [f["name"] for f in FEATURE_REGISTRY]
_EXPLANATION_MAP: dict[str, dict] = {f["name"]: f for f in FEATURE_REGISTRY}

# How many top features to return (features with negligible SHAP are still skipped)
MAX_FEATURES = 6
# Skip features whose |shap| / total_shap is below this threshold (< 2%)
MIN_CONTRIBUTION_PCT = 2.0


# ─────────────────────────────────────────────────────────────
# Feature extraction
# ─────────────────────────────────────────────────────────────
def extract_features(finding: Finding) -> np.ndarray:
    alerts = finding.matched_alerts
    rule_ids   = [a.rule_id for a in alerts]
    src_ips    = [a.src_ip for a in alerts if a.src_ip]
    dst_ports  = [getattr(a, "dst_port", None) for a in alerts if getattr(a, "dst_port", None)]
    total      = len(alerts)

    failed_login_count     = rule_ids.count(5710)
    successful_login_count = rule_ids.count(5715)
    port_scan_count        = rule_ids.count(40101)
    privilege_esc_count    = rule_ids.count(5902)
    new_file_count         = rule_ids.count(554)
    deleted_file_count     = rule_ids.count(553)
    unique_src_ips         = len(set(src_ips))
    unique_dst_ports       = len(set(dst_ports))
    unique_rule_ids        = len(set(rule_ids))
    unique_agents          = len(set(a.agent_name for a in alerts))
    avg_level              = sum(a.level for a in alerts) / total if total else 0
    same_ip_repeated       = int(len(src_ips) > 1 and unique_src_ips == 1)

    # Outbound connections: rule IDs in the 5000-range that aren't logins
    outbound_connection_count = sum(
        1 for r in rule_ids if 5100 <= r <= 5200 and r not in (5710, 5715)
    )
    # DNS-related: rule 5500-range (adjust to your Wazuh decoder set)
    dns_query_count = sum(1 for r in rule_ids if 5500 <= r <= 5599)
    # Process spawn: common Wazuh rule for audit process creation
    process_spawn_count = sum(1 for r in rule_ids if r in (80791, 80792, 92022))
    # Config changes
    config_change_count = sum(1 for r in rule_ids if r in (550, 551, 552))
    # Lateral movement: RDP, SMB, Kerberos-related
    lateral_movement_count = sum(1 for r in rule_ids if r in (60106, 60204, 18113))
    # Exfil volume (MB) — use alert extra data if your decoder populates it
    exfil_volume_mb = sum(
        getattr(a, "bytes_out", 0) or 0 for a in alerts
    ) / (1024 * 1024)

    if total > 1:
        times = sorted(a.timestamp for a in alerts)
        time_span = (times[-1] - times[0]).total_seconds()
    else:
        time_span = 0

    return np.array([[
        failed_login_count, successful_login_count, port_scan_count,
        privilege_esc_count, new_file_count, deleted_file_count,
        unique_src_ips, unique_dst_ports, unique_rule_ids, unique_agents,
        time_span, avg_level, total,
        same_ip_repeated, outbound_connection_count, dns_query_count,
        process_spawn_count, config_change_count, lateral_movement_count,
        exfil_volume_mb,
    ]])


# ─────────────────────────────────────────────────────────────
# Model building — loads from training_data.json when available
# ─────────────────────────────────────────────────────────────
_SEED_DATA = [
    # fmt: off
    # failed success scan priv  file  del  u_ip u_dp u_r u_ag  time  lvl  tot  same  out  dns  proc cfg  lat  exfil | label
    [0,1,0,0,0,0,1,1,1,1,300,3,1,0,0,0,0,0,0,0],   # 0 benign
    [1,1,0,0,0,0,1,1,1,1,10, 3,2,1,0,0,0,0,0,0],   # 0
    [0,2,0,0,0,0,2,2,2,2,600,3,4,0,0,0,0,0,0,0],   # 0
    [2,1,0,0,0,0,1,1,1,1,20, 4,3,1,0,0,0,0,0,0],   # 0
    [0,0,0,0,1,0,1,1,1,1,100,3,1,0,0,0,0,0,0,0],   # 0
    [0,1,0,1,0,0,1,1,2,1,200,4,2,0,0,0,0,0,0,0],   # 0
    [0,0,0,0,0,0,3,3,2,1,900,3,5,0,0,0,0,0,0,0],   # 0
    # brute-force
    [8,0,0,0,0,0,1,1,1,1,60, 6,8,1,0,0,0,0,0,0],   # 1
    [12,0,0,0,0,0,1,1,1,1,45,7,12,1,0,0,0,0,0,0],  # 1
    [6,0,0,0,0,0,1,1,1,1,30, 6,6,1,0,0,0,0,0,0],   # 1
    [6,1,0,0,0,0,1,1,2,1,60, 7,7,1,0,0,0,0,0,0],   # 1
    [8,1,0,0,0,0,1,1,2,1,45, 8,9,1,0,0,0,0,0,0],   # 1
    [10,1,0,0,0,0,1,1,2,1,90,8,11,1,0,0,0,0,0,0],  # 1
    # port scan
    [0,0,3,0,0,0,1,8,1,1,10, 6,3,1,0,0,0,0,0,0],   # 1
    [0,0,5,0,0,0,1,15,1,1,15,6,5,1,0,0,0,0,0,0],   # 1
    [4,0,2,0,0,0,1,6,2,1,120,7,6,1,0,0,0,0,0,0],   # 1
    # priv-esc
    [0,1,0,1,0,0,1,1,2,1,30, 8,2,0,0,0,2,0,0,0],   # 1
    [1,1,0,2,0,0,1,1,3,1,60, 9,4,1,0,0,3,1,0,0],   # 1
    [0,1,0,1,1,0,1,1,3,1,45, 9,3,0,0,0,1,1,0,0],   # 1
    # file drop
    [0,1,0,0,2,0,1,1,2,1,20, 7,3,0,0,0,1,0,0,0],   # 1
    [0,1,0,0,3,1,1,1,2,1,30, 8,4,0,0,0,2,0,0,0],   # 1
    # distributed brute-force
    [10,0,0,0,0,0,5,1,1,1,60,6,10,0,0,0,0,0,0,0],  # 1
    [15,0,0,0,0,0,8,2,1,1,90,7,15,0,0,0,0,0,0,0],  # 1
    # C2 / exfil
    [0,1,0,0,0,0,1,3,3,1,3600,5,20,0,12,8,0,0,0,50],  # 1
    [0,1,0,0,0,0,1,2,3,1,7200,5,30,0,20,15,0,0,0,120], # 1
    # lateral movement
    [2,1,0,0,0,0,3,2,4,3,1800,7,15,0,5,0,3,0,4,0],    # 1
    [3,2,0,0,0,0,4,3,5,4,3600,8,20,0,8,0,4,1,6,0],    # 1
    # config tamper
    [0,1,0,0,0,1,1,1,3,1,300,7,5,0,0,0,0,3,0,0],   # 1
    [0,1,0,0,1,2,1,1,4,1,600,8,7,0,0,0,1,5,0,0],   # 1
    # fmt: on
]
_SEED_LABELS = [0,0,0,0,0,0,0, 1,1,1,1,1,1, 1,1,1, 1,1,1, 1,1, 1,1, 1,1, 1,1, 1,1]


def _load_training_data() -> tuple[np.ndarray, list[int]]:
    data_path = pathlib.Path(__file__).parent / "training_data.json"
    if data_path.exists():
        try:
            rows = json.loads(data_path.read_text())
            X = np.array([r["features"] for r in rows], dtype=float)
            y = [int(r["label"]) for r in rows]
            if X.shape[1] == len(FEATURE_NAMES):
                return X, y
        except Exception:
            pass  # fall through to seed data
    return np.array(_SEED_DATA, dtype=float), _SEED_LABELS


def _build_model() -> RandomForestClassifier:
    X, y = _load_training_data()
    model = RandomForestClassifier(n_estimators=200, random_state=42)
    model.fit(X, y)
    return model


_model     = _build_model()
_explainer = shap.TreeExplainer(_model)


# ─────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────
def explain_finding(finding: Finding) -> list[dict]:
    """
    Returns a list of dicts for each contributing feature, ordered by
    absolute SHAP value (highest first).

    Keys:
    feature          — snake_case feature name
    label            — human-readable name (spaces, title-case)
    value            — observed value for this finding
    direction        — 'raises' | 'lowers'
    contribution     — absolute SHAP value
    contribution_pct — share of total absolute SHAP (0–100)
    reason           — one-sentence plain-English explanation
    """
    features    = extract_features(finding)
    shap_values = _explainer.shap_values(features)

    # shap_values may be a list [class0, class1] or a 3-D array
    if isinstance(shap_values, list):
        contributions = shap_values[1][0]          # class-1 SHAP for sample 0
    else:
        contributions = shap_values[0, :, 1]       # 3-D: sample 0, all features, class 1

    pairs = sorted(
        zip(FEATURE_NAMES, contributions),
        key=lambda x: abs(x[1]),
        reverse=True,
    )
    total_abs = sum(abs(v) for _, v in pairs) or 1.0

    result: list[dict] = []
    for name, raw_value in pairs[:MAX_FEATURES]:
        pct = (abs(raw_value) / total_abs) * 100
        if pct < MIN_CONTRIBUTION_PCT:
            continue

        direction = "raises" if raw_value > 0 else "lowers"
        reg       = _EXPLANATION_MAP.get(name, {})
        reason    = reg.get(direction, "")

        result.append({
            "feature":          name,
            "label":            name.replace("_", " ").title(),
            "value":            round(float(features[0][FEATURE_NAMES.index(name)]), 2),
            "direction":        direction,
            "contribution":     round(float(abs(raw_value)), 4),
            "contribution_pct": round(pct, 1),
            "reason":           reason,
        })

    return result