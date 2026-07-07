"""
models.py — Alert and Finding dataclasses for SUNSIEMSOLUTION.
Finding now carries a d3fend_technique field populated by the rule engine.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class Alert:
    id: str
    timestamp: datetime                  # FIX: was str — must be datetime for buffer comparison
    rule_id: int                         # FIX: was str — rules compare with int
    rule_description: str
    agent_name: str
    src_ip: Optional[str]
    dst_ip: Optional[str]
    full_log: str
    level: int


@dataclass
class Finding:
    rule_name: str
    mitre_tactic: str
    mitre_technique: str
    severity: str                        # critical | high | medium
    matched_alerts: list                 # list[Alert]
    summary: str

    # D3FEND defensive countermeasure — populated by rules.py via counterfactual lookup
    d3fend_technique: str = ""

    # SHAP feature contributions — populated by explainer.py
    # Each dict: {feature, contribution, contribution_pct, direction, value}
    shap_features: list = field(default_factory=list)