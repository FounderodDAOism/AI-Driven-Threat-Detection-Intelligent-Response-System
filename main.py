# main.py
import json
from datetime import datetime
from engines.buffer import AlertBuffer
from engines.models import Alert
from engines.rules import ALL_RULES
from engines.narrative import generate_narrative
from engines.counterfactual import score_actions
from engines.explainer import explain_finding

buffer = AlertBuffer(window_seconds=300)

def parse_alert(raw: dict) -> Alert:
    """Convert raw Wazuh JSON into an Alert object."""
    return Alert(
        id=raw.get("id", ""),
        timestamp=datetime.fromisoformat(raw.get("timestamp", datetime.now().isoformat())),
        rule_id=int(raw["rule"]["id"]),
        rule_description=raw["rule"]["description"],
        agent_name=raw.get("agent", {}).get("name", "unknown"),
        src_ip=raw.get("data", {}).get("srcip") or raw.get("data", {}).get("src_ip"),
        dst_ip=raw.get("data", {}).get("dstip"),
        full_log=raw.get("full_log", ""),
        level=int(raw["rule"].get("level", 5))
    )

def process_alert(raw: dict):
    alert = parse_alert(raw)
    buffer.add(alert)

    for rule in ALL_RULES:
        finding = rule(buffer)
        if finding:
            # Only fire each rule once per session
            if buffer.has_fired(finding.rule_name):
                continue
            buffer.mark_fired(finding.rule_name)

            print(f"\n[FINDING] {finding.rule_name}")
            print(f"  Tactic   : {finding.mitre_tactic}")
            print(f"  Technique: {finding.mitre_technique}")
            print(f"  Severity : {finding.severity}")
            print(f"  Summary  : {finding.summary}")
            print(f"  Alerts   : {len(finding.matched_alerts)} matched")


            print(f"\n[NARRATIVE]")
            narrative = generate_narrative(finding)  # add this
            print(f"  {narrative}") 

            print(f"\n[EXPLANATION]")
            explanation = explain_finding(finding)
            print(f"  {explanation['summary']}")
            print(f"  Top contributing factors:")
            for f in explanation['top_features']:
                bar = '█' * int(f['contribution_pct'] / 5)
                direction = "▲ raises risk" if f['direction'] == 'increased' else "▼ lowers risk"
                print(f"  {f['feature'].replace('_',' '):30s} {bar:20s} {f['contribution_pct']:5.1f}%  {direction}")
            
            
            print(f"\n[RESPONSE OPTIONS]")
            options = score_actions(finding)
            for i, opt in enumerate(options, 1):
                reversible = "reversible" if opt.reversible else "not reversible"
                print(f"  {i}. {opt.action} (score: {opt.score})")
                print(f"     Risk reduction : {opt.risk_reduction}%")
                print(f"     Collateral     : {opt.collateral_impact} users affected")
                print(f"     Reversible     : {reversible}")
                print(f"     {opt.description}")

            