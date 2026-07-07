# tests/test_api.py
"""
Usage:
  python -m tests.test_api            — run ALL scenarios (Wazuh + hunt rules)
  python -m tests.test_api wazuh      — run only original Wazuh rule scenarios
  python -m tests.test_api hunt       — run only threat hunting rule scenarios
  python -m tests.test_api iocs       — print current IOC table from /api/iocs
"""

import sys
import time
import requests
import os
from dotenv import load_dotenv
load_dotenv()
from tests.sample_alerts import WAZUH_SCENARIOS, HUNT_SCENARIOS, ALL_SCENARIOS

BASE = "http://localhost:8000"
HEADERS = {"X-API-Key": os.environ.get("WAZUH_API_KEY", "")}  # add X-API-Key header here once you add WAZUH_API_KEY to .env
              # HEADERS = {"X-API-Key": "your_key_here"}


def send_scenarios(scenarios: list, label: str):
    print(f"\n{'='*60}")
    print(f"  Sending {len(scenarios)} alerts — {label}")
    print(f"{'='*60}")
    ok = err = 0
    for alert in scenarios:
        try:
            r = requests.post(f"{BASE}/alert", json=alert, headers=HEADERS, timeout=5)
            result = r.json()
            findings = result.get("findings_fired", 0)
            marker = f"  ↳ {findings} finding(s) fired" if findings else ""
            print(f"  [{r.status_code}] {alert['rule'].get('description','?')[:55]}{marker}")
            ok += 1
        except Exception as e:
            print(f"  [ERR] {e}")
            err += 1
        time.sleep(0.1)   # small delay so timestamps are distinct
    print(f"\n  Done — {ok} sent, {err} errors")


def print_iocs():
    print(f"\n{'='*60}")
    print("  IOC Table — GET /api/iocs")
    print(f"{'='*60}")
    try:
        r = requests.get(f"{BASE}/api/iocs", timeout=5)
        data = r.json()
        iocs = data.get("iocs", [])
        if not iocs:
            print("  No IOCs in DB yet.")
            return
        print(f"  Total: {data['total']} unique IPs\n")
        for ioc in iocs:
            verdict_sym = {"MALICIOUS": "🔴", "SUSPICIOUS": "🟡", "CLEAN": "🟢"}.get(
                ioc.get("worst_verdict", ""), "⚪"
            )
            print(
                f"  {verdict_sym} {ioc['ip']:<18} "
                f"seen:{ioc['seen_count']}  "
                f"verdict:{ioc.get('worst_verdict','?'):<12} "
                f"last:{ioc['last_seen'][:16]}"
            )
            print(f"     rules : {', '.join(ioc.get('rules_fired', []))}")
            print(f"     tactics: {', '.join(ioc.get('tactics_seen', []))}")
            if ioc.get("abuse_score"):
                print(f"     abuse  : {ioc['abuse_score']}% ({ioc.get('abuse_country','?')} / {ioc.get('abuse_isp','?')})")
            if ioc.get("vt_ratio"):
                print(f"     VT     : {ioc['vt_ratio']}")
            print()
    except Exception as e:
        print(f"  Error: {e}")


if __name__ == "__main__":
    mode = sys.argv[1].lower() if len(sys.argv) > 1 else "all"

    if mode == "wazuh":
        send_scenarios(WAZUH_SCENARIOS, "Wazuh rule-ID scenarios")
    elif mode == "hunt":
        send_scenarios(HUNT_SCENARIOS, "Threat hunting rule scenarios")
    elif mode == "iocs":
        print_iocs()
    else:
        send_scenarios(ALL_SCENARIOS, "All scenarios (Wazuh + Hunt rules)")
        print("\nWaiting 3s then printing IOC table...")
        time.sleep(3)
        print_iocs()