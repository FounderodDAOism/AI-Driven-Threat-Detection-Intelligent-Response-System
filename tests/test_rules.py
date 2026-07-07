# tests/test_rules.py
from tests.sample_alerts import brute_force_scenario
from tests.sample_alerts import port_scan_scenario
from main import process_alert

for alert in brute_force_scenario:
    process_alert(alert)

for alert in port_scan_scenario:
    process_alert(alert)

