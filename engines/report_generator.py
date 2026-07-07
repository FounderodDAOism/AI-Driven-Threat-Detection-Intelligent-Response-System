"""
engines/report_generator.py — SOC Report Automation
Generates JSON, TXT, and HTML reports from stored findings.
Called on-demand via POST /api/report endpoint.
"""

import json
import os
import logging
from datetime import datetime
from .db_manager import get_recent_findings, get_stats

logger = logging.getLogger("sunsiem.report")

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "..", "reports")


def _ensure_dir():
    os.makedirs(REPORTS_DIR, exist_ok=True)


def generate_all(limit: int = 200) -> dict:
    """
    Pull findings from DB and generate all 3 report formats.
    Returns dict: {json, txt, html, timestamp}
    """
    _ensure_dir()
    findings = get_recent_findings(limit=limit)
    stats    = get_stats()
    ts       = datetime.now().strftime("%Y%m%d_%H%M%S")

    json_path = _generate_json(findings, stats, ts)
    txt_path  = _generate_txt(findings, stats, ts)
    html_path = _generate_html(findings, stats, ts)

    logger.info("Reports generated: %s", ts)
    return {
        "json":      json_path,
        "txt":       txt_path,
        "html":      html_path,
        "timestamp": ts,
    }


def list_reports() -> list[dict]:
    """List all generated report files, newest first."""
    _ensure_dir()
    files = []
    for f in sorted(os.listdir(REPORTS_DIR), reverse=True):
        path = os.path.join(REPORTS_DIR, f)
        if os.path.isfile(path):
            files.append({"name": f, "size": os.path.getsize(path)})
    return files


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def _generate_json(findings: list, stats: dict, ts: str) -> str:
    path = os.path.join(REPORTS_DIR, f"report_{ts}.json")
    data = {
        "generated":  ts,
        "summary":    stats,
        "findings":   findings,  # raw DB rows — already dicts
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str)
    return path


# ---------------------------------------------------------------------------
# TXT
# ---------------------------------------------------------------------------

def _generate_txt(findings: list, stats: dict, ts: str) -> str:
    path = os.path.join(REPORTS_DIR, f"report_{ts}.txt")

    lines = [
        "=" * 72,
        "  SOC THREAT HUNTING REPORT",
        f"  Generated : {ts}",
        f"  Total     : {stats.get('total', 0)} findings",
        f"  Critical  : {stats.get('critical', 0)}",
        f"  High      : {stats.get('high', 0)}",
        f"  Medium    : {stats.get('medium', 0)}",
        f"  Malicious IPs confirmed: {stats.get('malicious', 0)}",
        "=" * 72,
    ]

    for i, r in enumerate(findings, 1):
        # Parse JSON blobs back
        try:
            actions = json.loads(r.get("actions") or "[]")
        except Exception:
            actions = []

        intel_line = ""
        if r.get("intel_verdict"):
            intel_line = (
                f"  Intel      : {r['intel_verdict']} "
                f"| VT:{r.get('vt_ratio','N/A')} "
                f"| Abuse:{r.get('abuse_score','N/A')}% "
                f"({r.get('abuse_country','N/A')} / {r.get('abuse_isp','N/A')})"
            )

        top_action = f"  Top Action : {actions[0].get('name','N/A')}" if actions else ""

        lines += [
            "",
            f"  FINDING #{i:03d} {'─' * 48}",
            f"  [{r.get('fired_at','')}] {r.get('severity','').upper()} — {r.get('rule_name','')}",
            f"  Tactic     : {r.get('mitre_tactic','')}",
            f"  Technique  : {r.get('mitre_technique','')}",
            f"  D3FEND     : {r.get('d3fend_technique','N/A')}",
            f"  Source IP  : {r.get('src_ip','unknown')}",
            *(([intel_line]) if intel_line else []),
            f"  Summary    : {r.get('summary','')}",
            "",
            f"  [NARRATIVE]",
            f"  {r.get('narrative','N/A')}",
            *(([top_action]) if top_action else []),
            "  " + "─" * 56,
        ]

    lines += ["", "=" * 72, "  END OF REPORT", "=" * 72]

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return path


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

def _sev_color(s: str) -> str:
    return {
        "critical": "#ff4757",
        "high":     "#ff6b35",
        "medium":   "#ffd32a",
        "low":      "#2ed573",
    }.get((s or "").lower(), "#6a8fa8")


def _intel_color(v: str) -> str:
    return {
        "MALICIOUS":  "#ff4757",
        "SUSPICIOUS": "#ffd32a",
        "CLEAN":      "#2ed573",
    }.get(v or "", "#6a8fa8")


def _generate_html(findings: list, stats: dict, ts: str) -> str:
    path = os.path.join(REPORTS_DIR, f"report_{ts}.html")

    cards = ""
    for i, r in enumerate(findings, 1):
        sc = _sev_color(r.get("severity", ""))
        ic = _intel_color(r.get("intel_verdict", ""))

        try:
            actions = json.loads(r.get("actions") or "[]")
        except Exception:
            actions = []

        top_action_html = ""
        if actions:
            a = actions[0]
            rr  = round((a.get("risk_reduction", 0)) * 100)
            top_action_html = f"""
            <div class="fact-row">
              <span class="fact-lbl">TOP ACTION</span>
              <span class="fact-val">{a.get('name','N/A')} ({rr}% risk reduction)</span>
            </div>"""

        intel_html = ""
        if r.get("intel_verdict"):
            intel_html = f"""
            <div class="intel-row">
              <span class="intel-badge" style="color:{ic};border-color:{ic}">{r['intel_verdict']}</span>
              <span class="intel-detail">VT: {r.get('vt_ratio','N/A')} detections</span>
              <span class="intel-detail">Abuse: {r.get('abuse_score','N/A')}%</span>
              <span class="intel-detail">{r.get('abuse_country','N/A')} / {r.get('abuse_isp','N/A')}</span>
            </div>"""

        cards += f"""
        <div class="card" style="border-left:3px solid {sc}">
          <div class="card-head">
            <div class="card-head-left">
              <span class="card-num">#{i:03d}</span>
              <span class="sev-badge" style="color:{sc};border-color:{sc}">{(r.get('severity') or '').upper()}</span>
              <span class="card-title">{r.get('rule_name','')}</span>
            </div>
            <div class="card-head-right">
              <span class="time-tag">{r.get('fired_at','')}</span>
            </div>
          </div>
          <div class="card-body">
            <div class="col">
              <div class="col-title">DETECTION</div>
              <div class="fact-row"><span class="fact-lbl">TACTIC</span><span class="fact-val">{r.get('mitre_tactic','')}</span></div>
              <div class="fact-row"><span class="fact-lbl">TECHNIQUE</span><span class="fact-val">{r.get('mitre_technique','')}</span></div>
              <div class="fact-row"><span class="fact-lbl">D3FEND</span><span class="fact-val">{r.get('d3fend_technique','N/A')}</span></div>
              <div class="fact-row"><span class="fact-lbl">SOURCE IP</span><span class="fact-val">{r.get('src_ip','unknown')}</span></div>
              {top_action_html}
            </div>
            <div class="col">
              <div class="col-title">THREAT INTEL</div>
              {intel_html if intel_html else '<div class="na-note">No IP to enrich</div>'}
              <div class="col-title" style="margin-top:12px">SUMMARY</div>
              <div class="summary-text">{r.get('summary','')}</div>
            </div>
            <div class="col col-wide">
              <div class="col-title">AI NARRATIVE</div>
              <div class="narrative-text">{r.get('narrative','N/A')}</div>
            </div>
          </div>
        </div>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>SOC Report — {ts}</title>
<link href="https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=Syne:wght@600;700;800&display=swap" rel="stylesheet">
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{background:#020408;color:#c8dff0;font-family:'Syne',sans-serif;padding:40px;}}
body::before{{content:'';position:fixed;inset:0;
  background-image:linear-gradient(rgba(26,143,255,0.03) 1px,transparent 1px),
    linear-gradient(90deg,rgba(26,143,255,0.03) 1px,transparent 1px);
  background-size:40px 40px;pointer-events:none;z-index:0;}}
.wrap{{position:relative;z-index:1;max-width:1200px;margin:0 auto;}}
.report-title{{font-size:26px;font-weight:800;color:#fff;letter-spacing:0.15em;text-transform:uppercase;}}
.report-sub{{font-family:'Space Mono',monospace;font-size:11px;color:#3a5570;letter-spacing:2px;margin-top:6px;}}
.stats-row{{display:flex;gap:14px;margin:28px 0;}}
.stat{{background:#0d1520;border:1px solid #0e1f35;border-radius:8px;padding:14px 24px;text-align:center;}}
.stat-n{{font-family:'Space Mono',monospace;font-size:28px;font-weight:700;}}
.stat-l{{font-family:'Space Mono',monospace;font-size:9px;color:#3a5570;letter-spacing:2px;margin-top:4px;}}
.stat.c .stat-n{{color:#ff4757;}}
.stat.h .stat-n{{color:#ff6b35;}}
.stat.m .stat-n{{color:#ffd32a;}}
.stat.t .stat-n{{color:#f5a623;}}
.stat.mal .stat-n{{color:#ff4757;}}
.card{{background:#080d14;border:1px solid #0e1f35;border-radius:8px;margin-bottom:10px;overflow:hidden;}}
.card-head{{display:flex;justify-content:space-between;align-items:center;
  padding:12px 16px;background:#0d1520;}}
.card-head-left{{display:flex;align-items:center;gap:10px;}}
.card-head-right{{display:flex;align-items:center;gap:10px;}}
.card-num{{font-family:'Space Mono',monospace;font-size:10px;color:#3a5570;}}
.sev-badge{{font-family:'Space Mono',monospace;font-size:9px;font-weight:700;
  padding:2px 8px;border-radius:3px;border:1px solid;letter-spacing:1px;
  background:rgba(255,255,255,0.04);}}
.card-title{{font-size:13px;font-weight:700;color:#fff;}}
.time-tag{{font-family:'Space Mono',monospace;font-size:10px;color:#3a5570;}}
.card-body{{display:grid;grid-template-columns:1fr 1fr 2fr;gap:1px;background:#0e1f35;}}
.col{{background:#080d14;padding:14px 16px;}}
.col-wide{{background:#080d14;}}
.col-title{{font-family:'Space Mono',monospace;font-size:9px;font-weight:700;
  letter-spacing:2px;color:#1a8fff;margin-bottom:10px;padding-bottom:6px;
  border-bottom:1px solid #0e1f35;}}
.fact-row{{display:flex;justify-content:space-between;margin-bottom:5px;gap:8px;}}
.fact-lbl{{font-family:'Space Mono',monospace;font-size:10px;color:#3a5570;flex-shrink:0;}}
.fact-val{{font-family:'Space Mono',monospace;font-size:10px;color:#c8dff0;text-align:right;word-break:break-all;}}
.intel-row{{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px;}}
.intel-badge{{font-family:'Space Mono',monospace;font-size:10px;font-weight:700;
  padding:2px 8px;border-radius:3px;border:1px solid;letter-spacing:1px;}}
.intel-detail{{font-family:'Space Mono',monospace;font-size:10px;color:#6a8fa8;}}
.summary-text{{font-family:'Space Mono',monospace;font-size:10px;color:#6a8fa8;line-height:1.7;margin-top:6px;}}
.narrative-text{{font-family:'Space Mono',monospace;font-size:11px;color:#c8dff0;line-height:1.8;}}
.na-note{{font-family:'Space Mono',monospace;font-size:10px;color:#3a5570;font-style:italic;margin-top:6px;}}
.footer{{margin-top:40px;text-align:center;font-family:'Space Mono',monospace;
  font-size:10px;color:#3a5570;letter-spacing:2px;}}
</style>
</head>
<body>
<div class="wrap">
  <div class="report-title">SOC Threat Hunting Report</div>
  <div class="report-sub">Generated: {ts} — Confidential — Automated Detection Platform</div>
  <div class="stats-row">
    <div class="stat t"><div class="stat-n">{stats.get('total',0)}</div><div class="stat-l">TOTAL</div></div>
    <div class="stat c"><div class="stat-n">{stats.get('critical',0)}</div><div class="stat-l">CRITICAL</div></div>
    <div class="stat h"><div class="stat-n">{stats.get('high',0)}</div><div class="stat-l">HIGH</div></div>
    <div class="stat m"><div class="stat-n">{stats.get('medium',0)}</div><div class="stat-l">MEDIUM</div></div>
    <div class="stat mal"><div class="stat-n">{stats.get('malicious',0)}</div><div class="stat-l">MALICIOUS IPs</div></div>
  </div>
  {cards}
  <div class="footer">SOC Threat Hunting Platform — {ts} — For Internal Use Only</div>
</div>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path