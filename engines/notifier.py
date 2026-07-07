"""
notifier.py — Email alert engine for PROEJCT.
Fires on Critical and High findings via SMTP.
Builds a self-contained HTML email with the full finding report.
"""

import smtplib
import logging
import os
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from dataclasses import dataclass

logger = logging.getLogger("project.notifier")

# ---------------------------------------------------------------------------
# Config — load from environment variables (set these before running)
# ---------------------------------------------------------------------------
# Required env vars:
#   SMTP_HOST       e.g. smtp.gmail.com
#   SMTP_PORT       e.g. 587
#   SMTP_USER       your sending address
#   SMTP_PASSWORD   app password (not your login password for Gmail)
#   ALERT_EMAIL_TO  comma-separated recipient list

SMTP_HOST     = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT     = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER     = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
ALERT_TO      = os.environ.get("ALERT_TO", "")

SEVERITY_TRIGGER = {"critical", "high"}

# ---------------------------------------------------------------------------
# Severity colour palette
# ---------------------------------------------------------------------------
SEVERITY_COLORS = {
    "critical": {"bg": "#3d1010", "border": "#e24b4a", "badge": "#e24b4a", "text": "#f7c1c1"},
    "high":     {"bg": "#3d2610", "border": "#ef9f27", "badge": "#ef9f27", "text": "#fac775"},
    "medium":   {"bg": "#1a2a3d", "border": "#378add", "badge": "#378add", "text": "#b5d4f4"},
}

# ---------------------------------------------------------------------------
# HTML email builder
# ---------------------------------------------------------------------------

def _severity_badge(severity: str) -> str:
    c = SEVERITY_COLORS.get(severity.lower(), SEVERITY_COLORS["medium"])
    return (
        f'<span style="background:{c["badge"]};color:#fff;'
        f'padding:3px 10px;border-radius:4px;font-size:12px;'
        f'font-weight:600;text-transform:uppercase;letter-spacing:1px;">'
        f'{severity.upper()}</span>'
    )


def _playbook_html(playbook: list[dict]) -> str:
    if not playbook:
        return ""
    rows = ""
    for step in playbook:
        cmd_html = ""
        if step.get("command"):
            cmd_html = (
                f'<div style="margin-top:4px;background:#1a1a2e;color:#9fe1cb;'
                f'font-family:monospace;font-size:12px;padding:6px 10px;'
                f'border-radius:4px;">{step["command"]}</div>'
            )
        rows += (
            f'<tr><td style="padding:6px 8px;color:#888;font-size:12px;vertical-align:top;">'
            f'{step["step"]}.</td>'
            f'<td style="padding:6px 8px;font-size:13px;color:#c2c0b6;">'
            f'{step["instruction"]}{cmd_html}</td></tr>'
        )
    return f'<table style="width:100%;border-collapse:collapse;">{rows}</table>'


def _actions_html(actions: list[dict]) -> str:
    if not actions:
        return "<p style='color:#888;'>No response actions scored.</p>"

    html = ""
    for i, action in enumerate(actions[:3]):   # top 3 in email
        border_color = "#534ab7" if i == 0 else "#444441"
        bg = "#1c1a3a" if i == 0 else "#1a1a1a"
        rank_label = "Top recommendation" if i == 0 else f"Option {i+1}"

        html += f"""
        <div style="border:1px solid {border_color};border-radius:8px;
                    padding:14px;margin-bottom:12px;background:{bg};">
            <div style="display:flex;justify-content:space-between;align-items:center;
                        margin-bottom:8px;">
                <strong style="color:#ceceef;font-size:14px;">{action['name']}</strong>
                <span style="font-size:11px;color:#888;">{rank_label} &nbsp;
                    score: <strong style="color:#ceceef;">{action['score']}</strong></span>
            </div>
            <p style="color:#9c9a92;font-size:13px;margin:0 0 8px;">{action['description']}</p>
            <div style="font-size:12px;color:#7f77dd;margin-bottom:10px;">
                🛡 D3FEND: {action['d3fend_technique']}
            </div>
            <div style="display:flex;gap:16px;font-size:12px;color:#888;margin-bottom:10px;">
                <span>Risk reduction: <strong style="color:#9fe1cb;">{int(action['risk_reduction']*100)}%</strong></span>
                <span>Collateral: <strong style="color:#f0997b;">{int(action['collateral_impact']*100)}%</strong></span>
                <span>Reversible: <strong style="color:#b5d4f4;">{int(action['reversibility']*100)}%</strong></span>
            </div>
            {_playbook_html(action.get('playbook', []))}
        </div>
        """
    return html


def _timeline_html(alerts: list) -> str:
    if not alerts:
        return ""
    rows = ""
    for alert in alerts:
        ts = getattr(alert, "timestamp", "")
        desc = getattr(alert, "rule_description", "")
        src = getattr(alert, "src_ip", "")
        level = getattr(alert, "level", "")
        rows += (
            f'<tr>'
            f'<td style="padding:5px 8px;color:#888;font-size:11px;white-space:nowrap;">{ts}</td>'
            f'<td style="padding:5px 8px;color:#c2c0b6;font-size:12px;">{desc}</td>'
            f'<td style="padding:5px 8px;color:#7f77dd;font-size:11px;">{src}</td>'
            f'<td style="padding:5px 8px;font-size:11px;">'
            f'<span style="background:#2c2c2a;color:#b4b2a9;padding:1px 6px;border-radius:3px;">'
            f'L{level}</span></td>'
            f'</tr>'
        )
    return f"""
    <table style="width:100%;border-collapse:collapse;font-family:monospace;">
        <thead>
            <tr style="border-bottom:1px solid #333;">
                <th style="padding:5px 8px;text-align:left;font-size:11px;color:#666;">Time</th>
                <th style="padding:5px 8px;text-align:left;font-size:11px;color:#666;">Event</th>
                <th style="padding:5px 8px;text-align:left;font-size:11px;color:#666;">Source IP</th>
                <th style="padding:5px 8px;text-align:left;font-size:11px;color:#666;">Level</th>
            </tr>
        </thead>
        <tbody>{rows}</tbody>
    </table>
    """


def build_html_email(finding, actions: list[dict], narrative: str = "") -> str:
    """Build the full HTML email body for a finding."""
    sev = finding.severity.lower()
    c = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["medium"])
    timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    shap_html = ""
    if hasattr(finding, "shap_features") and finding.shap_features:
        rows = ""
        for feat in finding.shap_features[:4]:
            bar_w = int(feat.get("contribution", 0) * 180)
            bar_w = max(4, min(bar_w, 180))
            direction_color = "#e24b4a" if feat.get("direction") == "raises" else "#1d9e75"
            rows += f"""
            <tr>
                <td style="padding:5px 8px;font-size:12px;color:#c2c0b6;width:180px;">{feat.get('feature','')}</td>
                <td style="padding:5px 8px;">
                    <div style="background:#2c2c2a;border-radius:3px;height:10px;width:200px;">
                        <div style="background:{direction_color};height:10px;border-radius:3px;width:{bar_w}px;"></div>
                    </div>
                </td>
                <td style="padding:5px 8px;font-size:12px;color:{direction_color};">
                    {feat.get('contribution_pct','0')}% — {feat.get('direction','')} risk
                </td>
            </tr>"""
        shap_html = f"""
        <div style="margin-bottom:24px;">
            <h3 style="color:#ceceef;font-size:14px;margin:0 0 10px;
                       border-bottom:1px solid #333;padding-bottom:6px;">
                Why this was flagged (SHAP)
            </h3>
            <table style="width:100%;border-collapse:collapse;">{rows}</table>
        </div>"""

    return f"""
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body style="margin:0;padding:0;background:#0d0d0d;font-family:Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#0d0d0d;">
<tr><td align="center" style="padding:24px 16px;">
<table width="620" cellpadding="0" cellspacing="0"
       style="background:#141414;border-radius:12px;
              border:1px solid {c['border']};overflow:hidden;max-width:620px;">

  <!-- Header -->
  <tr><td style="background:{c['bg']};padding:20px 24px;
                 border-bottom:2px solid {c['border']};">
    <table width="100%"><tr>
      <td>
        <div style="font-size:11px;color:#666;letter-spacing:2px;
                    text-transform:uppercase;margin-bottom:4px;">PROJECT</div>
        <div style="font-size:20px;font-weight:700;color:#ffffff;">
            Security Alert
        </div>
      </td>
      <td align="right">
        {_severity_badge(sev)}
        <div style="font-size:11px;color:#666;margin-top:6px;">{timestamp}</div>
      </td>
    </tr></table>
  </td></tr>

  <!-- Finding summary -->
  <tr><td style="padding:20px 24px;border-bottom:1px solid #222;">
    <h2 style="color:#ceceef;font-size:17px;margin:0 0 12px;">{finding.rule_name}</h2>
    <table width="100%" style="font-size:13px;">
      <tr>
        <td style="color:#666;padding:3px 0;width:160px;">MITRE ATT&amp;CK Tactic</td>
        <td style="color:#ceceef;">{finding.mitre_tactic}</td>
      </tr>
      <tr>
        <td style="color:#666;padding:3px 0;">MITRE Technique</td>
        <td style="color:#ceceef;">{finding.mitre_technique}</td>
      </tr>
      <tr>
        <td style="color:#666;padding:3px 0;">D3FEND Countermeasure</td>
        <td style="color:#7f77dd;">{getattr(finding, 'd3fend_technique', 'N/A')}</td>
      </tr>
      <tr>
        <td style="color:#666;padding:3px 0;">Matched alerts</td>
        <td style="color:#ceceef;">{len(getattr(finding, "timeline", []))}</td>
      </tr>
    </table>
    {f'<p style="color:#9c9a92;font-size:13px;margin:14px 0 0;line-height:1.6;">{finding.summary}</p>' if finding.summary else ''}
  </td></tr>

  <!-- Narrative -->
  {f"""<tr><td style="padding:20px 24px;border-bottom:1px solid #222;">
    <h3 style="color:#ceceef;font-size:14px;margin:0 0 10px;
               border-bottom:1px solid #333;padding-bottom:6px;">Attack narrative</h3>
    <p style="color:#9c9a92;font-size:13px;line-height:1.7;margin:0;">{narrative}</p>
  </td></tr>""" if narrative else ''}

  <!-- Timeline -->
  <tr><td style="padding:20px 24px;border-bottom:1px solid #222;">
    <h3 style="color:#ceceef;font-size:14px;margin:0 0 10px;
               border-bottom:1px solid #333;padding-bottom:6px;">Attack timeline</h3>
    {_timeline_html(getattr(finding, "timeline", []))}
  </td></tr>

  <!-- SHAP explanation -->
  {f'<tr><td style="padding:20px 24px;border-bottom:1px solid #222;">{shap_html}</td></tr>' if shap_html else ''}

  <!-- Response actions -->
  <tr><td style="padding:20px 24px;border-bottom:1px solid #222;">
    <h3 style="color:#ceceef;font-size:14px;margin:0 0 14px;
               border-bottom:1px solid #333;padding-bottom:6px;">
        Recommended response actions
    </h3>
    {_actions_html(actions)}
  </td></tr>

  <!-- Footer -->
  <tr><td style="padding:16px 24px;background:#0d0d0d;">
    <p style="color:#444;font-size:11px;margin:0;text-align:center;">
        PROJECT · Real-time Threat Hunting &amp; Intelligent Response ·
        This alert was generated automatically. Do not reply to this email.
    </p>
  </td></tr>

</table>
</td></tr>
</table>
</body>
</html>
"""

# Send function

def send_alert_email(finding, actions: list[dict], narrative: str = "") -> bool:
    """
    Send an HTML alert email for the given finding.
    Returns True if sent successfully, False otherwise.
    Only fires for critical and high severity findings.
    """
    if finding.severity.lower() not in SEVERITY_TRIGGER:
        logger.debug(f"Skipping email for {finding.severity} finding: {finding.rule_name}")
        return False

    if not ALERT_TO:
        logger.warning("ALERT_EMAIL_TO not set — skipping email notification.")
        return False

    if not SMTP_USER or not SMTP_PASSWORD:
        logger.warning("SMTP credentials not configured — skipping email.")
        return False

    subject = (
        f"[{finding.severity.upper()}] PROJECT Alert: {finding.rule_name} "
        f"| {finding.mitre_tactic}"
    )

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"]    = f"PROJECT <{SMTP_USER}>"
    msg["To"]      = ", ".join(ALERT_TO)

    html_body = build_html_email(finding, actions, narrative)
    msg.attach(MIMEText(html_body, "html"))

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.sendmail(SMTP_USER, ALERT_TO, msg.as_string())
        logger.info(f"Alert email sent for: {finding.rule_name} → {ALERT_TO}")
        return True
    except smtplib.SMTPAuthenticationError:
        logger.error("SMTP authentication failed. Check SMTP_USER and SMTP_PASSWORD.")
    except smtplib.SMTPConnectError:
        logger.error(f"Could not connect to SMTP server {SMTP_HOST}:{SMTP_PORT}.")
    except Exception as e:
        logger.error(f"Failed to send alert email: {e}")

    return False