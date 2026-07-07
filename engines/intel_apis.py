"""
engines/intel_apis.py — Threat Intelligence Enrichment
Checks each detected src_ip against VirusTotal and AbuseIPDB.

Keys are loaded from environment variables only.
Run:  export VT_API_KEY=...  export ABUSEIPDB_KEY=...
Or:   load a .env file via `python-dotenv` before starting the server.
"""

import os
import logging
import requests

logger = logging.getLogger("project.intel")

VT_BASE        = "https://www.virustotal.com/api/v3"
ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"

TIMEOUT = 12  # seconds per request


def _vt_key() -> str:
    """Return VT key from environment, or empty string (callers check for empty)."""
    return os.environ.get("VT_API_KEY", "")


def _abuse_key() -> str:
    """Return AbuseIPDB key from environment, or empty string."""
    return os.environ.get("ABUSEIPDB_KEY", "")


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------

def vt_lookup_ip(ip: str) -> dict:
    """
    Check an IP address against VirusTotal.
    Returns a dict with: malicious, suspicious, total, ratio, verdict
    verdict is one of: malicious | suspicious | clean | not_found | skipped | error
    """
    key = _vt_key()
    if not key:
        logger.warning("VT_API_KEY not set — skipping VirusTotal lookup for %s", ip)
        return {"skipped": True, "reason": "VT_API_KEY not configured", "verdict": "skipped"}

    try:
        r = requests.get(
            f"{VT_BASE}/ip_addresses/{ip}",
            headers={"x-apikey": key},
            timeout=TIMEOUT,
        )

        if r.status_code == 200:
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            mal   = stats.get("malicious",  0)
            sus   = stats.get("suspicious", 0)
            tot   = sum(stats.values())

            if mal > 3:
                verdict = "malicious"
            elif sus > 2 or mal > 0:
                verdict = "suspicious"
            else:
                verdict = "clean"

            return {
                "malicious":  mal,
                "suspicious": sus,
                "total":      tot,
                "ratio":      f"{mal}/{tot}",
                "verdict":    verdict,
            }

        elif r.status_code == 404:
            return {"verdict": "not_found", "ratio": "0/0", "malicious": 0, "total": 0}

        elif r.status_code == 401:
            logger.error("VT: invalid API key — check VT_API_KEY in your .env")
            return {"verdict": "skipped", "reason": "Invalid VT key"}

        elif r.status_code == 429:
            logger.warning("VT: rate limit hit")
            return {"verdict": "skipped", "reason": "VT rate limit"}

        else:
            logger.warning("VT returned HTTP %d for %s", r.status_code, ip)
            return {"verdict": "error", "reason": f"HTTP {r.status_code}"}

    except requests.exceptions.Timeout:
        logger.warning("VT timeout for %s", ip)
        return {"verdict": "error", "reason": "timeout"}
    except Exception as e:
        logger.error("VT unexpected error for %s: %s", ip, e)
        return {"verdict": "error", "reason": str(e)}


# ---------------------------------------------------------------------------
# AbuseIPDB
# ---------------------------------------------------------------------------

def abuse_lookup_ip(ip: str) -> dict:
    """
    Check an IP address against AbuseIPDB.
    Returns a dict with: score, reports, country, isp, verdict
    verdict is one of: malicious | suspicious | clean | skipped | error
    """
    key = _abuse_key()
    if not key:
        logger.warning("ABUSEIPDB_KEY not set — skipping AbuseIPDB lookup for %s", ip)
        return {"skipped": True, "reason": "ABUSEIPDB_KEY not configured", "verdict": "skipped"}

    try:
        r = requests.get(
            f"{ABUSEIPDB_BASE}/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=TIMEOUT,
        )

        if r.status_code == 200:
            d     = r.json()["data"]
            score = d.get("abuseConfidenceScore", 0)

            if score > 50:
                verdict = "malicious"
            elif score > 10:
                verdict = "suspicious"
            else:
                verdict = "clean"

            return {
                "score":   score,
                "reports": d.get("totalReports", 0),
                "country": d.get("countryCode",  "N/A"),
                "isp":     d.get("isp",          "N/A"),
                "verdict": verdict,
            }

        elif r.status_code == 422:
            return {"verdict": "clean", "score": 0, "reason": "private IP"}

        elif r.status_code == 401:
            logger.error("AbuseIPDB: invalid API key — check ABUSEIPDB_KEY in your .env")
            return {"verdict": "skipped", "reason": "Invalid AbuseIPDB key"}

        elif r.status_code == 429:
            logger.warning("AbuseIPDB: rate limit hit")
            return {"verdict": "skipped", "reason": "AbuseIPDB rate limit"}

        else:
            logger.warning("AbuseIPDB returned HTTP %d for %s", r.status_code, ip)
            return {"verdict": "error", "reason": f"HTTP {r.status_code}"}

    except requests.exceptions.Timeout:
        logger.warning("AbuseIPDB timeout for %s", ip)
        return {"verdict": "error", "reason": "timeout"}
    except Exception as e:
        logger.error("AbuseIPDB unexpected error for %s: %s", ip, e)
        return {"verdict": "error", "reason": str(e)}


# ---------------------------------------------------------------------------
# Combined verdict
# ---------------------------------------------------------------------------

def combine_verdict(vt: dict, abuse: dict) -> tuple[str, str]:
    """
    Merge VT and AbuseIPDB verdicts into one final verdict.
    One MALICIOUS from either source = final MALICIOUS.
    Returns (verdict_string, emoji).
    """
    vv = vt.get("verdict", "")
    av = abuse.get("verdict", "")
    both = {vv, av}

    if "malicious" in both:
        return "MALICIOUS", "🔴"
    if "suspicious" in both:
        return "SUSPICIOUS", "🟡"
    if all(v in ("clean", "not_found", "skipped", "error", "") for v in both):
        return "CLEAN", "🟢"
    return "UNKNOWN", "⚪"