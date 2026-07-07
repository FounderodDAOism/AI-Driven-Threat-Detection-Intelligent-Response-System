"""
engines/db_manager.py — SQLite persistence for Findings + IOC tracking.

Tables:
  findings  — one row per fired finding (unchanged schema)
  iocs      — deduplicated IP/indicator tracking across all findings + restarts
  fired_rules — persisted set of rule names that have fired, survives restarts
"""

import sqlite3
import json
import os
import logging
from datetime import datetime

logger = logging.getLogger("sunsiem.db")

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "findings.db")


def _conn() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


# ─────────────────────────────────────────────────────────────────────────────
# Schema
# ─────────────────────────────────────────────────────────────────────────────

def init_db():
    """Create all tables if they don't exist. Called once on server startup."""
    with _conn() as con:
        # ── Findings (unchanged) ─────────────────────────────────────────────
        con.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                fired_at         TEXT    NOT NULL,
                rule_name        TEXT    NOT NULL,
                mitre_tactic     TEXT,
                mitre_technique  TEXT,
                severity         TEXT,
                summary          TEXT,
                narrative        TEXT,
                d3fend_technique TEXT,
                src_ip           TEXT,
                vt_ratio         TEXT,
                vt_malicious     INTEGER DEFAULT 0,
                vt_verdict       TEXT,
                abuse_score      INTEGER DEFAULT 0,
                abuse_country    TEXT,
                abuse_isp        TEXT,
                abuse_verdict    TEXT,
                intel_verdict    TEXT,
                timeline         TEXT,
                shap_features    TEXT,
                actions          TEXT
            )
        """)

        # ── IOC table (priority 4) ────────────────────────────────────────────
        # One row per unique IP. Updated in-place when seen again.
        con.execute("""
            CREATE TABLE IF NOT EXISTS iocs (
                ip               TEXT    PRIMARY KEY,
                first_seen       TEXT    NOT NULL,
                last_seen        TEXT    NOT NULL,
                seen_count       INTEGER DEFAULT 1,
                -- Worst intel verdict ever seen for this IP
                worst_verdict    TEXT    DEFAULT 'UNKNOWN',
                vt_ratio         TEXT,
                abuse_score      INTEGER DEFAULT 0,
                abuse_country    TEXT,
                abuse_isp        TEXT,
                -- All rule names that fired for this IP (JSON list)
                rules_fired      TEXT    DEFAULT '[]',
                -- All MITRE tactics seen (JSON list)
                tactics_seen     TEXT    DEFAULT '[]'
            )
        """)

        # ── Fired rules persistence (priority 5) ─────────────────────────────
        # Prevents the same rule from re-firing after a server restart.
        con.execute("""
            CREATE TABLE IF NOT EXISTS fired_rules (
                rule_name        TEXT    PRIMARY KEY,
                fired_at         TEXT    NOT NULL,
                window_key       TEXT    NOT NULL  -- date string YYYY-MM-DD, resets daily
            )
        """)

    logger.info("DB ready: %s", DB_PATH)


# ─────────────────────────────────────────────────────────────────────────────
# Findings
# ─────────────────────────────────────────────────────────────────────────────

def save_finding(payload: dict):
    """Persist one broadcast finding payload. Also updates IOC table."""
    try:
        tl     = payload.get("timeline", [])
        src_ip = tl[0].get("src_ip") if tl else None

        intel  = payload.get("intel", {})
        vt     = intel.get("vt", {})
        abuse  = intel.get("abuse", {})

        with _conn() as con:
            con.execute("""
                INSERT INTO findings (
                    fired_at, rule_name, mitre_tactic, mitre_technique,
                    severity, summary, narrative, d3fend_technique, src_ip,
                    vt_ratio, vt_malicious, vt_verdict,
                    abuse_score, abuse_country, abuse_isp, abuse_verdict,
                    intel_verdict,
                    timeline, shap_features, actions
                ) VALUES (
                    ?,?,?,?,?,?,?,?,?,
                    ?,?,?,
                    ?,?,?,?,
                    ?,
                    ?,?,?
                )
            """, (
                payload.get("fired_at", datetime.utcnow().isoformat()),
                payload.get("rule_name", ""),
                payload.get("mitre_tactic", ""),
                payload.get("mitre_technique", ""),
                payload.get("severity", ""),
                payload.get("summary", ""),
                payload.get("narrative", ""),
                payload.get("d3fend_technique", ""),
                src_ip,
                vt.get("ratio", "N/A"),
                vt.get("malicious", 0),
                vt.get("verdict", ""),
                abuse.get("score", 0),
                abuse.get("country", "N/A"),
                abuse.get("isp", "N/A"),
                abuse.get("verdict", ""),
                payload.get("intel_verdict", ""),
                json.dumps(tl),
                json.dumps(payload.get("shap_features", [])),
                json.dumps(payload.get("actions", [])),
            ))

        # Update IOC table if we have a src_ip
        if src_ip and src_ip not in ("—", "0.0.0.0", "127.0.0.1"):
            _upsert_ioc(
                ip            = src_ip,
                rule_name     = payload.get("rule_name", ""),
                mitre_tactic  = payload.get("mitre_tactic", ""),
                intel_verdict = payload.get("intel_verdict", ""),
                vt_ratio      = vt.get("ratio", ""),
                abuse_score   = abuse.get("score", 0),
                abuse_country = abuse.get("country", ""),
                abuse_isp     = abuse.get("isp", ""),
            )

        logger.info("Saved finding: %s", payload.get("rule_name"))
    except Exception as e:
        logger.error("Failed to save finding: %s", e)


def get_recent_findings(limit: int = 100, severity: str = None) -> list[dict]:
    with _conn() as con:
        if severity and severity.lower() != "all":
            rows = con.execute(
                "SELECT * FROM findings WHERE severity=? ORDER BY fired_at DESC LIMIT ?",
                (severity.lower(), limit)
            ).fetchall()
        else:
            rows = con.execute(
                "SELECT * FROM findings ORDER BY fired_at DESC LIMIT ?",
                (limit,)
            ).fetchall()
    return [dict(r) for r in rows]


def get_stats() -> dict:
    with _conn() as con:
        total     = con.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        critical  = con.execute("SELECT COUNT(*) FROM findings WHERE severity='critical'").fetchone()[0]
        high      = con.execute("SELECT COUNT(*) FROM findings WHERE severity='high'").fetchone()[0]
        medium    = con.execute("SELECT COUNT(*) FROM findings WHERE severity='medium'").fetchone()[0]
        malicious = con.execute("SELECT COUNT(*) FROM findings WHERE intel_verdict='MALICIOUS'").fetchone()[0]
    return {
        "total":     total,
        "critical":  critical,
        "high":      high,
        "medium":    medium,
        "malicious": malicious,
    }


def get_history_for_chat(limit: int = 60) -> str:
    rows = get_recent_findings(limit=limit)
    if not rows:
        return "No findings in the database yet."

    lines = ["Recent security findings (newest first):\n"]
    for r in rows:
        vt_part    = f"VT:{r['vt_ratio']}" if r.get("vt_ratio") else "VT:N/A"
        abuse_part = f"Abuse:{r['abuse_score']}%" if r.get("abuse_score") else "Abuse:N/A"
        intel      = r.get("intel_verdict") or ""
        src        = r.get("src_ip") or "unknown"
        lines.append(
            f"- [{r['fired_at']}] {r['severity'].upper()} | {r['rule_name']} "
            f"| Tactic:{r['mitre_tactic']} | Technique:{r['mitre_technique']} "
            f"| src_ip:{src} | {vt_part} | {abuse_part} | Intel:{intel} "
            f"| {r.get('summary','')}"
        )
    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# IOC tracking (priority 4)
# ─────────────────────────────────────────────────────────────────────────────

_VERDICT_RANK = {"MALICIOUS": 3, "SUSPICIOUS": 2, "CLEAN": 1, "UNKNOWN": 0, "": 0}


def _upsert_ioc(ip: str, rule_name: str, mitre_tactic: str,
                intel_verdict: str, vt_ratio: str,
                abuse_score: int, abuse_country: str, abuse_isp: str):
    """
    Insert a new IOC row or update an existing one.
    Keeps the worst-ever intel verdict, appends new rule/tactic if not seen before.
    """
    now = datetime.utcnow().isoformat()
    try:
        with _conn() as con:
            existing = con.execute(
                "SELECT * FROM iocs WHERE ip=?", (ip,)
            ).fetchone()

            if not existing:
                con.execute("""
                    INSERT INTO iocs (
                        ip, first_seen, last_seen, seen_count,
                        worst_verdict, vt_ratio, abuse_score, abuse_country, abuse_isp,
                        rules_fired, tactics_seen
                    ) VALUES (?,?,?,1,?,?,?,?,?,?,?)
                """, (
                    ip, now, now,
                    intel_verdict or "UNKNOWN",
                    vt_ratio, abuse_score, abuse_country, abuse_isp,
                    json.dumps([rule_name]),
                    json.dumps([mitre_tactic]),
                ))
            else:
                rules   = json.loads(existing["rules_fired"]  or "[]")
                tactics = json.loads(existing["tactics_seen"] or "[]")
                if rule_name and rule_name not in rules:
                    rules.append(rule_name)
                if mitre_tactic and mitre_tactic not in tactics:
                    tactics.append(mitre_tactic)

                # Keep worst verdict ever seen
                current_rank = _VERDICT_RANK.get(existing["worst_verdict"] or "", 0)
                new_rank     = _VERDICT_RANK.get(intel_verdict or "", 0)
                worst = intel_verdict if new_rank > current_rank else existing["worst_verdict"]

                con.execute("""
                    UPDATE iocs SET
                        last_seen     = ?,
                        seen_count    = seen_count + 1,
                        worst_verdict = ?,
                        vt_ratio      = COALESCE(NULLIF(?, ''), vt_ratio),
                        abuse_score   = MAX(abuse_score, ?),
                        abuse_country = COALESCE(NULLIF(?, ''), abuse_country),
                        abuse_isp     = COALESCE(NULLIF(?, ''), abuse_isp),
                        rules_fired   = ?,
                        tactics_seen  = ?
                    WHERE ip = ?
                """, (
                    now, worst,
                    vt_ratio, abuse_score,
                    abuse_country, abuse_isp,
                    json.dumps(rules),
                    json.dumps(tactics),
                    ip,
                ))
    except Exception as e:
        logger.error("IOC upsert failed for %s: %s", ip, e)


def get_all_iocs(min_seen: int = 1, verdict_filter: str = None) -> list[dict]:
    """
    Return deduplicated IOC list, newest last_seen first.
    min_seen: only return IPs seen in >= N findings
    verdict_filter: 'MALICIOUS', 'SUSPICIOUS', or None for all
    """
    with _conn() as con:
        if verdict_filter:
            rows = con.execute(
                "SELECT * FROM iocs WHERE seen_count>=? AND worst_verdict=? ORDER BY last_seen DESC",
                (min_seen, verdict_filter)
            ).fetchall()
        else:
            rows = con.execute(
                "SELECT * FROM iocs WHERE seen_count>=? ORDER BY last_seen DESC",
                (min_seen,)
            ).fetchall()

    result = []
    for r in rows:
        d = dict(r)
        d["rules_fired"]  = json.loads(d.get("rules_fired")  or "[]")
        d["tactics_seen"] = json.loads(d.get("tactics_seen") or "[]")
        result.append(d)
    return result


def get_ioc(ip: str) -> dict | None:
    """Look up a single IP in the IOC table."""
    with _conn() as con:
        row = con.execute("SELECT * FROM iocs WHERE ip=?", (ip,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["rules_fired"]  = json.loads(d.get("rules_fired")  or "[]")
    d["tactics_seen"] = json.loads(d.get("tactics_seen") or "[]")
    return d


# ─────────────────────────────────────────────────────────────────────────────
# Fired rules persistence (priority 5)
# ─────────────────────────────────────────────────────────────────────────────

def _today() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d")


def load_fired_rules() -> set[str]:
    """
    Load rule names that fired TODAY from the DB.
    Called on server startup to restore the fired-rules set into AlertBuffer.
    Rules from previous days are ignored — each day is a fresh detection window.
    """
    today = _today()
    try:
        with _conn() as con:
            rows = con.execute(
                "SELECT rule_name FROM fired_rules WHERE window_key=?",
                (today,)
            ).fetchall()
        fired = {r["rule_name"] for r in rows}
        if fired:
            logger.info("Restored %d fired rules from DB for %s", len(fired), today)
        return fired
    except Exception as e:
        logger.error("Failed to load fired rules: %s", e)
        return set()


def persist_fired_rule(rule_name: str):
    """
    Persist a rule name to the DB so it survives a server restart.
    Called every time a new finding fires in server.py.
    """
    now   = datetime.utcnow().isoformat()
    today = _today()
    try:
        with _conn() as con:
            con.execute("""
                INSERT OR REPLACE INTO fired_rules (rule_name, fired_at, window_key)
                VALUES (?, ?, ?)
            """, (rule_name, now, today))
    except Exception as e:
        logger.error("Failed to persist fired rule '%s': %s", rule_name, e)


def clear_old_fired_rules():
    """
    Delete fired_rules rows older than today.
    Called on startup to prevent the table growing indefinitely.
    """
    today = _today()
    try:
        with _conn() as con:
            deleted = con.execute(
                "DELETE FROM fired_rules WHERE window_key != ?", (today,)
            ).rowcount
        if deleted:
            logger.info("Cleared %d stale fired_rules rows from previous days", deleted)
    except Exception as e:
        logger.error("Failed to clear old fired rules: %s", e)