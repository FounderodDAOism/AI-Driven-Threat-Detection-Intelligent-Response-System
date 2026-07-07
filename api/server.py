"""
server.py — FastAPI backend for SUNSIEMSOLUTION

Endpoints:
  GET  /                  — Dashboard (requires JWT cookie, else → /login)
  GET  /login             — Login page (public)
  POST /auth/login        — Validate credentials → set HttpOnly JWT cookie
  POST /auth/logout       — Clear cookie
  GET  /auth/me           — Return current username (requires JWT)
  GET  /auth/ws-token     — Return token for WebSocket (requires JWT cookie)
  POST /alert             — Wazuh alert ingestion (requires X-API-Key header)
  GET  /api/alerts        — Raw alert history (requires JWT)
  GET  /api/iocs          — Deduplicated IOC table (requires JWT)
  GET  /api/stats         — Finding counts by severity (requires JWT)
  GET  /api/history       — Paginated finding history (requires JWT)
  POST /api/chat          — AI SOC assistant (requires JWT)
  POST /api/report        — Generate reports (requires JWT)
  GET  /api/report/list   — List reports (requires JWT)
  GET  /api/report/{file} — Download report (requires JWT)
  GET  /health            — Health check (public)
  WS   /ws                — Live broadcast (?token=<jwt> required)
"""

import asyncio
import logging
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

# Load .env before anything reads os.environ
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

from engines.buffer             import AlertBuffer
from engines.models             import Alert, Finding
from engines.rules              import ALL_RULES
from engines.threat_hunting_rules import THREAT_HUNT_RULES
from engines.narrative          import generate_narrative
from engines.counterfactual     import score_actions, get_d3fend_for_tactic
from engines.explainer          import explain_finding
from engines.notifier           import send_alert_email
from engines.intel_apis         import vt_lookup_ip, abuse_lookup_ip, combine_verdict
from engines.db_manager         import (
    init_db, save_finding, get_recent_findings,
    get_stats, get_history_for_chat,
    get_all_iocs,
    load_fired_rules, persist_fired_rule, clear_old_fired_rules,
)
from engines.report_generator   import generate_all, list_reports
from engines.auth               import (
    check_credentials, check_rate_limit, clear_attempts, create_token,
    record_failed_attempt, require_api_key, require_jwt,
    security_headers_middleware, validate_ws_token,
)

# Gemini client — key from environment only
_GEMINI_KEY = os.environ.get("GEMINI_API_KEY", "")
if not _GEMINI_KEY:
    logging.warning("GEMINI_API_KEY not set — chat and narratives will return fallback text")

try:
    from google import genai as _genai
    _gemini_client = _genai.Client(api_key=_GEMINI_KEY) if _GEMINI_KEY else None
except Exception:
    _gemini_client = None

logger = logging.getLogger("project.server")

# ─────────────────────────────────────────────────────────────────────────────
# App setup
# ─────────────────────────────────────────────────────────────────────────────

app = FastAPI(title="SOC Threat Hunting API", docs_url=None, redoc_url=None)

if os.environ.get("ENABLE_DOCS") == "1":
    app = FastAPI(title="SOC Threat Hunting API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.environ.get("CORS_ORIGINS", "http://localhost:8000").split(","),
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)

app.middleware("http")(security_headers_middleware)

buffer   = AlertBuffer(window_seconds=300)
clients: list[WebSocket] = []
executor = ThreadPoolExecutor(max_workers=8)

# Project root — login.html and index.html sit here
ROOT_DIR    = Path(__file__).parent.parent
REPORTS_DIR = ROOT_DIR / "reports"

# All rules — Wazuh-ID rules + intelligent threat hunting rules
_ALL_ACTIVE_RULES = ALL_RULES + THREAT_HUNT_RULES

_raw_alerts: list[dict] = []
MAX_RAW_ALERTS = 1000


# ─────────────────────────────────────────────────────────────────────────────
# Startup
# ─────────────────────────────────────────────────────────────────────────────

@app.on_event("startup")
async def _startup():
    init_db()
    REPORTS_DIR.mkdir(exist_ok=True)

    # Restore fired rules from DB so restarts don't re-fire today's rules
    clear_old_fired_rules()
    previously_fired = load_fired_rules()
    for rule_name in previously_fired:
        buffer.mark_fired(rule_name)
    if previously_fired:
        logger.info("Restored %d fired rules from DB", len(previously_fired))

    logger.info("Server started — DB and reports directory ready")


# ─────────────────────────────────────────────────────────────────────────────
# HTML pages
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/login")
async def login_page():
    """Serve login.html — always public."""
    return FileResponse(ROOT_DIR / "login.html")


@app.get("/")
async def dashboard(request: Request):
    """
    Serve index.html ONLY if JWT cookie is valid.
    Unauthenticated requests are redirected to /login.
    The dashboard HTML is never sent to unauthenticated users.
    """
    token = request.cookies.get("soc_token", "")
    if not validate_ws_token(token):
        return RedirectResponse("/login", status_code=302)
    return FileResponse(ROOT_DIR / "index.html")


# ─────────────────────────────────────────────────────────────────────────────
# Auth endpoints
# ─────────────────────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str
    password: str


@app.post("/auth/login")
async def login(body: LoginRequest, request: Request):
    """
    Rate-limited login. On success sets an HttpOnly JWT cookie and
    returns token metadata. On failure increments the per-IP counter.
    """
    check_rate_limit(request)

    if not check_credentials(body.username, body.password):
        record_failed_attempt(request)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    clear_attempts(request)
    token = create_token(body.username)
    logger.info("Login: %s from %s",
                body.username, request.client.host if request.client else "unknown")

    response = JSONResponse({
        "token":      token,
        "username":   body.username,
        "expires_in": int(os.environ.get("JWT_EXPIRE_HOURS", "8")) * 3600,
    })
    response.set_cookie(
        key="soc_token",
        value=token,
        httponly=True,
        samesite="strict",
        secure=request.url.scheme == "https",
        max_age=int(os.environ.get("JWT_EXPIRE_HOURS", "8")) * 3600,
    )
    return response


@app.post("/auth/logout")
async def logout():
    """Clear the session cookie."""
    response = JSONResponse({"status": "logged out"})
    response.delete_cookie("soc_token")
    return response


@app.get("/auth/me")
async def auth_me(user=Depends(require_jwt)):
    """Return current user — called by index.html to show username chip."""
    return {"username": user.get("sub"), "valid": True}


@app.get("/auth/ws-token")
async def ws_token(request: Request):
    """
    JS can't read HttpOnly cookies, so index.html calls this endpoint
    (cookie sent automatically) to get a token it can use in the
    WebSocket URL query param: ws://host/ws?token=<jwt>
    """
    token = request.cookies.get("soc_token", "")
    if not validate_ws_token(token):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Not authenticated")
    return {"token": token}


# ─────────────────────────────────────────────────────────────────────────────
# Health (public)
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    return {
        "status":            "ok",
        "buffer_size":       len(buffer.get_all()),
        "connected_clients": len(clients),
        "raw_alerts_stored": len(_raw_alerts),
        "gemini_configured": bool(_GEMINI_KEY),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _alert_to_dict(alert: Alert) -> dict:
    return {
        "id":               alert.id,
        "timestamp":        alert.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rule_id":          alert.rule_id,
        "rule_description": alert.rule_description,
        "agent_name":       alert.agent_name,
        "src_ip":           alert.src_ip or "—",
        "dst_ip":           alert.dst_ip or "—",
        "level":            alert.level,
        "full_log":         (alert.full_log or "")[:300],
    }


class WazuhAlert(BaseModel):
    id: str = ""
    timestamp: str = ""
    rule: dict = {}
    agent: dict = {}
    data: dict = {}
    full_log: str = ""


async def broadcast(payload: dict):
    dead = []
    for ws in clients:
        try:
            await ws.send_json(payload)
        except Exception:
            dead.append(ws)
    for ws in dead:
        if ws in clients:
            clients.remove(ws)


# ─────────────────────────────────────────────────────────────────────────────
# Finding processor
# ─────────────────────────────────────────────────────────────────────────────

async def _process_finding(finding: Finding) -> dict:
    finding.d3fend_technique = get_d3fend_for_tactic(finding.mitre_tactic)
    narrative = await generate_narrative(finding)

    loop = asyncio.get_event_loop()
    shap_features = await loop.run_in_executor(executor, explain_finding, finding)
    actions       = await loop.run_in_executor(executor, score_actions, finding)
    finding.shap_features = shap_features

    await loop.run_in_executor(executor, send_alert_email, finding, actions, narrative)

    src_ip = next(
        (a.src_ip for a in reversed(finding.matched_alerts) if a.src_ip), None
    )
    vt_result, abuse_result = {}, {}
    intel_verdict, intel_emoji = "", ""
    if src_ip:
        vt_result, abuse_result = await asyncio.gather(
            loop.run_in_executor(executor, vt_lookup_ip,    src_ip),
            loop.run_in_executor(executor, abuse_lookup_ip, src_ip),
        )
        intel_verdict, intel_emoji = combine_verdict(vt_result, abuse_result)
        logger.info("Intel %s → VT:%s AbuseIPDB:%s → %s",
                    src_ip, vt_result.get("verdict"), abuse_result.get("verdict"), intel_verdict)

    payload = {
        "type":             "finding",
        "id":               str(uuid.uuid4()),
        "timestamp":        _utcnow_iso(),
        "fired_at":         _utcnow_iso(),
        "rule_name":        finding.rule_name,
        "mitre_tactic":     finding.mitre_tactic,
        "mitre_technique":  finding.mitre_technique,
        "d3fend_technique": finding.d3fend_technique,
        "severity":         finding.severity,
        "summary":          finding.summary,
        "narrative":        narrative,
        "shap_features":    shap_features,
        "actions":          actions,
        "rule_source":      getattr(finding, "rule_source", "wazuh"),
        "timeline": [
            {
                "timestamp":        a.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "rule_description": a.rule_description,
                "src_ip":           a.src_ip,
                "dst_ip":           a.dst_ip,
                "level":            a.level,
                "agent_name":       a.agent_name,
            }
            for a in finding.matched_alerts
        ],
        "intel":         {"vt": vt_result, "abuse": abuse_result},
        "intel_verdict": intel_verdict,
        "intel_emoji":   intel_emoji,
    }

    await loop.run_in_executor(executor, save_finding, payload)
    return payload


async def _dispatch_finding(finding: Finding):
    try:
        result = await _process_finding(finding)
        await broadcast(result)
        logger.info("Broadcast finding: %s (%s)", finding.rule_name, finding.severity)
    except Exception as e:
        logger.error("Error processing finding '%s': %s", finding.rule_name, e, exc_info=True)


# ─────────────────────────────────────────────────────────────────────────────
# Alert ingestion — requires X-API-Key header
# ─────────────────────────────────────────────────────────────────────────────

@app.post("/alert")
async def receive_alert(payload: WazuhAlert, _=Depends(require_api_key)):
    alert = Alert(
        id               = payload.id or str(uuid.uuid4()),
        timestamp        = datetime.utcnow(),
        rule_id          = int(payload.rule.get("id", 0)),
        rule_description = payload.rule.get("description", ""),
        agent_name       = payload.agent.get("name", "unknown"),
        src_ip           = payload.data.get("srcip") or payload.data.get("src_ip"),
        dst_ip           = payload.data.get("dstip") or payload.data.get("dst_ip"),
        full_log         = payload.full_log,
        level            = int(payload.rule.get("level", 0)),
    )
    buffer.add(alert)

    alert_dict = _alert_to_dict(alert)
    _raw_alerts.append(alert_dict)
    if len(_raw_alerts) > MAX_RAW_ALERTS:
        _raw_alerts.pop(0)

    await broadcast({"type": "alert", **alert_dict})

    findings: list[Finding] = []
    for rule in _ALL_ACTIVE_RULES:
        finding = rule(buffer)
        if finding:
            if buffer.has_fired(finding.rule_name):
                continue
            buffer.mark_fired(finding.rule_name)
            persist_fired_rule(finding.rule_name)   # survive restarts
            findings.append(finding)

    for finding in findings:
        asyncio.create_task(_dispatch_finding(finding))

    return {"status": "ok", "findings_fired": len(findings)}


# ─────────────────────────────────────────────────────────────────────────────
# Authenticated API routes
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/api/alerts")
async def get_raw_alerts(limit: int = 500, user=Depends(require_jwt)):
    recent = list(reversed(_raw_alerts[-limit:]))
    return {"alerts": recent, "total": len(_raw_alerts)}


@app.get("/api/iocs")
async def api_iocs(
    verdict: str = None,
    min_seen: int = 1,
    user=Depends(require_jwt),
):
    """
    Deduplicated IOC list. Each entry = one unique source IP with
    aggregated intel across all findings it appeared in.
    verdict filter: MALICIOUS | SUSPICIOUS | CLEAN
    min_seen: only IPs seen in >= N findings
    """
    loop = asyncio.get_event_loop()
    iocs = await loop.run_in_executor(
        executor, lambda: get_all_iocs(min_seen=min_seen, verdict_filter=verdict)
    )
    return {"iocs": iocs, "total": len(iocs)}


@app.get("/api/stats")
async def api_stats(user=Depends(require_jwt)):
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(executor, get_stats)


@app.get("/api/history")
async def api_history(severity: str = "all", limit: int = 100, user=Depends(require_jwt)):
    loop = asyncio.get_event_loop()
    rows = await loop.run_in_executor(
        executor, lambda: get_recent_findings(limit=limit, severity=severity)
    )
    return {"findings": rows, "total": len(rows)}


class ChatRequest(BaseModel):
    question: str


@app.post("/api/chat")
async def api_chat(body: ChatRequest, user=Depends(require_jwt)):
    question = body.question.strip()
    if not question:
        return {"answer": "Please ask a question."}
    if not _gemini_client:
        return {"answer": "GEMINI_API_KEY is not configured. Set it in your .env file."}

    loop = asyncio.get_event_loop()
    history_text = await loop.run_in_executor(
        executor, lambda: get_history_for_chat(limit=60)
    )

    prompt = (
        "You are an AI SOC assistant. A security analyst is asking you about "
        "recent threat hunting findings from this organisation's SIEM.\n\n"
        "RECENT FINDINGS:\n"
        f"{history_text}\n\n"
        "ANALYST QUESTION:\n"
        f"{question}\n\n"
        "Answer clearly and concisely. Use bullet points when listing IOCs or IPs. "
        "Stick only to what is in the findings above. "
        "If asked about malicious IPs, list them with their VT ratio and AbuseIPDB score."
    )

    try:
        response = await loop.run_in_executor(
            executor,
            lambda: _gemini_client.models.generate_content(
                model="gemini-2.5-flash", contents=prompt
            )
        )
        return {"answer": response.text}
    except Exception as e:
        logger.error("Gemini chat error: %s", e)
        return {"answer": f"AI error: {e}"}


@app.post("/api/report")
async def api_generate_report(limit: int = 200, user=Depends(require_jwt)):
    loop = asyncio.get_event_loop()
    paths = await loop.run_in_executor(executor, lambda: generate_all(limit=limit))
    return {
        "status":    "ok",
        "timestamp": paths["timestamp"],
        "files": {
            "json": Path(paths["json"]).name,
            "txt":  Path(paths["txt"]).name,
            "html": Path(paths["html"]).name,
        }
    }


@app.get("/api/report/list")
async def api_list_reports(user=Depends(require_jwt)):
    loop = asyncio.get_event_loop()
    files = await loop.run_in_executor(executor, list_reports)
    return {"reports": files}


@app.get("/api/report/{filename}")
async def api_download_report(filename: str, user=Depends(require_jwt)):
    safe_name = Path(filename).name
    file_path = REPORTS_DIR / safe_name
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(
        path=str(file_path),
        filename=safe_name,
        media_type="application/octet-stream",
    )


# ─────────────────────────────────────────────────────────────────────────────
# WebSocket — token validated via ?token=<jwt> query param
# ─────────────────────────────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    token = ws.query_params.get("token", "")
    if not validate_ws_token(token):
        await ws.close(code=4001)
        logger.warning("WebSocket rejected — invalid or missing token")
        return

    await ws.accept()
    clients.append(ws)
    logger.info("WebSocket connected. Total: %d", len(clients))
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        if ws in clients:
            clients.remove(ws)
        logger.info("WebSocket disconnected. Total: %d", len(clients))