"""
engines/auth.py — Authentication & Security for SUNSIEMSOLUTION

Provides:
  - JWT-based dashboard session tokens (HS256, configurable expiry)
  - API key validation for the /alert Wazuh ingestion endpoint
  - Login rate limiting (5 failures → 15 min lockout per IP)
  - Security headers middleware
  - FastAPI dependencies: require_jwt(), require_api_key()

Environment variables (add to .env):
  DASHBOARD_USERNAME   SOC analyst login username
  DASHBOARD_PASSWORD   SOC analyst login password  (use a strong password)
  JWT_SECRET           Random secret for signing tokens (min 32 chars)
  JWT_EXPIRE_HOURS     Token lifetime in hours (default: 8)
  WAZUH_API_KEY        API key Wazuh sends in X-API-Key header
"""

import os
import logging
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from jose import JWTError, jwt

logger = logging.getLogger("project.auth")

# ─────────────────────────────────────────────────────────────────────────────
# Config — all from environment
# ─────────────────────────────────────────────────────────────────────────────

def _require_env(key: str, default: str = "") -> str:
    val = os.environ.get(key, default)
    if not val:
        logger.error("Required env var %s is not set — auth will fail", key)
    return val

DASHBOARD_USERNAME = _require_env("DASHBOARD_USERNAME", "admin")
DASHBOARD_PASSWORD = _require_env("DASHBOARD_PASSWORD", "")
JWT_SECRET         = _require_env("JWT_SECRET", "")
JWT_ALGORITHM      = "HS256"
JWT_EXPIRE_HOURS   = int(os.environ.get("JWT_EXPIRE_HOURS", "8"))
WAZUH_API_KEY      = _require_env("WAZUH_API_KEY", "")

# Warn loudly if secrets look weak
if len(JWT_SECRET) < 32:
    logger.warning("JWT_SECRET is too short (< 32 chars) — use a random 64-char string")
if not DASHBOARD_PASSWORD:
    logger.warning("DASHBOARD_PASSWORD is not set — login will be disabled")
if not WAZUH_API_KEY:
    logger.warning("WAZUH_API_KEY is not set — /alert endpoint is unprotected")


# ─────────────────────────────────────────────────────────────────────────────
# Login rate limiter
# Simple in-memory per-IP tracker. Resets after LOCKOUT_SECONDS.
# ─────────────────────────────────────────────────────────────────────────────

MAX_ATTEMPTS      = 5
LOCKOUT_SECONDS   = 900   # 15 minutes

_login_attempts: dict[str, list[float]] = defaultdict(list)


def _get_client_ip(request: Request) -> str:
    """Extract real client IP, respecting X-Forwarded-For from a trusted proxy."""
    xff = request.headers.get("X-Forwarded-For")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def check_rate_limit(request: Request) -> None:
    """
    Raise HTTP 429 if the client IP has exceeded MAX_ATTEMPTS login failures
    within the last LOCKOUT_SECONDS.
    Call this BEFORE checking credentials so timing doesn't leak valid usernames.
    """
    ip = _get_client_ip(request)
    now = time.monotonic()
    cutoff = now - LOCKOUT_SECONDS

    # Evict old attempts
    _login_attempts[ip] = [t for t in _login_attempts[ip] if t > cutoff]

    if len(_login_attempts[ip]) >= MAX_ATTEMPTS:
        wait = int(LOCKOUT_SECONDS - (now - _login_attempts[ip][0]))
        logger.warning("Rate limit hit for IP %s — locked out for %ds", ip, wait)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts. Try again in {wait} seconds.",
            headers={"Retry-After": str(wait)},
        )


def record_failed_attempt(request: Request) -> None:
    ip = _get_client_ip(request)
    _login_attempts[ip].append(time.monotonic())
    remaining = MAX_ATTEMPTS - len(_login_attempts[ip])
    logger.warning("Failed login from %s — %d attempt(s) remaining", ip, max(0, remaining))


def clear_attempts(request: Request) -> None:
    ip = _get_client_ip(request)
    _login_attempts.pop(ip, None)


# ─────────────────────────────────────────────────────────────────────────────
# JWT helpers
# ─────────────────────────────────────────────────────────────────────────────

def create_token(username: str) -> str:
    """Create a signed JWT for the given username."""
    expire = datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRE_HOURS)
    payload = {
        "sub": username,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> Optional[dict]:
    """
    Decode and validate a JWT. Returns payload dict or None if invalid/expired.
    """
    if not JWT_SECRET:
        return None
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except JWTError:
        return None


# ─────────────────────────────────────────────────────────────────────────────
# FastAPI dependencies
# ─────────────────────────────────────────────────────────────────────────────

_bearer = HTTPBearer(auto_error=False)


def require_jwt(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
) -> dict:
    """
    FastAPI dependency — validates JWT from HttpOnly cookie (primary)
    or Authorization: Bearer header (fallback for programmatic clients).
    Raises HTTP 401 if missing/invalid/expired.
    """
    token = None

    # 1. HttpOnly cookie — set by /auth/login, sent automatically by browser
    token = request.cookies.get("soc_token")

    # 2. Authorization: Bearer header — fallback for non-browser API clients
    if not token and credentials and credentials.scheme.lower() == "bearer":
        token = credentials.credentials

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_token(token)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token invalid or expired — please log in again",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return payload


def require_api_key(request: Request) -> None:
    """
    FastAPI dependency — validates X-API-Key header for the /alert endpoint.
    Wazuh integration script sends this header; browsers never call /alert.

    Usage:
        @app.post("/alert")
        async def receive_alert(payload: WazuhAlert, _=Depends(require_api_key)):
            ...
    """
    if not WAZUH_API_KEY:
        # Key not configured — log warning but don't block (dev fallback)
        logger.warning("/alert received with no WAZUH_API_KEY configured — allowing")
        return

    key = request.headers.get("X-API-Key", "")
    if not key:
        logger.warning("Rejected /alert — missing X-API-Key header from %s",
                       _get_client_ip(request))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="X-API-Key header required",
        )

    # Constant-time comparison to prevent timing attacks
    import hmac
    if not hmac.compare_digest(key, WAZUH_API_KEY):
        logger.warning("Rejected /alert — invalid API key from %s",
                       _get_client_ip(request))
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid API key",
        )


# ─────────────────────────────────────────────────────────────────────────────
# WebSocket token validator
# FastAPI WebSocket endpoints can't use Depends() the same way,
# so we provide a standalone function.
# ─────────────────────────────────────────────────────────────────────────────

def validate_ws_token(token: str) -> bool:
    """
    Validate a JWT for a WebSocket connection.
    The client sends the token as a query param: /ws?token=<jwt>

    Returns True if valid, False otherwise.
    """
    if not token:
        return False
    return decode_token(token) is not None


# ─────────────────────────────────────────────────────────────────────────────
# Credential check
# ─────────────────────────────────────────────────────────────────────────────

def check_credentials(username: str, password: str) -> bool:
    """
    Validate username + password against environment-configured values.
    Uses constant-time comparison for both fields.
    """
    import hmac
    if not DASHBOARD_USERNAME or not DASHBOARD_PASSWORD:
        return False
    user_ok = hmac.compare_digest(username.encode(), DASHBOARD_USERNAME.encode())
    pass_ok  = hmac.compare_digest(password.encode(), DASHBOARD_PASSWORD.encode())
    return user_ok and pass_ok


# ─────────────────────────────────────────────────────────────────────────────
# Security headers middleware
# Add to app with: app.middleware("http")(security_headers_middleware)
# ─────────────────────────────────────────────────────────────────────────────

async def security_headers_middleware(request: Request, call_next):
    """
    Adds security headers to every HTTP response.
    Attach with @app.middleware("http") in server.py.
    """
    response = await call_next(request)
    response.headers["X-Content-Type-Options"]    = "nosniff"
    response.headers["X-Frame-Options"]           = "DENY"
    response.headers["X-XSS-Protection"]          = "1; mode=block"
    response.headers["Referrer-Policy"]           = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"]        = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"]   = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "   # needed for inline <script> in index.html
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; "
        "connect-src 'self' ws://localhost:8000 wss://localhost:8000; "
        "img-src 'self' data:;"
    )
    # Only set HSTS if behind HTTPS (don't break plain HTTP dev)
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response
