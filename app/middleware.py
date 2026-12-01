import logging
import os
import time
from collections import defaultdict, deque
from fastapi import Request, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings

# Configure structured audit logging to both stdout (Docker logs) and persistent file
LOG_DIR = "logs"
os.makedirs(LOG_DIR, exist_ok=True)

audit_logger = logging.getLogger("parking_api.security")
audit_logger.setLevel(logging.INFO)

if not audit_logger.handlers:
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )
    file_handler = logging.FileHandler(f"{LOG_DIR}/security.log")
    file_handler.setFormatter(formatter)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)

    audit_logger.addHandler(file_handler)
    audit_logger.addHandler(stream_handler)


def get_client_ip(request: Request) -> str:
    """
    Resolve the originating client IP address.

    Behind Nginx Proxy Manager every request reaches the API from the proxy's internal
    Docker IP, so the real client IP comes from `X-Real-IP`, which NPM overwrites with
    the TCP peer address (a client cannot forge it). `X-Forwarded-For` is NOT used:
    its first value is supplied by the client and could be spoofed to bypass limits.
    Proxy headers are only trusted when TRUST_PROXY_HEADERS=true (API not published directly).
    """
    if settings.TRUST_PROXY_HEADERS:
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip.strip()
    return request.client.host if request.client else "unknown"


class LoginAttemptLimiter:
    """
    Brute-force protection for POST /login (OWASP API2 / API4).
    Counts FAILED login attempts per client IP inside a sliding window; once the limit
    is reached, further attempts from that IP receive 429 until the window expires.
    """

    def __init__(self, max_attempts: int, window_seconds: int):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, ip: str) -> deque[float]:
        now = time.monotonic()
        attempts = self._failures[ip]
        while attempts and (now - attempts[0]) > self.window_seconds:
            attempts.popleft()
        return attempts

    def is_blocked(self, ip: str) -> bool:
        return len(self._prune(ip)) >= self.max_attempts

    def register_failure(self, ip: str) -> None:
        self._prune(ip).append(time.monotonic())

    def reset(self, ip: str) -> None:
        self._failures.pop(ip, None)


login_limiter = LoginAttemptLimiter(
    max_attempts=settings.LOGIN_MAX_ATTEMPTS,
    window_seconds=settings.LOGIN_WINDOW_SECONDS,
)


class SecurityAndRateLimitMiddleware(BaseHTTPMiddleware):
    """
    Combined perimeter security middleware providing:
    1. Sliding-window IP rate limiting (OWASP API4: Unrestricted Resource Consumption).
    2. Reverse-proxy awareness via the `X-Real-IP` header set by Nginx Proxy Manager
       (only when TRUST_PROXY_HEADERS=true, see `get_client_ip`).
    3. Security response headers hardening (nosniff, frame denial, HSTS).
    4. Structured security audit logging for every HTTP request and status outcome.
    """

    def __init__(self, app):
        super().__init__(app)
        # Maps client_ip -> deque of request timestamps (in monotonic seconds)
        self._request_log: dict[str, deque[float]] = defaultdict(deque)
        self._window_seconds = 60.0

    async def dispatch(self, request: Request, call_next):
        start_time = time.perf_counter()
        client_ip = get_client_ip(request)
        now = time.monotonic()

        # Evict timestamps older than the 60-second sliding window
        timestamps = self._request_log[client_ip]
        while timestamps and (now - timestamps[0]) > self._window_seconds:
            timestamps.popleft()

        if len(timestamps) >= settings.RATE_LIMIT_PER_MINUTE:
            audit_logger.warning(
                f"RATE_LIMIT_EXCEEDED | ip={client_ip} | method={request.method} | path={request.url.path}"
            )
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded. Please retry after 60 seconds."},
                headers={"Retry-After": "60"},
            )

        timestamps.append(now)

        response = await call_next(request)
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

        # Inject defensive HTTP security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Cache-Control"] = "no-store"

        log_level = logging.WARNING if response.status_code in (401, 403, 429) else logging.INFO
        audit_logger.log(
            log_level,
            f"HTTP_ACCESS | ip={client_ip} | method={request.method} | "
            f"path={request.url.path} | status={response.status_code} | duration_ms={elapsed_ms}",
        )

        return response
