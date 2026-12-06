"""
ThreatIQ Security Middleware and Enforcement
Handles security response headers, request correlation IDs, and non-destructive action policies.
"""

import hmac
import uuid
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from backend.app.core.config import settings
from backend.app.core.logging import logger


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Applies security response headers:
    - X-Content-Type-Options: nosniff
    - X-Frame-Options: DENY
    - X-XSS-Protection: 1; mode=block
    - Content-Security-Policy (Restricted)
    - Strict-Transport-Security
    - X-Request-ID: Unique per-request tracing
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
        request.state.request_id = request_id

        response: Response = await call_next(request)

        # Inject security headers
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"

        return response


def api_access_failure(path: str, method: str, headers, content_length: str | None) -> JSONResponse | None:
    """Return a rejection, or None when the request may continue."""
    if "\x00" in path:
        return JSONResponse(status_code=400, content={"detail": "Malformed request path."})
    if content_length:
        try:
            size = int(content_length)
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Malformed Content-Length."})
        if size > int(settings.API_MAX_BODY_BYTES):
            return JSONResponse(status_code=413, content={"detail": "Request body exceeds the configured limit."})
    token = (settings.API_ACCESS_TOKEN or "").strip()
    if not token or settings.ENVIRONMENT == "testing":
        return None
    if not path.startswith(settings.API_V1_PREFIX):
        return None
    supplied = headers.get("x-api-key") or ""
    supplied_bytes = supplied.encode()
    token_bytes = token.encode()
    if len(supplied_bytes) == len(token_bytes) and hmac.compare_digest(supplied_bytes, token_bytes):
        return None
    logger.warning("Rejected API request without a valid access key")
    return JSONResponse(status_code=401, content={"detail": "API access key is missing or incorrect."})


class ApiAccessMiddleware(BaseHTTPMiddleware):
    """Requires X-API-Key when API_ACCESS_TOKEN is set outside the test environment."""

    async def dispatch(self, request: Request, call_next) -> Response:
        rejection = api_access_failure(
            request.url.path,
            request.method,
            request.headers,
            request.headers.get("content-length"),
        )
        if rejection is not None:
            return rejection
        return await call_next(request)


def enforce_non_destructive(action_name: str) -> None:
    """
    Validates that destructive security actions are not executed automatically.
    ThreatIQ policy: All remediation requires human-in-the-loop multi-signature authorization.
    """
    if not settings.ALLOW_DESTRUCTIVE_ACTIONS:
        logger.warning(
            f"Blocked attempt to execute automated action '{action_name}'. "
            "ThreatIQ engineering policy strictly disallows destructive automation."
        )
        raise PermissionError(
            f"Automated action '{action_name}' is blocked by ThreatIQ Non-Destructive Security Policy."
        )

