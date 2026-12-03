"""Structured HTTP request logging and correlation ID middleware."""
import time
import uuid
import logging
from starlette.middleware.base import BaseHTTPMiddleware
from fastapi import Request

logger = logging.getLogger("proofhuntx.access")


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """Middleware that injects request IDs and logs request lifecycle with timing."""

    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
        request.state.request_id = request_id

        start_time = time.perf_counter()
        client_ip = request.client.host if request.client else "unknown"

        try:
            response = await call_next(request)
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

            response.headers["X-Request-ID"] = request_id
            response.headers["X-Response-Time-MS"] = str(duration_ms)

            # Suppress excessive health probe logs if desired, or log cleanly
            if request.url.path.startswith("/api/v1/health"):
                logger.debug(f"{request.method} {request.url.path} {response.status_code} - {duration_ms}ms")
            else:
                logger.info(
                    f"REQ {request_id[:8]} | {client_ip} | {request.method} {request.url.path} "
                    f"-> {response.status_code} ({duration_ms}ms)"
                )
            return response
        except Exception as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            logger.error(
                f"REQ {request_id[:8]} | {client_ip} | {request.method} {request.url.path} "
                f"FAILED with {type(exc).__name__} ({duration_ms}ms)"
            )
            raise

