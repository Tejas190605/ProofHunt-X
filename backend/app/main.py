"""ProofHunt X FastAPI Application Entrypoint."""
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from app.config import get_settings
from app.database import init_db
from app.api.v1.api import api_router
from app.middleware import register_exception_handlers, RequestLoggingMiddleware

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("proofhuntx")
settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle manager: initialize SQLite database on startup."""
    logger.info("Initializing ProofHunt X Modular Monolith backend...")
    init_db()
    logger.info("Database initialized successfully with WAL mode.")
    yield
    logger.info("ProofHunt X backend shut down cleanly.")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=(
        "Foundational Modular Monolithic Backend for ProofHunt X.\n"
        "Strictly local Windows 11 application for ethical vulnerability tracking, "
        "evidence capture, and reproducible audit intelligence."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url=f"{settings.API_V1_PREFIX}/openapi.json",
    lifespan=lifespan,
)

# 1. Register centralized exception handlers
register_exception_handlers(app)

# 2. Register structured request logging & correlation ID middleware
app.add_middleware(RequestLoggingMiddleware)

# 3. CORS Middleware (strictly localhost origins)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
    allow_headers=["*"],
    expose_headers=["X-Request-ID", "X-Response-Time-MS"],
)

# 4. Server-side Public Demo Mode guard (blocks live external scanning & outreach)
_RESTRICTED_DEMO_PREFIXES = (
    "/api/v1/audits",
    "/api/v1/batch-audits",
    "/api/v1/batch_audits",
    "/api/v1/targets",
    "/api/v1/contacts",
    "/api/v1/outreach",
    "/api/v1/submissions",
    "/api/v1/research",
    "/api/v1/engagements",
    "/api/v1/opportunities",
)


@app.middleware("http")
async def enforce_public_demo_restrictions(request: Request, call_next):
    if settings.PUBLIC_DEMO_MODE and request.method in ("POST", "PUT", "PATCH", "DELETE"):
        path = request.url.path
        if any(path.startswith(prefix) for prefix in _RESTRICTED_DEMO_PREFIXES):
            return JSONResponse(
                status_code=403,
                content={"detail": "External scanning and disclosure dispatch are disabled in public sanitized portfolio mode."},
            )
    return await call_next(request)


# 5. Mount API v1 router
app.include_router(api_router, prefix=settings.API_V1_PREFIX)


@app.get("/", summary="Root Welcome Endpoint")
def read_root():
    """Root metadata endpoint."""
    return {
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
        "api_v1": settings.API_V1_PREFIX,
        "documentation": "/docs",
        "status": "ready",
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host=settings.BACKEND_HOST,
        port=settings.BACKEND_PORT,
        reload=settings.DEBUG,
    )
