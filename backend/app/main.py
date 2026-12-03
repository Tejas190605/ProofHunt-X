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


def _seed_public_demo_fixtures() -> None:
    """Idempotently seed controlled synthetic targets, findings, and a sample report for PUBLIC_DEMO_MODE."""
    from app.database import SessionLocal
    from app.models.target import Target
    from app.models.finding import Finding
    from app.models.report import Report
    from app.models.enums import AuditType, FindingSeverity, FindingStatus, ReportFormat, ReportStatus

    db = SessionLocal()
    try:
        if db.query(Target).count() > 0:
            return
        t1 = Target(
            name="Demo Commerce Portal (Synthetic Fixture)",
            domain="demo-shop.proofhunt.local",
            url="https://demo-shop.proofhunt.local",
            category="E-Commerce Fixture",
            description="Controlled synthetic target for sanitized portfolio evaluation.",
            scope_type="IN_SCOPE",
            authorization_status="AUTHORIZED_SYNTHETIC_DEMO",
        )
        t2 = Target(
            name="Portal Documentation Fixture (Synthetic)",
            domain="docs-fixture.proofhunt.local",
            url="https://docs-fixture.proofhunt.local",
            category="Documentation Fixture",
            description="Read-only synthetic accessibility and SEO fixture.",
            scope_type="IN_SCOPE",
            authorization_status="AUTHORIZED_SYNTHETIC_DEMO",
        )
        db.add_all([t1, t2])
        db.flush()

        f1 = Finding(
            target_id=t1.id,
            audit_type=AuditType.SECURITY.value,
            category="HTTP Security Headers",
            title="Missing Content-Security-Policy (CSP) Header on Checkout Fixture",
            description="Synthetic fixture response omits a Content-Security-Policy directive restricting inline script execution.",
            severity=FindingSeverity.HIGH.value,
            status=FindingStatus.VERIFIED.value,
            affected_url="https://demo-shop.proofhunt.local/checkout",
            cwe_id="CWE-693",
            remediation_guidance="Configure a strict default-src 'self' Content-Security-Policy header.",
        )
        f2 = Finding(
            target_id=t1.id,
            audit_type=AuditType.ACCESSIBILITY.value,
            category="WCAG 2.2 AA Contrast",
            title="Insufficient Contrast Ratio on Secondary Cart Action Button",
            description="Measured contrast ratio 3.1:1 falls below WCAG 2.2 AA 4.5:1 threshold for normal text.",
            severity=FindingSeverity.MEDIUM.value,
            status=FindingStatus.VERIFIED.value,
            affected_url="https://demo-shop.proofhunt.local/cart",
            remediation_guidance="Darken button foreground text to #0F172A on light surface.",
        )
        f3 = Finding(
            target_id=t2.id,
            audit_type=AuditType.SEO.value,
            category="Metadata & Crawlability",
            title="Missing Canonical Link Tag on Fixture Landing Page",
            description="Synthetic documentation fixture omits rel='canonical' metadata.",
            severity=FindingSeverity.LOW.value,
            status=FindingStatus.VERIFIED.value,
            affected_url="https://docs-fixture.proofhunt.local/",
            remediation_guidance="Add <link rel='canonical'> in document head.",
        )
        db.add_all([f1, f2, f3])
        db.flush()

        r1 = Report(
            target_id=t1.id,
            title="Synthetic Website Quality & Security Dossier — demo-shop.proofhunt.local",
            format=ReportFormat.MARKDOWN.value,
            status=ReportStatus.FINALIZED.value,
            executive_summary="Controlled synthetic portfolio demonstration report covering 2 verified fixtures.",
            content="# ProofHunt X Synthetic Demonstration Report\n\n- **High:** Missing CSP Header (`CWE-693`)\n- **Medium:** WCAG 2.2 AA Contrast Ratio\n- **Low:** Missing Canonical Link\n",
            report_category="WEBSITE_QUALITY",
            includes_commercial_proposal=False,
        )
        db.add(r1)
        db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle manager: initialize SQLite database on startup."""
    logger.info("Initializing ProofHunt X Modular Monolith backend...")
    init_db()
    if settings.PUBLIC_DEMO_MODE:
        _seed_public_demo_fixtures()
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
