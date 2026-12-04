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
        if db.query(Finding).count() >= 25:
            return
        t1 = db.query(Target).filter_by(domain="demo-shop.proofhunt.local").first()
        t2 = db.query(Target).filter_by(domain="docs-fixture.proofhunt.local").first()
        if t1 is None:
            t1 = Target(
                name="Demo Commerce Portal (Synthetic Fixture)",
                domain="demo-shop.proofhunt.local",
                url="https://demo-shop.proofhunt.local",
                category="E-Commerce Fixture",
                description="Controlled synthetic target for sanitized portfolio evaluation.",
                scope_type="IN_SCOPE",
                authorization_status="AUTHORIZED_SYNTHETIC_DEMO",
            )
            db.add(t1)
        if t2 is None:
            t2 = Target(
                name="Portal Documentation Fixture (Synthetic)",
                domain="docs-fixture.proofhunt.local",
                url="https://docs-fixture.proofhunt.local",
                category="Documentation Fixture",
                description="Read-only synthetic accessibility and SEO fixture.",
                scope_type="IN_SCOPE",
                authorization_status="AUTHORIZED_SYNTHETIC_DEMO",
            )
            db.add(t2)
        db.flush()

        f1 = Finding(
            target_id=t1.id,
            audit_type=AuditType.SECURITY.value,
            category="HTTP Security Headers",
            title="Missing Content-Security-Policy (CSP) Header on Checkout Fixture",
            description="Synthetic fixture response omits a Content-Security-Policy directive restricting inline script execution.",
            severity=FindingSeverity.HIGH.value,
            status=FindingStatus.DRAFT.value,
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
            status=FindingStatus.DRAFT.value,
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
            status=FindingStatus.DRAFT.value,
            affected_url="https://docs-fixture.proofhunt.local/",
            remediation_guidance="Add <link rel='canonical'> in document head.",
        )
        db.add_all([f1, f2, f3])

        # Expand to 25 distinct website-quality fixture scenarios & 75 synthetic findings
        scenario_specs = [
            (AuditType.ACCESSIBILITY.value, "WCAG 2.2 AA Images", "Missing Image Alternative Text on Hero Banner", FindingSeverity.MEDIUM.value, "/catalog", "Add descriptive alt text to product hero image."),
            (AuditType.ACCESSIBILITY.value, "WCAG 2.2 AA Forms", "Missing Form Label on Newsletter Email Input", FindingSeverity.HIGH.value, "/footer", "Associate <label for='email'> with input."),
            (AuditType.ACCESSIBILITY.value, "WCAG 2.2 AA Structure", "Skipped Heading Hierarchy (H1 to H4)", FindingSeverity.LOW.value, "/docs", "Use sequential h1 -> h2 -> h3 heading levels."),
            (AuditType.ACCESSIBILITY.value, "WCAG 2.2 AA Keyboard", "Keyboard Trap in Modal Dialog Focus Loop", FindingSeverity.HIGH.value, "/checkout", "Restore Escape key handler and focus return."),
            (AuditType.SEO.value, "Metadata & Crawlability", "Missing Document Title on Fixture Subpage", FindingSeverity.MEDIUM.value, "/pricing", "Set unique <title> element per route."),
            (AuditType.SEO.value, "Metadata & Crawlability", "Missing Meta Description on Fixture Category", FindingSeverity.LOW.value, "/categories", "Add concise 140-char meta description."),
            (AuditType.SEO.value, "Metadata & Crawlability", "Duplicate OpenGraph Metadata Tags", FindingSeverity.LOW.value, "/blog", "Deduplicate og:title tags in layout."),
            (AuditType.FUNCTIONAL.value, "Navigation Integrity", "Broken Internal Anchor Link in Sidebar", FindingSeverity.MEDIUM.value, "/docs/guide", "Update href to valid #section-overview."),
            (AuditType.PERFORMANCE.value, "Asset Optimization", "Oversized Uncompressed PNG Fixture Asset (4.2 MB)", FindingSeverity.MEDIUM.value, "/gallery", "Convert hero fixture asset to WebP/AVIF."),
            (AuditType.PERFORMANCE.value, "Core Web Vitals", "Cumulative Layout Shift from Unsized Banner", FindingSeverity.MEDIUM.value, "/home", "Reserve explicit width/height attributes."),
            (AuditType.PERFORMANCE.value, "Bundle & Caching", "Unminified Legacy Script Loaded Synchronously", FindingSeverity.LOW.value, "/legacy", "Defer non-critical fixture script."),
            (AuditType.FUNCTIONAL.value, "Loading States", "Missing Loading Indicator During Filter Change", FindingSeverity.LOW.value, "/search", "Show accessible loading skeleton state."),
            (AuditType.FUNCTIONAL.value, "Form Validation", "Invalid Postal Code Accepted Without Guard", FindingSeverity.MEDIUM.value, "/address", "Validate postal pattern before submit."),
            (AuditType.FUNCTIONAL.value, "Error Messaging", "Ambiguous Generic Form Error Banner", FindingSeverity.LOW.value, "/support", "Display field-specific validation hint."),
            (AuditType.FUNCTIONAL.value, "Routing & 404", "Broken Fixture Breadcrumb Parent Route", FindingSeverity.MEDIUM.value, "/orders/404", "Route breadcrumb cleanly to /orders."),
            (AuditType.FUNCTIONAL.value, "Deduplication", "Duplicate Accessibility Finding Across 3 Routes", FindingSeverity.LOW.value, "/shared-nav", "Cluster identical symptom via canonical key."),
            (AuditType.UI_UX.value, "Responsive Layout", "Horizontal Scroll Overflow at 360px Mobile", FindingSeverity.HIGH.value, "/pricing-table", "Wrap wide pricing table in responsive grid."),
            (AuditType.UI_UX.value, "Empty States", "Blank Panel Shown When Filter Returns Zero", FindingSeverity.LOW.value, "/archive", "Render actionable empty-state reset button."),
            (AuditType.UI_UX.value, "Status Consistency", "Inconsistent Badge Color for Resolved State", FindingSeverity.LOW.value, "/tickets", "Standardize semantic status palette."),
            (AuditType.SECURITY.value, "Safe Config Review", "Permissive Referrer-Policy Header on Fixture", FindingSeverity.LOW.value, "/checkout", "Set strict-origin-when-cross-origin."),
            (AuditType.FUNCTIONAL.value, "Evidence Management", "Verified SHA-256 Fixture Snapshot Provenance", FindingSeverity.INFO.value, "/evidence", "Preserve immutable evidence hash record."),
            (AuditType.UI_UX.value, "Severity Comparison", "High vs Medium Triage Score Benchmark", FindingSeverity.MEDIUM.value, "/triage", "Compare remediation effort vs impact."),
        ]
        for idx, (atype, cat, title, sev, path, fix) in enumerate(scenario_specs):
            for dup_copy in range(3):
                tgt = t1 if (idx + dup_copy) % 2 == 0 else t2
                db.add(
                    Finding(
                        target_id=tgt.id,
                        audit_type=atype,
                        category=cat,
                        title=title if dup_copy == 0 else f"{title} (Fixture Variant #{dup_copy + 1})",
                        description=f"Controlled synthetic scenario #{idx + 4} on {tgt.domain}{path}.",
                        severity=sev,
                        status=FindingStatus.CONFIRMED.value if dup_copy == 1 else FindingStatus.DRAFT.value,
                        affected_url=f"{tgt.url}{path}",
                        remediation_guidance=fix,
                    )
                )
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
