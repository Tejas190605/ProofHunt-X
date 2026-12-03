"""Comprehensive unit & integration tests for the Website Functional Audit Engine using a controlled local test website."""
import asyncio
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Generator
import pytest
from sqlalchemy.orm import Session

from app.automation.functional_audit import (
    FunctionalAuditConfig,
    FunctionalAuditEngine,
    FunctionalCategory,
    WebsiteCrawler,
    StaticFunctionalAnalyzer,
    PlaywrightInspector,
)
from app.models import Target, Investigation, AuditJob
from app.models.enums import AuditType, TargetStatus, InvestigationStatus, AuditJobStatus


class ControlledBenchmarkServer(BaseHTTPRequestHandler):
    """Custom HTTP handler serving deliberate functional anomalies for testing."""

    def log_message(self, format, *args):
        pass  # Suppress HTTP logging during test runs

    def do_GET(self):
        if self.path == "/":
            html = """<!DOCTYPE html>
<html>
<head>
    <title>Functional Audit Test Benchmark</title>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="/missing-styles.css">
    <script src="/missing-script.js"></script>
</head>
<body>
    <header>
        <nav>
            <a href="/valid-subpage">Valid Subpage</a>
            <a href="/dead-link">Broken 404 Link</a>
            <a href="#missing-anchor">Broken In-Page Jump</a>
        </nav>
    </header>
    <main>
        <h1>Welcome {{ user_profile_name }}</h1>
        <img src="" alt="Empty Src Image">
        <img src="/broken-image.png" alt="404 Image">
        
        <form>
            <input type="text" name="username" required>
            <!-- Form with inputs but no submit button -->
        </form>

        <form>
            <!-- Form missing action attribute -->
            <button type="submit">Submit Form</button>
        </form>

        <button onclick="javascript:void(0)">Dead Action Button</button>

        <input type="search" name="q" placeholder="Search documentation">

        <!-- Mobile horizontal layout overflow (width 700px exceeds 375px mobile viewport) -->
        <div style="width: 700px; height: 20px; background: red;">Wide Content Overflow Box</div>
    </main>
</body>
</html>"""
            self._send_html(html)

        elif self.path == "/valid-subpage":
            html = """<!DOCTYPE html>
<html>
<head>
    <title>Valid Subpage</title>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body>
    <header>
        <nav>
            <a href="/">Home</a>
            <a href="/valid-subpage">Valid Subpage</a>
        </nav>
    </header>
    <main>
        <p>This is a completely valid subpage containing authentic body text.</p>
    </main>
</body>
</html>"""
            self._send_html(html)

        elif self.path == "/empty-page":
            html = """<!DOCTYPE html><html><head><title>Empty</title><meta name="viewport" content="width=device-width, initial-scale=1.0"></head><body></body></html>"""
            self._send_html(html)

        elif self.path == "/server-error":
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"500 Internal Server Error")

        elif self.path == "/redirect-loop":
            self.send_response(302)
            self.send_header("Location", "/redirect-loop-2")
            self.end_headers()

        elif self.path == "/redirect-loop-2":
            self.send_response(302)
            self.send_header("Location", "/redirect-loop")
            self.end_headers()

        elif self.path == "/js-error":
            html = """<!DOCTYPE html>
<html>
<head>
    <title>JS Runtime Error</title>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body>
    <h1>JavaScript Test</h1>
    <script>
        throw new Error("Deliberate Uncaught Runtime Exception");
    </script>
</body>
</html>"""
            self._send_html(html)

        elif self.path == "/bad-metadata":
            html = """<!DOCTYPE html>
<html>
<head>
    <!-- Intentionally missing <title> and missing <meta name="viewport"> -->
</head>
<body>
    <p>Page missing title and viewport metadata completely.</p>
</body>
</html>"""
            self._send_html(html)

        else:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"404 Not Found")

    def _send_html(self, html: str, status: int = 200):
        body_bytes = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body_bytes)))
        self.end_headers()
        self.wfile.write(body_bytes)


@pytest.fixture(scope="module")
def local_benchmark_server() -> Generator[str, None, None]:
    """Start local threaded HTTP test server on an ephemeral port."""
    server = HTTPServer(("127.0.0.1", 0), ControlledBenchmarkServer)
    port = server.server_port
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    base_url = f"http://127.0.0.1:{port}"

    yield base_url

    server.shutdown()
    server.server_close()


@pytest.mark.asyncio
async def test_crawler_page_discovery(local_benchmark_server):
    """Verify crawler correctly discovers permitted pages while respecting depth."""
    config = FunctionalAuditConfig(
        target_url=local_benchmark_server,
        target_id="test-target-id",
        max_depth=2,
        max_pages=10,
        rate_limit_delay=0.0,
        allow_private_ips=True,  # Local test
    )

    crawler = WebsiteCrawler(config)
    pages = await crawler.crawl()

    assert len(pages) >= 2
    urls = [p.url for p in pages]
    assert any("/valid-subpage" in u for u in urls)


@pytest.mark.asyncio
async def test_static_detectors_on_benchmark_site(local_benchmark_server):
    """Verify static analysis detects broken links, images, resources, forms, template variables."""
    config = FunctionalAuditConfig(
        target_url=local_benchmark_server,
        target_id="test-target-id",
        max_depth=1,
        max_pages=5,
        rate_limit_delay=0.0,
        allow_private_ips=True,
    )

    crawler = WebsiteCrawler(config)
    pages = await crawler.crawl()

    analyzer = StaticFunctionalAnalyzer(pages, timeout=5.0)
    findings = await analyzer.run_all_checks()

    categories = {f.category for f in findings}

    # Verify key static modules were triggered
    assert FunctionalCategory.BROKEN_LINK in categories or FunctionalCategory.BROKEN_NAVIGATION in categories
    assert FunctionalCategory.BROKEN_IMAGE in categories
    assert FunctionalCategory.MISSING_RESOURCE in categories
    assert FunctionalCategory.FORM_ERROR in categories
    assert FunctionalCategory.MISSING_ELEMENT in categories  # {{ user_profile_name }}


@pytest.mark.asyncio
async def test_playwright_inspector_js_error_and_overflow(local_benchmark_server):
    """Verify Playwright catches unhandled exceptions, mobile layout overflow, and dead buttons."""
    config = FunctionalAuditConfig(
        target_url=local_benchmark_server,
        target_id="test-target-id",
        check_playwright=True,
        check_responsive=True,
        allow_private_ips=True,
    )

    inspector = PlaywrightInspector(config)
    # Inspect root (has overflow + dead button) and /js-error (has uncaught exception)
    test_urls = [local_benchmark_server, f"{local_benchmark_server}/js-error"]
    findings = await inspector.inspect_pages(test_urls)

    categories = {f.category for f in findings}

    # 1. Verify JavaScript Error detection (Module 08)
    assert FunctionalCategory.JAVASCRIPT_ERROR in categories

    # 2. Verify Responsive Overflow detection (Module 12)
    assert FunctionalCategory.RESPONSIVE_OVERFLOW in categories

    # 3. Verify Dead Button detection (Module 15)
    assert FunctionalCategory.BROKEN_BUTTON in categories


@pytest.mark.asyncio
async def test_full_functional_audit_engine_execution(local_benchmark_server, db_session: Session):
    """Verify end-to-end FunctionalAuditEngine saves standardized findings and evidence in SQLite."""
    # 1. Setup DB records
    target = Target(
        name="Benchmark Target",
        domain="127.0.0.1",
        url=local_benchmark_server,
        status=TargetStatus.ACTIVE.value,
    )
    db_session.add(target)
    db_session.commit()
    db_session.refresh(target)

    inv = Investigation(
        target_id=target.id,
        name="Functional Audit Test Campaign",
        status=InvestigationStatus.QUEUED.value,
    )
    db_session.add(inv)
    db_session.commit()
    db_session.refresh(inv)

    job = AuditJob(
        investigation_id=inv.id,
        audit_type=AuditType.FUNCTIONAL.value,
        status=AuditJobStatus.PENDING.value,
    )
    db_session.add(job)
    db_session.commit()
    db_session.refresh(job)

    # 2. Configure and run engine
    config = FunctionalAuditConfig(
        target_url=local_benchmark_server,
        target_id=target.id,
        investigation_id=inv.id,
        audit_job_id=job.id,
        max_depth=2,
        max_pages=8,
        rate_limit_delay=0.0,
        check_playwright=True,
        check_responsive=True,
        allow_private_ips=True,
    )

    engine = FunctionalAuditEngine(db_session, config)
    result = await engine.execute()

    assert result["success"] is True
    assert result["findings_count"] > 0
    assert result["pages_crawled"] >= 2

    # 3. Verify DB state
    db_session.refresh(job)
    assert job.status == AuditJobStatus.COMPLETED.value
    assert job.progress_percent == 100

    db_session.refresh(inv)
    assert inv.status == InvestigationStatus.COMPLETED.value

    # Verify findings were saved with evidence
    findings = job.findings
    assert len(findings) == result["findings_count"]
    for f in findings:
        assert f.audit_type == AuditType.FUNCTIONAL.value
        assert f.reproduction_steps is not None
        assert f.remediation_guidance is not None
        assert f.cvss_score is not None
        assert len(f.evidence) > 0  # Evidence record attached!

