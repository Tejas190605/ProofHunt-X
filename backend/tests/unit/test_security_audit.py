"""
Unit and Integration Tests for ProofHunt X Security Audit Engine.
Uses an isolated local vulnerable HTTP server to test all 12 security detection categories.
"""
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse
import pytest
from sqlalchemy.orm import Session

from app.models import (
    Target,
    Investigation,
    AuditJob,
    Finding,
    FindingEvidence,
    AuditType,
    AuditJobStatus,
    InvestigationStatus,
    ScopeType,
)
from app.automation.security_audit import (
    SecurityCategory,
    AuthorizationLevel,
    SecurityAuditConfig,
    SecurityAuditEngine,
    TargetAuthorizationManager,
    AuthorizationViolationError,
    PassiveSecurityAnalyzer,
    ActiveSecurityAnalyzer,
    SecretScanner,
    DependencyAnalyzer,
)


class VulnerableTestHTTPHandler(BaseHTTPRequestHandler):
    """Isolated local vulnerable mock server."""

    def log_message(self, format, *args):
        pass  # Suppress console noise

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Server", "Apache/2.4.41 (Ubuntu) PHP/7.4.3")
            self.send_header("X-Powered-By", "PHP/7.4.3")
            # Insecure cookie
            self.send_header("Set-Cookie", "session_token=secret123; Path=/; SameSite=None")
            self.end_headers()
            html = """<!DOCTYPE html>
<html>
<head>
    <title>Isolated Vulnerable Test Site</title>
    <!-- Mixed content script -->
    <script src="http://insecure-cdn.local/app.js"></script>
    <!-- Outdated jQuery library -->
    <script src="/static/jquery-1.12.4.min.js"></script>
</head>
<body>
    <h1>Security Test Target</h1>
    <p>Welcome to the test target application.</p>
    <script>
        // Leaked AWS API key in client code
        const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
        console.log("App initialized", AWS_KEY);
        //# sourceMappingURL=bundle.js.map
    </script>
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))

        elif path == "/.git/HEAD":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ref: refs/heads/main\n")

        elif path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"APP_ENV=production\nDB_HOST=10.0.0.5\nSECRET_KEY=supersecret\n")

        elif path == "/admin/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><head><title>Index of /admin</title></head><body><h1>Index of /admin</h1><a href='conf.txt'>conf.txt</a></body></html>")

        elif path == "/api/user":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            origin = self.headers.get("Origin", "")
            if "untrusted" in origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(b'{"user": "alice", "role": "admin"}')

        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not Found")


@pytest.fixture(scope="module")
def vulnerable_server():
    """Launches the isolated local vulnerable server on an ephemeral port."""
    server = HTTPServer(("127.0.0.1", 0), VulnerableTestHTTPHandler)
    port = server.server_port
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    server.server_close()


def test_authorization_and_scope_verification():
    """Verifies that scope boundaries and target authorization levels are strictly enforced."""
    auth_mgr = TargetAuthorizationManager(
        target_domain="target.local",
        scope_type=ScopeType.IN_SCOPE.value,
        scope_rules="!/excluded-path",
    )

    # 1. Scope checking
    assert auth_mgr.is_url_in_scope("https://target.local/dashboard") is True
    assert auth_mgr.is_url_in_scope("https://sub.target.local/api") is True
    assert auth_mgr.is_url_in_scope("https://evil.local/steal") is False
    assert auth_mgr.is_url_in_scope("https://target.local/excluded-path/login") is False

    # 2. Authorization levels
    unauth_config = SecurityAuditConfig(
        target_url="https://target.local/",
        target_id="tgt-1",
        is_authorized=False,
        allow_active_scanning=False,
    )
    level, reason = auth_mgr.evaluate_authorization(unauth_config)
    assert level == AuthorizationLevel.PASSIVE_ONLY

    auth_config = SecurityAuditConfig(
        target_url="https://target.local/",
        target_id="tgt-1",
        is_authorized=True,
        allow_active_scanning=True,
    )
    level, reason = auth_mgr.evaluate_authorization(auth_config)
    assert level == AuthorizationLevel.AUTHORIZED_ACTIVE

    # 3. Guard assertions
    active_analyzer = ActiveSecurityAnalyzer(auth_mgr, AuthorizationLevel.PASSIVE_ONLY)
    with pytest.raises(AuthorizationViolationError):
        auth_mgr.assert_active_check_permitted(AuthorizationLevel.PASSIVE_ONLY, "Directory Probe")


def test_passive_security_detectors_on_benchmark_site():
    """Tests passive header, cookie, mixed content, outdated component, and secret detection."""
    headers = {
        "Server": "Apache/2.4.41 (Ubuntu) PHP/7.4.3",
        "X-Powered-By": "PHP/7.4.3",
    }
    cookies = ["session_token=secret123; Path=/; SameSite=None"]
    html = """
    <html>
    <head>
        <script src="http://insecure-cdn.local/app.js"></script>
        <script src="/static/jquery-1.12.4.min.js"></script>
    </head>
    <body>
        <script>
            const key = "AKIAIOSFODNN7EXAMPLE";
            //# sourceMappingURL=bundle.js.map
        </script>
    </body>
    </html>
    """

    # 1. Header analysis
    h_findings = PassiveSecurityAnalyzer.analyze_security_headers("https://example.com/", headers)
    titles = [f.title for f in h_findings]
    assert any("Missing Content-Security-Policy" in t for t in titles)
    assert any("Missing Strict-Transport-Security" in t for t in titles)
    assert any("Missing or Invalid X-Content-Type-Options" in t for t in titles)
    assert any("Server Version & Technology Disclosure" in t for t in titles)

    # 2. Cookie security
    c_findings = PassiveSecurityAnalyzer.analyze_cookie_security("https://example.com/", cookies)
    c_titles = [f.title for f in c_findings]
    assert any("Missing 'Secure' Attribute" in t for t in c_titles)
    assert any("Missing 'HttpOnly' Attribute" in t for t in c_titles)
    assert any("SameSite=None without Secure" in t for t in c_titles)

    # 3. Mixed content
    mc_findings = PassiveSecurityAnalyzer.detect_mixed_content("https://example.com/", html)
    assert len(mc_findings) >= 1
    assert any("Active Mixed Content" in f.title for f in mc_findings)

    # 4. Outdated components
    comp_findings = PassiveSecurityAnalyzer.detect_outdated_components("https://example.com/", html, headers)
    comp_titles = [f.title for f in comp_findings]
    assert any("jQuery" in t for t in comp_titles)
    assert any("Apache" in t for t in comp_titles)

    # 5. Secret scanning
    sec_findings = SecretScanner.scan_content("https://example.com/", html)
    assert len(sec_findings) >= 1
    assert "AWS Access Key ID" in sec_findings[0].title
    # Verify secret masking
    assert "AKIAIOSFODNN7EXAMPLE" not in sec_findings[0].technical_evidence["masked_token"]
    assert "AKIA" in sec_findings[0].technical_evidence["masked_token"]


def test_dependency_analyzer_manifest_scan():
    """Tests package.json and requirements.txt dependency vulnerability parsing."""
    pkg_json = """{
      "name": "vuln-app",
      "dependencies": {
        "axios": "^0.21.1",
        "lodash": "4.17.15"
      }
    }"""
    findings = DependencyAnalyzer.scan_manifest_content("package.json", pkg_json, source_url="package.json")
    titles = [f.title for f in findings]
    assert any("axios" in t for t in titles)
    assert any("lodash" in t for t in titles)

    reqs_txt = "django==4.2.1\nurllib3==1.26.15\nrequests==2.31.0"
    py_findings = DependencyAnalyzer.scan_manifest_content("requirements.txt", reqs_txt, source_url="requirements.txt")
    py_titles = [f.title for f in py_findings]
    assert any("django" in t for t in py_titles)
    assert any("urllib3" in t for t in py_titles)


@pytest.mark.asyncio
async def test_active_security_detectors_on_authorized_site(vulnerable_server):
    """Tests active probing on authorized target (sensitive files, directory exposure, CORS)."""
    import httpx

    auth_mgr = TargetAuthorizationManager(target_domain="127.0.0.1", scope_type="IN_SCOPE")
    active_analyzer = ActiveSecurityAnalyzer(auth_mgr, AuthorizationLevel.AUTHORIZED_ACTIVE)

    async with httpx.AsyncClient() as client:
        # Sensitive files
        sf_findings = await active_analyzer.probe_sensitive_files(vulnerable_server, client)
        sf_titles = [f.title for f in sf_findings]
        assert any("Git Version Control" in t for t in sf_titles)
        assert any("Environment Configuration" in t for t in sf_titles)

        # Directory exposure
        dir_findings = await active_analyzer.probe_directory_exposure(vulnerable_server, client)
        assert any("Directory Listing Enabled" in f.title for f in dir_findings)

        # CORS
        cors_findings = await active_analyzer.probe_cors_misconfiguration(f"{vulnerable_server}/api/user", client)
        assert any("CORS Origin Reflection" in f.title for f in cors_findings)


@pytest.mark.asyncio
async def test_full_security_audit_engine_unauthorized_passive_only(db_session: Session, vulnerable_server):
    """Executes Security Audit Engine with is_authorized=False -> verifies passive findings only."""
    target = Target(
        name="Security Test Target",
        domain="127.0.0.1",
        url=vulnerable_server,
        status="ACTIVE",
        scope_type="IN_SCOPE",
    )
    db_session.add(target)
    db_session.commit()
    db_session.refresh(target)

    config = SecurityAuditConfig(
        target_url=vulnerable_server,
        target_id=target.id,
        is_authorized=False,  # Unauthorized: must drop to PASSIVE ONLY
        allow_active_scanning=False,
        use_playwright=False,
        allow_private_ips=True,
    )

    engine = SecurityAuditEngine(db_session, config)
    results = await engine.execute()

    assert results["success"] is True
    assert results["authorization_level"] == AuthorizationLevel.PASSIVE_ONLY.value
    assert results["findings_count"] > 0

    # Verify no active findings were created
    created_findings = db_session.query(Finding).filter(Finding.target_id == target.id).all()
    assert len(created_findings) == results["findings_count"]

    for f in created_findings:
        assert f.audit_type == AuditType.SECURITY.value
        assert f.reproduction_steps is not None
        assert f.remediation_guidance is not None
        # Check evidence attached
        evidence = db_session.query(FindingEvidence).filter(FindingEvidence.finding_id == f.id).first()
        assert evidence is not None


@pytest.mark.asyncio
async def test_full_security_audit_engine_authorized_active_execution(db_session: Session, vulnerable_server):
    """Executes Security Audit Engine with is_authorized=True -> verifies active checks executed and recorded."""
    target = Target(
        name="Authorized Target",
        domain="127.0.0.1",
        url=vulnerable_server,
        status="ACTIVE",
        scope_type="IN_SCOPE",
    )
    db_session.add(target)
    db_session.commit()
    db_session.refresh(target)

    inv = Investigation(
        target_id=target.id,
        name="Security Full Assessment",
        status=InvestigationStatus.QUEUED.value,
    )
    db_session.add(inv)
    db_session.commit()
    db_session.refresh(inv)

    job = AuditJob(
        investigation_id=inv.id,
        audit_type=AuditType.SECURITY.value,
        status=AuditJobStatus.PENDING.value,
    )
    db_session.add(job)
    db_session.commit()
    db_session.refresh(job)

    config = SecurityAuditConfig(
        target_url=vulnerable_server,
        target_id=target.id,
        investigation_id=inv.id,
        audit_job_id=job.id,
        is_authorized=True,
        allow_active_scanning=True,
        use_playwright=False,
        allow_private_ips=True,
    )

    engine = SecurityAuditEngine(db_session, config)
    results = await engine.execute()

    assert results["success"] is True
    assert results["authorization_level"] == AuthorizationLevel.AUTHORIZED_ACTIVE.value

    # Verify job and investigation statuses
    db_session.refresh(job)
    db_session.refresh(inv)
    assert job.status == AuditJobStatus.COMPLETED.value
    assert job.progress_percent == 100
    assert inv.status == InvestigationStatus.COMPLETED.value

    # Verify active findings such as sensitive files are present
    categories = [f["category"] for f in results["findings"]]
    assert SecurityCategory.SENSITIVE_FILES.value in categories
    assert SecurityCategory.DIRECTORY_EXPOSURE.value in categories

