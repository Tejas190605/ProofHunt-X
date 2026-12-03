"""
Unit and Integration Tests for ProofHunt X:
- Contact Intelligence Engine (official discovery without email guessing, verification, source URL tracking)
- Professional Report Generator (19 sections, PDF, HTML, Markdown, Playwright PDF rendering, screenshot embedding)
"""
import os
import json
import base64
import threading
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.main import app
from app.database import get_db
from app.models import (
    Target,
    Finding,
    FindingEvidence,
    ContactChannel,
    Report,
    FindingSeverity,
    FindingStatus,
    AuditType,
    ReportFormat,
    ReportTemplate,
    ContactType,
)
from app.services.contact_intelligence import ContactIntelligenceService
from app.services.report_generator import ReportGeneratorService


class MockContactServer(BaseHTTPRequestHandler):
    """Local mock server exposing security.txt, security pages, portals, and contact forms."""

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        path = self.path

        if path == "/.well-known/security.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            body = """Contact: mailto:security-officer@testtarget.local
Contact: https://hackerone.com/testtarget-official
Encryption: https://testtarget.local/pgp.asc
Policy: https://testtarget.local/security-policy
"""
            self.wfile.write(body.encode("utf-8"))

        elif path == "/security":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            html = """<html><body>
            <h1>Security & Vulnerability Reporting</h1>
            <p>Please report vulnerabilities to <a href="mailto:secops@testtarget.local">secops@testtarget.local</a></p>
            <p>Or review our <a href="https://github.com/testtarget/core/security/advisories">GitHub Security Advisories</a></p>
            </body></html>"""
            self.wfile.write(html.encode("utf-8"))

        elif path == "/contact":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            html = """<html><body>
            <h1>Contact Us</h1>
            <a href="mailto:support@testtarget.local">support@testtarget.local</a>
            <form action="/contact/submit" method="POST">
                <input type="text" name="message" />
                <button type="submit">Submit</button>
            </form>
            </body></html>"""
            self.wfile.write(html.encode("utf-8"))

        elif path == "/feedback":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            html = """<html><body>
            <h1>Feedback & Accessibility</h1>
            <a href="mailto:feedback@testtarget.local">Send Feedback</a>
            </body></html>"""
            self.wfile.write(html.encode("utf-8"))

        elif path == "/ping":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"pong")

        else:
            self.send_response(404)
            self.end_headers()

    def do_HEAD(self):
        if self.path == "/ping" or self.path == "/.well-known/security.txt":
            self.send_response(200)
        else:
            self.send_response(404)
        self.end_headers()


@pytest.fixture(scope="module")
def mock_contact_server():
    server = HTTPServer(("127.0.0.1", 0), MockContactServer)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


@pytest.fixture
def test_client(db_session: Session):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    yield client
    app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_contact_intelligence_discovery(db_session: Session, mock_contact_server: str):
    """
    Verifies that ContactIntelligenceService:
    1. Discovers official channels from security.txt and candidate pages.
    2. Never guesses emails (extracts explicit mailto or security.txt).
    3. Stores source URLs, verification flags, and PGP keys.
    """
    target = Target(
        name="Mock Target Org",
        domain=mock_contact_server.replace("http://", "").split("/")[0],
        url=mock_contact_server,
        status="ACTIVE",
    )
    db_session.add(target)
    db_session.commit()
    db_session.refresh(target)

    channels = await ContactIntelligenceService.discover_and_save(
        db=db_session,
        target=target,
        url=mock_contact_server,
        probe_security_txt=True,
        probe_pages=True,
    )

    assert len(channels) >= 4

    destinations = [c.destination for c in channels]
    # Explicit emails extracted verbatim
    assert "security-officer@testtarget.local" in destinations
    assert "secops@testtarget.local" in destinations
    assert "support@testtarget.local" in destinations
    assert "feedback@testtarget.local" in destinations

    # Portals & Advisories
    assert "https://hackerone.com/testtarget-official" in destinations
    assert "https://github.com/testtarget/core/security/advisories" in destinations

    # Verification and Source URLs
    sec_txt_channel = next(c for c in channels if c.destination == "security-officer@testtarget.local")
    assert sec_txt_channel.is_verified is True
    assert sec_txt_channel.source_url == f"{mock_contact_server}/.well-known/security.txt"
    assert sec_txt_channel.pgp_key_url == "https://testtarget.local/pgp.asc"
    assert sec_txt_channel.is_primary is True

    # Re-running discovery should update existing channels without duplicates
    updated_channels = await ContactIntelligenceService.discover_and_save(
        db=db_session,
        target=target,
        url=mock_contact_server,
    )
    total_in_db = db_session.query(ContactChannel).filter(ContactChannel.target_id == target.id).count()
    assert total_in_db == len(channels)


@pytest.mark.asyncio
async def test_contact_verification_lifecycle(db_session: Session, mock_contact_server: str):
    """Verifies that ContactIntelligenceService.verify_channel probes email syntax and URLs."""
    target = Target(name="Verify Target", domain="verify.test", status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    # 1. Valid Email
    c1 = ContactChannel(
        target_id=target.id,
        contact_type=ContactType.SECURITY_CONTACT.value,
        destination="security@valid-domain.com",
    )
    db_session.add(c1)
    db_session.commit()

    res1 = await ContactIntelligenceService.verify_channel(c1)
    assert res1["is_verified"] is True
    assert c1.is_verified is True

    # 2. Invalid Email
    c2 = ContactChannel(
        target_id=target.id,
        contact_type=ContactType.EMAIL.value,
        destination="not-an-email-format",
    )
    db_session.add(c2)
    db_session.commit()

    res2 = await ContactIntelligenceService.verify_channel(c2)
    assert res2["is_verified"] is False
    assert c2.is_verified is False

    # 3. Live URL
    c3 = ContactChannel(
        target_id=target.id,
        contact_type=ContactType.DISCLOSURE_PORTAL.value,
        destination=f"{mock_contact_server}/ping",
    )
    db_session.add(c3)
    db_session.commit()

    res3 = await ContactIntelligenceService.verify_channel(c3)
    assert res3["is_verified"] is True
    assert c3.is_verified is True


def test_contact_api_endpoints(test_client: TestClient, db_session: Session, mock_contact_server: str):
    """Tests the REST APIs for contact discovery, listing, verification, and CRUD."""
    target = Target(
        name="API Test Target",
        domain=mock_contact_server.replace("http://", "").split("/")[0],
        url=mock_contact_server,
        status="ACTIVE",
    )
    db_session.add(target)
    db_session.commit()

    # 1. Autonomous discovery endpoint
    disc_resp = test_client.post(
        "/api/v1/contacts/discover",
        json={"target_id": target.id, "url": mock_contact_server},
    )
    assert disc_resp.status_code == 200
    disc_data = disc_resp.json()["data"]
    assert disc_data["total_found"] >= 4

    # 2. List contacts
    list_resp = test_client.get(f"/api/v1/contacts?target_id={target.id}")
    assert list_resp.status_code == 200
    items = list_resp.json()["data"]["items"]
    assert len(items) >= 4
    contact_id = items[0]["id"]

    # 3. Verify single contact
    verify_resp = test_client.post(f"/api/v1/contacts/{contact_id}/verify")
    assert verify_resp.status_code == 200

    # 4. Manual Create
    create_resp = test_client.post(
        f"/api/v1/targets/{target.id}/contacts",
        json={
            "target_id": target.id,
            "contact_type": "SECURITY_CONTACT",
            "destination": "ciso@testtarget.local",
            "source_url": f"{mock_contact_server}/security",
            "is_verified": True,
            "is_primary": False,
        },
    )
    assert create_resp.status_code == 201
    created_id = create_resp.json()["data"]["id"]

    # 5. Update
    up_resp = test_client.put(
        f"/api/v1/contacts/{created_id}",
        json={"notes": "Updated CISO notes"},
    )
    assert up_resp.status_code == 200
    assert up_resp.json()["data"]["notes"] == "Updated CISO notes"

    # 6. Delete
    del_resp = test_client.delete(f"/api/v1/contacts/{created_id}")
    assert del_resp.status_code == 200


def test_report_generation_markdown_html_pdf(test_client: TestClient, db_session: Session, tmp_path: Path):
    """
    Tests professional report generation:
    1. Markdown with all 19 required sections.
    2. HTML with embedded base64 screenshot.
    3. PDF compiled via Playwright Chromium.
    4. Download endpoint delivering file with correct media type.
    """
    # 1. Setup Target and Finding with Screenshot Evidence
    target = Target(name="Acme Corporation", domain="acme.local", status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    finding1 = Finding(
        target_id=target.id,
        audit_type=AuditType.SECURITY.value,
        category="CORS_MISCONFIGURATION",
        title="Insecure Wildcard Access-Control-Allow-Origin with Credentials",
        description="The API endpoint reflects the Origin header while specifying Access-Control-Allow-Credentials: true.",
        severity=FindingSeverity.HIGH.value,
        status=FindingStatus.CONFIRMED.value,
        affected_url="https://acme.local/api/v1/user/profile",
        component_selector="Access-Control-Allow-Origin",
        cvss_score=7.5,
        reproduction_steps="1. curl -H 'Origin: https://attacker.com' https://acme.local/api/v1/user/profile -i\n2. Observe Access-Control-Allow-Origin reflected.",
        remediation_guidance="Whitelist only trusted origins and disallow wildcard reflection when credentials are accepted.",
        impact_analysis="Cross-origin scripts can read sensitive authenticated user profile data.",
    )
    db_session.add(finding1)
    db_session.commit()

    # Create dummy 1x1 PNG file for screenshot embedding test
    png_bytes = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
    )
    img_path = tmp_path / "poc_screenshot.png"
    img_path.write_bytes(png_bytes)

    evidence1 = FindingEvidence(
        finding_id=finding1.id,
        target_id=target.id,
        evidence_type="SCREENSHOT",
        file_path=str(img_path),
        file_size_bytes=len(png_bytes),
        caption="Verified PoC Screenshot showing CORS Reflection",
        sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        integrity_status="INTACT",
    )
    db_session.add(evidence1)
    db_session.commit()

    # --- Test Markdown Compilation ---
    md_report = ReportGeneratorService.compile_report(
        db=db_session,
        target=target,
        findings=[finding1],
        template_type=ReportTemplate.STANDARD_DISCLOSURE,
        output_format=ReportFormat.MARKDOWN,
    )
    assert md_report.id is not None
    assert md_report.format == "MARKDOWN"
    assert os.path.exists(md_report.file_path)

    md_content = Path(md_report.file_path).read_text(encoding="utf-8")
    # Verify 19-section elements
    assert "Executive Overview" in md_content
    assert "Target Information" in md_content
    assert "Insecure Wildcard Access-Control-Allow-Origin with Credentials" in md_content
    assert "CORS_MISCONFIGURATION" in md_content
    assert "HIGH" in md_content
    assert "7.5" in md_content
    assert "Technical Description" in md_content
    assert "https://acme.local/api/v1/user/profile" in md_content
    assert "Reproduction Steps" in md_content
    assert "Expected vs. Actual Behavior" in md_content
    assert "Evidence & Artifacts" in md_content
    assert "Potential Impact" in md_content
    assert "Recommended Remediation" in md_content
    assert "Responsible Disclosure Notes" in md_content
    assert "Source References" in md_content
    assert "Date of Investigation" in md_content

    # --- Test HTML Compilation with Base64 Screenshot ---
    html_report = ReportGeneratorService.compile_report(
        db=db_session,
        target=target,
        findings=[finding1],
        template_type=ReportTemplate.STANDARD_DISCLOSURE,
        output_format=ReportFormat.HTML,
        embed_screenshots=True,
    )
    assert os.path.exists(html_report.file_path)
    html_content = Path(html_report.file_path).read_text(encoding="utf-8")
    assert "data:image/png;base64," in html_content
    assert "Verified PoC Screenshot showing CORS Reflection" in html_content

    # --- Test PDF Compilation via Playwright Chromium ---
    pdf_report = ReportGeneratorService.compile_report(
        db=db_session,
        target=target,
        findings=[finding1],
        template_type=ReportTemplate.STANDARD_DISCLOSURE,
        output_format=ReportFormat.PDF,
        embed_screenshots=True,
    )
    assert os.path.exists(pdf_report.file_path)
    pdf_bytes = Path(pdf_report.file_path).read_bytes()
    assert len(pdf_bytes) > 1000
    assert pdf_bytes.startswith(b"%PDF-")

    # --- Test Template Catalog API ---
    tmpl_resp = test_client.get("/api/v1/reports/templates")
    assert tmpl_resp.status_code == 200
    templates = tmpl_resp.json()["data"]
    assert len(templates) >= 3
    tmpl_ids = [t["id"] for t in templates]
    assert "STANDARD_DISCLOSURE" in tmpl_ids
    assert "EXECUTIVE_SUMMARY" in tmpl_ids
    assert "TECHNICAL_AUDIT" in tmpl_ids

    # --- Test Report Download API ---
    down_resp = test_client.get(f"/api/v1/reports/{pdf_report.id}/download")
    assert down_resp.status_code == 200
    assert down_resp.headers["content-type"] == "application/pdf"
    assert len(down_resp.content) == len(pdf_bytes)

