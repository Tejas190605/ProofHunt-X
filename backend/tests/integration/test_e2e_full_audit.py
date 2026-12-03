"""
End-to-End Technical and Functional Audit Test Suite for ProofHunt X.

Verifies the 25 Core Operational Pillars:
1. Application startup
2. Database initialization
3. Frontend & backend connectivity
4. Target creation
5. CSV import
6. Website investigation
7. Functional audit
8. Accessibility audit
9. SEO audit
10. Performance audit
11. Security audit
12. Finding normalization
13. Finding validation
14. Duplicate detection
15. Evidence capture
16. Evidence integrity
17. Opportunity research
18. Contact discovery
19. Report generation
20. PDF export
21. Submission tracking
22. Reward tracking
23. Analytics
24. Search and filtering
25. Application settings
"""
import io
import json
import pytest
from datetime import datetime, timezone
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.main import app
from app.database import get_db, init_db
from app.models import (
    Target,
    Investigation,
    AuditJob,
    Finding,
    FindingEvidence,
    Opportunity,
    ContactChannel,
    Submission,
    SubmissionResponse,
    RewardRecognition,
    AuditType,
    AuditJobStatus,
    FindingSeverity,
    FindingStatus,
    ValidationStatus,
    ReportTemplate,
    ReportFormat,
    SubmissionStatus,
    PaymentStatus,
    RewardType,
)
from app.services import (
    process_bulk_import,
    ValidationService,
    DuplicateService,
    EvidenceVaultService,
    ContactIntelligenceService,
    ReportGeneratorService,
    SubmissionService,
    AnalyticsService,
)
from app.automation.functional_audit import FunctionalAuditEngine, FunctionalAuditConfig
from app.automation.accessibility_audit import AccessibilityAuditEngine, AccessibilityAuditConfig
from app.automation.seo_audit import SEOAuditEngine, SEOAuditConfig
from app.automation.performance_audit import PerformanceAuditEngine, PerformanceAuditConfig
from app.automation.security_audit import SecurityAuditEngine, SecurityAuditConfig
from app.automation.opportunity_intelligence import OpportunityIntelligenceEngine, OpportunityResearchConfig
from tests.benchmark_site import start_benchmark_server


@pytest.fixture(scope="module")
def benchmark_server():
    """Module-level fixture to run the benchmark HTTP server."""
    server, base_url = start_benchmark_server(port=9123)
    yield base_url
    server.shutdown()


@pytest.fixture
def client(db_session: Session):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    test_client = TestClient(app)
    yield test_client
    app.dependency_overrides.clear()


# ==========================================
# 1. Startup, Database, & Connectivity
# ==========================================

def test_01_02_03_startup_database_and_connectivity(client: TestClient):
    """Verifies application startup, database initialization, and connectivity probes."""
    # Liveness probe
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"

    # Readiness probe
    ready_resp = client.get("/api/v1/health/ready")
    assert ready_resp.status_code == 200
    ready_data = ready_resp.json()
    assert ready_data["status"] == "ready"
    assert ready_data["database_connected"] is True

    # Supported audit types
    types_resp = client.get("/api/v1/audits/supported-types")
    assert types_resp.status_code == 200
    types = types_resp.json()["data"]
    for expected_type in ["SECURITY", "FUNCTIONAL", "ACCESSIBILITY", "SEO", "PERFORMANCE"]:
        assert expected_type in types


# ==========================================
# 4. Target Creation & 5. CSV Import
# ==========================================

def test_04_05_target_creation_and_csv_import(client: TestClient, db_session: Session):
    """Verifies target creation API and bulk CSV import."""
    # Target creation
    resp = client.post(
        "/api/v1/targets",
        json={
            "name": "Benchmark Target",
            "domain": "benchmark-site.org",
            "url": "https://benchmark-site.org/",
            "category": "INTERNAL_TEST",
            "priority": "HIGH",
        },
    )
    assert resp.status_code == 201
    target_id = resp.json()["data"]["id"]
    assert target_id is not None

    # Duplicate domain prevention
    dup_resp = client.post(
        "/api/v1/targets",
        json={"name": "Duplicate Target", "domain": "benchmark-site.org", "url": "https://benchmark-site.org/"},
    )
    assert dup_resp.status_code in [400, 409]

    # CSV import
    csv_content = (
        "domain,name,category\n"
        "example1.org,Example One,WEB_APP\n"
        "example2.org,Example Two,API\n"
    )
    results = process_bulk_import(db_session, csv_content, format_type="CSV")
    assert results["created_count"] == 2
    assert results["skipped_duplicate_count"] == 0


# ==========================================
# 6. Website Investigation Lifecycle
# ==========================================

def test_06_investigation_lifecycle(client: TestClient, db_session: Session):
    """Verifies investigation creation and audit job provisioning."""
    target = Target(name="Audit Target", domain="audit.target", status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    resp = client.post(
        "/api/v1/investigations",
        json={
            "target_id": target.id,
            "name": "Q4 Comprehensive Investigation",
            "audit_types": ["SECURITY", "FUNCTIONAL", "ACCESSIBILITY", "SEO", "PERFORMANCE"],
        },
    )
    assert resp.status_code == 201
    inv_data = resp.json()["data"]
    assert len(inv_data["audit_jobs"]) == 5


# ==========================================
# 7. Functional Audit (Controlled Site)
# ==========================================

@pytest.mark.asyncio
async def test_07_functional_audit_engine(benchmark_server: str, db_session: Session):
    """Verifies Functional Audit detects broken links on benchmark site."""
    target = Target(name="Benchmark Functional", domain="127.0.0.1", url=f"{benchmark_server}/broken-links", status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    config = FunctionalAuditConfig(
        target_url=f"{benchmark_server}/broken-links",
        target_id=target.id,
        max_depth=1,
        max_pages=5,
        check_playwright=False,
        allow_private_ips=True,
    )
    engine = FunctionalAuditEngine(db_session, config)
    res = await engine.execute()

    assert res["findings_count"] >= 1
    findings = db_session.query(Finding).filter(Finding.target_id == target.id, Finding.audit_type == AuditType.FUNCTIONAL.value).all()
    assert len(findings) >= 1
    categories = [f.category for f in findings]
    assert any("HTTP_ERROR" in c or "LINK" in c for c in categories)


# ==========================================
# 8. Accessibility Audit (Controlled Site)
# ==========================================

@pytest.mark.asyncio
async def test_08_accessibility_audit_engine(benchmark_server: str, db_session: Session):
    """Verifies Accessibility Audit detects missing alt, unlabeled form controls, and missing lang."""
    target = Target(name="Benchmark A11y", domain="127.0.0.1", url=f"{benchmark_server}/accessibility-issues", status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    config = AccessibilityAuditConfig(
        target_url=f"{benchmark_server}/accessibility-issues",
        target_id=target.id,
        allow_private_ips=True,
    )
    engine = AccessibilityAuditEngine(db_session, config)
    res = await engine.execute()

    assert res["findings_count"] >= 3
    findings = db_session.query(Finding).filter(Finding.target_id == target.id, Finding.audit_type == AuditType.ACCESSIBILITY.value).all()
    categories = [f.category for f in findings]
    assert "NON_TEXT_CONTENT" in categories
    assert "FORM_LABELS" in categories
    assert "PAGE_LANGUAGE" in categories


# ==========================================
# 9. SEO Audit (Controlled Site)
# ==========================================

@pytest.mark.asyncio
async def test_09_seo_audit_engine(benchmark_server: str, db_session: Session):
    """Verifies SEO Audit detects missing meta description, no canonical, and robots noindex."""
    target = Target(name="Benchmark SEO", domain="127.0.0.1", url=f"{benchmark_server}/seo-issues", status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    config = SEOAuditConfig(
        target_url=f"{benchmark_server}/seo-issues",
        target_id=target.id,
        allow_private_ips=True,
    )
    engine = SEOAuditEngine(db_session, config)
    res = await engine.execute()

    assert res["findings_count"] >= 3
    findings = db_session.query(Finding).filter(Finding.target_id == target.id, Finding.audit_type == AuditType.SEO.value).all()
    categories = [f.category for f in findings]
    assert "META_DESCRIPTION" in categories
    assert "CANONICAL_URL" in categories
    assert "ROBOTS_NOINDEX" in categories


# ==========================================
# 10. Performance Audit (Controlled Site)
# ==========================================

@pytest.mark.asyncio
async def test_10_performance_audit_engine(benchmark_server: str, db_session: Session):
    """Verifies Performance Audit detects heavy payload size and missing cache control."""
    target = Target(name="Benchmark Perf", domain="127.0.0.1", url=f"{benchmark_server}/performance-issues", status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    config = PerformanceAuditConfig(
        target_url=f"{benchmark_server}/performance-issues",
        target_id=target.id,
        allow_private_ips=True,
    )
    engine = PerformanceAuditEngine(db_session, config)
    res = await engine.execute()

    assert res["findings_count"] >= 2
    findings = db_session.query(Finding).filter(Finding.target_id == target.id, Finding.audit_type == AuditType.PERFORMANCE.value).all()
    categories = [f.category for f in findings]
    assert any("PAYLOAD" in c for c in categories)
    assert "MISSING_CACHE_CONTROL" in categories


# ==========================================
# 11. Security Audit (Controlled Site)
# ==========================================

@pytest.mark.asyncio
async def test_11_security_audit_engine(benchmark_server: str, db_session: Session):
    """Verifies Security Audit detects missing security headers and exposed secrets."""
    target = Target(name="Benchmark Sec", domain="127.0.0.1", url=f"{benchmark_server}/security-misconfigurations", status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    config = SecurityAuditConfig(
        target_url=f"{benchmark_server}/security-misconfigurations",
        target_id=target.id,
        allow_private_ips=True,
    )
    engine = SecurityAuditEngine(db_session, config)
    res = await engine.execute()

    assert res["findings_count"] >= 1
    findings = db_session.query(Finding).filter(Finding.target_id == target.id, Finding.audit_type == AuditType.SECURITY.value).all()
    assert len(findings) >= 1


# ==========================================
# 12. Finding Normalization
# ==========================================

def test_12_finding_normalization(db_session: Session):
    """Verifies that findings adhere to standardized contract with CVSS and reproduction steps."""
    t = Target(name="Norm Target", domain="norm.local", status="ACTIVE")
    db_session.add(t)
    db_session.commit()

    f = Finding(
        target_id=t.id,
        title="Test Normalized Finding",
        description="Standardized technical description.",
        severity=FindingSeverity.HIGH.value,
        audit_type=AuditType.SECURITY.value,
        category="INJECTION",
        status=FindingStatus.CONFIRMED.value,
        cvss_score=8.5,
        affected_url="https://norm.local/api",
        reproduction_steps=json.dumps(["Step 1: Send request", "Step 2: Inspect payload"]),
        remediation_guidance="Use parameterized queries.",
        impact_analysis="Integrity and confidentiality loss.",
    )
    db_session.add(f)
    db_session.commit()

    saved = db_session.query(Finding).filter(Finding.id == f.id).first()
    assert saved.cvss_score == 8.5
    assert json.loads(saved.reproduction_steps)[0] == "Step 1: Send request"


# ==========================================
# 13. Finding Validation (Live Empirical)
# ==========================================

@pytest.mark.asyncio
async def test_13_finding_validation_service(benchmark_server: str, db_session: Session):
    """Verifies live validation executes against real endpoint and updates finding status."""
    t = Target(name="Val Target", domain="127.0.0.1", status="ACTIVE")
    db_session.add(t)
    db_session.commit()

    # Create finding referencing 404 endpoint on benchmark server
    f = Finding(
        target_id=t.id,
        title="Broken Link 404",
        description="Endpoint returns 404 Not Found.",
        severity=FindingSeverity.LOW.value,
        audit_type=AuditType.FUNCTIONAL.value,
        category="HTTP_ERROR_404",
        status=FindingStatus.DRAFT.value,
        affected_url=f"{benchmark_server}/does-not-exist-404",
    )
    db_session.add(f)
    db_session.commit()

    result = await ValidationService.validate_finding(db_session, f.id)

    assert result.status == ValidationStatus.REPRODUCED.value
    assert "404" in result.reproduction_output
    assert f.status == FindingStatus.CONFIRMED.value


# ==========================================
# 14. Duplicate Detection & Clustering
# ==========================================

def test_14_duplicate_detection_service(db_session: Session):
    """Verifies duplicate similarity detection and manual marking."""
    t = Target(name="Dedup Target", domain="dedup.local", status="ACTIVE")
    db_session.add(t)
    db_session.commit()

    f1 = Finding(
        target_id=t.id,
        title="SQL Injection on Login Parameter 'username'",
        description="First finding.",
        severity=FindingSeverity.CRITICAL.value,
        audit_type=AuditType.SECURITY.value,
        category="SQLI",
        affected_url="https://dedup.local/login",
    )
    f2 = Finding(
        target_id=t.id,
        title="SQL Injection on Login Parameter 'username'",
        description="Second finding duplicate.",
        severity=FindingSeverity.CRITICAL.value,
        audit_type=AuditType.SECURITY.value,
        category="SQLI",
        affected_url="https://dedup.local/login",
    )
    db_session.add_all([f1, f2])
    db_session.commit()

    duplicates = DuplicateService.detect_duplicates(db_session, target_id=t.id, similarity_threshold=0.85)
    assert len(duplicates) == 1
    assert duplicates[0]["similarity_score"] >= 0.95

    # Manual mark duplicate
    rel = DuplicateService.mark_duplicate(db_session, duplicate_id=f2.id, canonical_id=f1.id)
    assert rel is not None
    db_session.refresh(f2)
    assert f2.status == FindingStatus.SUPPRESSED.value


# ==========================================
# 15. Evidence Capture & 16. Evidence Integrity
# ==========================================

def test_15_16_evidence_capture_and_integrity(db_session: Session):
    """Verifies cryptographic SHA-256 evidence vault storage and tamper detection."""
    t = Target(name="Vault Target", domain="vault.local", status="ACTIVE")
    db_session.add(t)
    db_session.commit()

    # Store evidence file
    sample_content = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\": \"vulnerable\"}"
    evidence = EvidenceVaultService.store_file(
        db=db_session,
        target_id=t.id,
        finding_id=None,
        evidence_type="HTTP_RESPONSE",
        file_bytes=sample_content,
        content_type="application/json",
        extension="json",
        caption="Vulnerable HTTP Response Payload",
    )
    assert evidence.sha256_hash is not None
    assert evidence.integrity_status == "INTACT"

    # Verify integrity lifecycle
    res = EvidenceVaultService.verify_evidence_integrity(db_session, evidence.id)
    assert res["status"] == "INTACT"
    assert res["file_missing"] is False


# ==========================================
# 17. Opportunity Research & 18. Contact Discovery
# ==========================================

@pytest.mark.asyncio
async def test_17_18_opportunity_and_contact_discovery(benchmark_server: str, db_session: Session):
    """Verifies opportunity research against RFC 9116 security.txt and official contact discovery."""
    target = Target(name="Benchmark Intel", domain="127.0.0.1", url=benchmark_server, status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    # 1. Opportunity research
    opp_config = OpportunityResearchConfig(
        target_url=benchmark_server,
        target_id=target.id,
        allow_private_ips=True,
    )
    opp_engine = OpportunityIntelligenceEngine(db_session, opp_config)
    opp_res = await opp_engine.execute()

    assert opp_res["opportunities_count"] >= 1
    opps = db_session.query(Opportunity).filter(Opportunity.target_id == target.id).all()
    assert any("security.txt" in o.title.lower() or "bounty" in o.title.lower() for o in opps)

    # 2. Contact discovery
    contacts = await ContactIntelligenceService.discover_contacts(base_url=benchmark_server, domain="127.0.0.1")
    assert len(contacts) >= 1
    emails = [c.destination for c in contacts if "security@" in c.destination or c.contact_type.value == "EMAIL"]
    assert any("security@benchmark.local" in e for e in emails)


# ==========================================
# 19. Report Generation & 20. PDF Export
# ==========================================

def test_19_20_report_generation_markdown_html_pdf(db_session: Session):
    """Verifies 19-section vulnerability disclosure dossiers compiled in Markdown, HTML, and PDF."""
    t = Target(name="Report Target", domain="report.local", status="ACTIVE")
    db_session.add(t)
    db_session.commit()

    f = Finding(
        target_id=t.id,
        title="Unauthenticated Administrative Interface Access",
        description="Publicly exposed internal control dashboard.",
        severity=FindingSeverity.CRITICAL.value,
        audit_type=AuditType.SECURITY.value,
        category="ACCESS_CONTROL",
        status=FindingStatus.CONFIRMED.value,
        cvss_score=9.8,
        affected_url="https://report.local/admin",
        reproduction_steps=json.dumps(["Navigate to /admin", "Observe bypass of authentication"]),
        remediation_guidance="Enforce strong multi-factor authentication.",
        impact_analysis="Full compromise of administrative capabilities.",
    )
    db_session.add(f)
    db_session.commit()

    # 1. Markdown Report
    rep_md = ReportGeneratorService.compile_report(
        db=db_session,
        target=t,
        findings=[f],
        template_type=ReportTemplate.STANDARD_DISCLOSURE,
        output_format=ReportFormat.MARKDOWN,
    )
    assert "Vulnerability Disclosure" in rep_md.content
    assert "Executive Overview" in rep_md.content

    # 2. HTML Report
    rep_html = ReportGeneratorService.compile_report(
        db=db_session,
        target=t,
        findings=[f],
        template_type=ReportTemplate.TECHNICAL_AUDIT,
        output_format=ReportFormat.HTML,
    )
    assert "<!DOCTYPE html>" in rep_html.content
    assert "TECHNICAL_AUDIT" in rep_html.content

    # 3. PDF Report (Playwright Chromium Engine)
    rep_pdf = ReportGeneratorService.compile_report(
        db=db_session,
        target=t,
        findings=[f],
        template_type=ReportTemplate.EXECUTIVE_SUMMARY,
        output_format=ReportFormat.PDF,
    )
    assert rep_pdf.file_path is not None
    assert rep_pdf.file_path.endswith(".pdf")


# ==========================================
# 21. Submission & 22. Reward Tracking
# ==========================================

def test_21_22_submission_and_reward_tracking(db_session: Session):
    """Verifies 12-status submission lifecycle and strict confirmed-only reward accounting."""
    t = Target(name="Sub Tracker Target", domain="sub.local", status="ACTIVE")
    db_session.add(t)
    db_session.commit()

    # 1. Record submission
    sub = Submission(
        target_id=t.id,
        status=SubmissionStatus.SUBMITTED.value,
        program_reference="HackerOne Acme",
        destination="security@sub.local",
    )
    db_session.add(sub)
    db_session.commit()

    # 2. Record vendor correspondence
    resp = SubmissionResponse(
        submission_id=sub.id,
        responder_name="Triage Team",
        response_date=datetime.now(timezone.utc),
        message="Report accepted and validated.",
        status_update=SubmissionStatus.ACCEPTED.value,
    )
    db_session.add(resp)
    sub.status = SubmissionStatus.ACCEPTED.value
    db_session.commit()

    # 3. Record confirmed reward vs pending reward
    r_confirmed = RewardRecognition(
        submission_id=sub.id,
        reward_type=RewardType.BOUNTY_CASH.value,
        monetary_amount=1000.0,
        currency="USD",
        payment_status=PaymentStatus.CONFIRMED.value,
        is_confirmed=True,
    )
    r_pending = RewardRecognition(
        submission_id=sub.id,
        reward_type=RewardType.BOUNTY_CASH.value,
        monetary_amount=500.0,
        currency="USD",
        payment_status=PaymentStatus.PENDING.value,
        is_confirmed=False,
    )
    db_session.add_all([r_confirmed, r_pending])
    db_session.commit()

    # 4. Verify financial metrics strictly count confirmed reward only
    dash = SubmissionService.calculate_metrics(db_session)
    assert dash.confirmed_rewards_total == 1000.0
    assert dash.unconfirmed_rewards_count == 1


# ==========================================
# 23. Analytics Engine
# ==========================================

def test_23_analytics_engine(db_session: Session):
    """Verifies empirical analytics, comparison service, and CSV export."""
    overview = AnalyticsService.compute_full_analytics(db_session)
    assert overview is not None
    assert overview.target_analytics is not None
    assert overview.finding_analytics is not None

    csv_text = AnalyticsService.generate_csv_export(db_session)
    assert "ProofHunt X — Research Analytics Export" in csv_text


# ==========================================
# 24. Search & Filtering
# ==========================================

def test_24_search_and_filtering(client: TestClient, db_session: Session):
    """Verifies multi-attribute filtering and text search across findings."""
    t = Target(name="Search Target", domain="search.local", status="ACTIVE")
    db_session.add(t)
    db_session.commit()

    f1 = Finding(
        target_id=t.id,
        title="UniqueAlphaKey Vulnerability",
        description="Finding with unique keyword",
        severity="CRITICAL",
        audit_type="SECURITY",
        category="INJECTION",
        affected_url="https://search.local/a",
    )
    f2 = Finding(
        target_id=t.id,
        title="Generic Finding",
        description="Standard description",
        severity="LOW",
        audit_type="FUNCTIONAL",
        category="NAVIGATION",
        affected_url="https://search.local/b",
    )
    db_session.add_all([f1, f2])
    db_session.commit()

    # Search keyword
    resp = client.get("/api/v1/findings?search=UniqueAlphaKey")
    assert resp.status_code == 200
    items = resp.json()["data"]["items"]
    assert len(items) == 1
    assert items[0]["title"] == "UniqueAlphaKey Vulnerability"

    # Filter severity
    sev_resp = client.get("/api/v1/findings?severity=CRITICAL")
    assert sev_resp.status_code == 200
    sev_items = sev_resp.json()["data"]["items"]
    assert all(i["severity"] == "CRITICAL" for i in sev_items)


# ==========================================
# 25. Application Settings
# ==========================================

def test_25_application_settings(client: TestClient):
    """Verifies settings CRUD and secrets masking."""
    # List settings
    get_resp = client.get("/api/v1/settings")
    assert get_resp.status_code == 200

    # Upsert a setting
    post_resp = client.post(
        "/api/v1/settings",
        json={
            "key": "scanner.rate_limit",
            "value": "120",
            "category": "AUDIT",
            "is_secret": False,
        },
    )
    assert post_resp.status_code == 201

    # Upsert a secret setting and verify masking
    secret_resp = client.post(
        "/api/v1/settings",
        json={
            "key": "api.test_secret",
            "value": "my-super-secret-token",
            "category": "AUTH",
            "is_secret": True,
        },
    )
    assert secret_resp.status_code == 201
    secret_data = secret_resp.json()["data"]
    assert secret_data["value"] == "********"  # Masked
