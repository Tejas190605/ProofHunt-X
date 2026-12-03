"""
ProofHunt X — Phase N: Real-World Audit Accuracy & False-Positive Integration Tests.
Validates the end-to-end operational workflows against genuine targets and database ground truth.
"""
import os
import json
import pytest
from datetime import datetime, timezone
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import (
    Target,
    Finding,
    FindingEvidence,
    Investigation,
    AuditJob,
    BatchAuditJob,
    BatchAuditItem,
    Report,
    Submission,
)
from app.models.enums import (
    AuditType,
    FindingSeverity,
    FindingStatus,
    AuditJobStatus,
    ReportTemplate,
    ReportFormat,
    FactCheckVerdict,
)
from app.services.batch_audit_service import BatchAuditService
from app.services.ai_analysis_service import AIAnalysisService
from app.services.report_generator import ReportGeneratorService


@pytest.fixture(scope="module")
def db_session():
    """Provide module-level database session for validation queries."""
    session = SessionLocal()
    yield session
    session.close()


def test_01_target_selection_and_diversity(db_session: Session):
    """Verify that the database targets cover required real-world industry sectors."""
    targets = db_session.query(Target).all()
    assert len(targets) >= 30, f"Expected at least 30 targets in database, got {len(targets)}"

    categories = {t.category for t in targets}
    required_sectors = [
        "Agriculture and Food Processing",
        "Automobile Businesses",
        "Bakeries and Food Businesses",
        "Construction and Real Estate",
        "Educational Institutions",
        "Engineering and Industrial Businesses",
        "Financial Services",
        "Government Organizations",
        "Hospitals and Healthcare",
        "Hotels and Resorts",
        "IT and Software",
        "Logistics and Transportation",
        "Manufacturing",
        "NGOs and Nonprofits",
        "Retail and Shopping",
    ]
    for sector in required_sectors:
        assert sector in categories, f"Required sector '{sector}' missing from database!"


def test_02_crawl_and_dns_resolution_distinction():
    """Verify that DNS failures and WAF restrictions are cleanly separated from valid responses."""
    import socket
    # Test valid target
    try:
        ips = socket.gethostbyname_ex("balajiwafers.com")[2]
        assert len(ips) > 0, "Failed to resolve balajiwafers.com"
    except Exception as e:
        pytest.fail(f"DNS resolution unexpectedly failed for valid target: {e}")

    # Test unresolvable domain
    unresolvable = "nonexistent-test-proofhuntx-domain-999.invalid"
    try:
        socket.gethostbyname_ex(unresolvable)
        pytest.fail("Unresolvable domain should not resolve!")
    except socket.gaierror:
        # Expected behavior
        pass


def test_03_engine_passive_authorization_guard(db_session: Session):
    """Verify that security audit strictly blocks active probing when target is unauthorized."""
    from app.automation.security_audit.authorization import TargetAuthorizationManager
    from app.automation.security_audit.models import SecurityAuditConfig, AuthorizationLevel

    target = db_session.query(Target).filter(Target.domain.ilike("%balajiwafers.com%")).first()
    assert target is not None

    auth_mgr = TargetAuthorizationManager(
        target_domain=target.domain,
        scope_type="IN_SCOPE",
        scope_rules=None,
    )

    # Config with is_authorized=False (default for public targets)
    config = SecurityAuditConfig(
        target_url=f"https://{target.domain}/",
        target_id=target.id,
        is_authorized=False,
        allow_active_scanning=False,
    )
    auth_level, _ = auth_mgr.evaluate_authorization(config)
    assert auth_level == AuthorizationLevel.PASSIVE_ONLY, (
        f"Unauthorized target must be restricted to PASSIVE_ONLY, got: {auth_level}"
    )


@pytest.mark.asyncio
async def test_04_twelve_audit_engines_resilience():
    """Verify all 12 engines execute safely against an accessible HTTP target without unhandled crashes or live DB mutation."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.database import Base
    from tests.benchmark_site import start_benchmark_server

    server, base_url = start_benchmark_server(port=0)
    isolated_engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(isolated_engine)
    IsolatedSession = sessionmaker(bind=isolated_engine)
    isolated_db = IsolatedSession()

    try:
        target = Target(
            name="Benchmark Resilience Target",
            domain="127.0.0.1",
            url=f"{base_url}/",
            status="ACTIVE",
        )
        isolated_db.add(target)
        isolated_db.flush()

        inv = Investigation(
            target_id=target.id,
            name="Pytest Engine Resilience Check",
            status="RUNNING",
        )
        isolated_db.add(inv)
        isolated_db.commit()

        target_url = target.url
        engine_list = [
            AuditType.FUNCTIONAL.value,
            AuditType.SECURITY.value,
            AuditType.SEO.value,
            AuditType.PERFORMANCE.value,
            AuditType.ACCESSIBILITY.value,
            AuditType.UI_UX.value,
            AuditType.CONTENT_QUALITY.value,
            AuditType.MISINFORMATION.value,
            AuditType.MOBILE_COMPATIBILITY.value,
            AuditType.TECH_INTELLIGENCE.value,
            AuditType.PRIVACY_TRANSPARENCY.value,
            AuditType.BUSINESS_QUALITY.value,
        ]

        for eng in engine_list:
            try:
                count = await BatchAuditService._run_engine_for_target(
                    db=isolated_db,
                    eng_name=eng,
                    target=target,
                    target_url=target_url,
                    investigation_id=inv.id,
                    allow_private_ips=True,
                )
                assert count >= 0, f"Engine {eng} returned negative finding count!"
            except Exception as e:
                pytest.fail(f"Engine {eng} raised unhandled exception on target: {e}")

        inv.status = "COMPLETED"
        isolated_db.commit()
    finally:
        isolated_db.close()
        Base.metadata.drop_all(isolated_engine)
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass


def test_05_finding_evidence_completeness(db_session: Session):
    """Verify persisted findings have complete standardized contracts and evidence fields."""
    findings = db_session.query(Finding).all()
    assert len(findings) > 0, "No findings in database to validate!"

    for f in findings[:20]:
        assert f.target_id, f"Finding {f.id} missing target_id!"
        assert f.title, f"Finding {f.id} missing title!"
        assert f.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"), f"Invalid severity: {f.severity}"
        assert f.affected_url, f"Finding {f.id} missing affected_url!"
        assert f.audit_type, f"Finding {f.id} missing audit_type!"


def test_06_false_positive_control_classification(db_session: Session):
    """Verify that strict classification logic correctly demotes non-exploits to Informational."""
    from app.services.false_positive_controller import FalsePositiveController, IssueClassification

    sample_csp_finding = Finding(
        title="Missing Content-Security-Policy (CSP) Header",
        description="The website does not provide a CSP header.",
        category="SECURITY_HEADERS",
        severity="MEDIUM",
        affected_url="https://example.com/",
    )
    classification, justification = FalsePositiveController.classify(sample_csp_finding)
    assert classification == IssueClassification.INFORMATIONAL_OBSERVATION, (
        f"Missing CSP header should be classified as Informational Observation, got: {classification}"
    )

    sample_404_finding = Finding(
        title="Broken Link Returning HTTP 404 (Annual Returns)",
        description="The link returned 404 Not Found.",
        category="FUNCTIONAL_BROKEN_NAVIGATION",
        severity="MEDIUM",
        affected_url="https://example.com/reports",
    )
    c404, _ = FalsePositiveController.classify(sample_404_finding)
    assert c404 == IssueClassification.CONFIRMED_ISSUE, f"404 broken link should be Confirmed Issue, got: {c404}"


def test_07_ai_fact_checking_quote_retention():
    """Verify that MisinformationDetector preserves exact original quotes and provides citations."""
    from app.automation.misinformation_audit.detectors import MisinformationDetector

    sample_html = """
    <html>
      <body>
        <h1>Welcome to Acme Industries</h1>
        <p>We are India's #1 leading provider of precision machinery with over 100,000 customers.</p>
        <p>We provide 100% guaranteed success on all industrial deployments.</p>
      </body>
    </html>
    """
    detector = MisinformationDetector("https://acme-test.local/", sample_html)
    claims = detector.extract_and_classify_claims()
    assert len(claims) >= 2, f"Expected at least 2 claims extracted, got {len(claims)}"

    for c in claims:
        assert c.context_sentence in sample_html, f"Context sentence '{c.context_sentence}' missing from source!"
        assert c.suggested_citation, "Claim missing suggested verification citation guidance!"
        assert c.verdict in (
            FactCheckVerdict.EXAGGERATED,
            FactCheckVerdict.UNVERIFIED,
            FactCheckVerdict.MISLEADING,
            FactCheckVerdict.VERIFIED,
            FactCheckVerdict.PENDING_VERIFICATION,
        )


def test_08_reports_and_artifacts_integrity(db_session: Session):
    """Verify that reports recorded in database correspond to physical files with valid headers."""
    reports = db_session.query(Report).all()
    assert len(reports) > 0, "No reports in database to validate!"

    valid_disk_reports = 0
    for r in reports:
        if r.file_path:
            clean_path = r.file_path.replace("vault://", "data/")
            if os.path.exists(clean_path):
                valid_disk_reports += 1
                size = os.path.getsize(clean_path)
                assert size > 50, f"Report file abnormally small: {clean_path} ({size} bytes)"

                if r.format == "PDF":
                    with open(clean_path, "rb") as pf:
                        header = pf.read(5)
                        assert header.startswith(b"%PDF-"), f"Invalid PDF header in {clean_path}"
                elif r.format == "HTML":
                    with open(clean_path, "r", encoding="utf-8", errors="ignore") as hf:
                        content = hf.read()
                        assert "<!DOCTYPE html>" in content or "<html" in content

    assert valid_disk_reports >= 1, "At least one compiled report must be verifiable on disk!"

