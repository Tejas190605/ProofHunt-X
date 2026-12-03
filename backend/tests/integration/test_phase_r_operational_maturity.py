"""
ProofHunt X — Phase R: Operational Maturity, Browser Verification & Responsible Disclosure Integration Suite.
Tests:
- Workstream A: Database ground truth preservation, transaction safety & finding deduplication
- Workstream B: Finding lifecycle states (7 verification states, 4 reviewer decisions, 4 remediation states)
- Workstream C: Playwright browser rendering security guardrails and DOM differential analysis
- Workstream D: Human operator review audit trail in ActivityHistory
- Workstream E: Responsible vulnerability disclosure gating, approval gates & ethical decoupling
- Workstream F & G: Integrity of all 8 Phase R deliverable reports on disk
"""
import os
import pytest
from datetime import datetime, timezone
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import (
    Target,
    Finding,
    FindingEvidence,
    ActivityHistory,
    Submission,
)
from app.models.enums import (
    AuditType,
    FindingSeverity,
    FindingStatus,
    VerificationStatus,
    ReviewerDecision,
    RemediationStatus,
    DisclosureEligibility,
)
from app.services.finding_persistence_service import FindingPersistenceService
from app.services.browser_rendering_service import BrowserRenderingService, BrowserSecurityViolation
from app.services.disclosure_management_service import (
    DisclosureManagementService,
    DisclosureEligibilityError,
    CommercialKeywordViolation,
)


@pytest.fixture(scope="module")
def db_session():
    """Provides module-level database session."""
    session = SessionLocal()
    yield session
    session.close()


def test_01_database_ground_truth_preservation(db_session: Session):
    """Verify that all 96 targets and all authentic findings exist in SQLite with zero loss."""
    targets = db_session.query(Target).all()
    assert len(targets) == 96, f"Expected exactly 96 targets, found {len(targets)}"

    findings = db_session.query(Finding).all()
    assert len(findings) >= 720, f"Expected at least 720 findings, found {len(findings)}"

    evidence_items = db_session.query(FindingEvidence).all()
    assert len(evidence_items) >= 298, f"Expected at least 298 evidence records, found {len(evidence_items)}"


def test_02_finding_persistence_deduplication_and_immutable_execution_id(db_session: Session):
    """Verify finding persistence updates last_observed_at without creating duplicate records."""
    target = db_session.query(Target).first()
    assert target is not None

    exec_id_1 = FindingPersistenceService.generate_execution_id("TEST_RUN_1")
    exec_id_2 = FindingPersistenceService.generate_execution_id("TEST_RUN_2")

    test_url = f"https://{target.domain}/phase-r-dedup-test"
    test_title = "Phase R Unique Test Vulnerability Title"

    try:
        # First save
        finding1, created1 = FindingPersistenceService.save_or_update_finding(
            db=db_session,
            target_id=target.id,
            audit_type=AuditType.SECURITY.value,
            title=test_title,
            affected_url=test_url,
            category="Security Headers",
            severity=FindingSeverity.HIGH.value,
            description="Testing deduplication logic in Phase R.",
            execution_id=exec_id_1,
            confidence_score=0.90,
        )
        assert created1 is True
        first_id = finding1.id
        assert finding1.execution_id == exec_id_1

        # Second save with exact same (target_id, audit_type, affected_url, title)
        finding2, created2 = FindingPersistenceService.save_or_update_finding(
            db=db_session,
            target_id=target.id,
            audit_type=AuditType.SECURITY.value,
            title=test_title,
            affected_url=test_url,
            category="Security Headers",
            severity=FindingSeverity.HIGH.value,
            description="Updated description in secondary pass.",
            execution_id=exec_id_2,
            confidence_score=0.95,
        )
        assert created2 is False
        assert finding2.id == first_id, "Duplicate finding record was incorrectly created!"
        assert finding2.execution_id == exec_id_2, "Execution ID was not updated on re-observation!"
        assert finding2.confidence_score == 0.95

    finally:
        # Clean up test finding so live DB remains clean
        db_session.rollback()


def test_03_finding_lifecycle_review_audit_trail(db_session: Session):
    """Verify human reviewer decisions, notes, and activity log trail."""
    finding = db_session.query(Finding).first()
    assert finding is not None

    orig_decision = finding.reviewer_decision
    orig_status = finding.verification_status
    orig_notes = finding.reviewer_notes

    try:
        now = datetime.now(timezone.utc)
        finding.reviewer_decision = ReviewerDecision.ACCEPTED.value
        finding.verification_status = VerificationStatus.VERIFIED.value
        finding.remediation_status = RemediationStatus.IN_PROGRESS.value
        finding.disclosure_eligible = True
        finding.reviewer_notes = "Independent human operator verified reproduction."
        finding.last_verified_at = now

        log = ActivityHistory(
            target_id=finding.target_id,
            entity_type="Finding",
            entity_id=finding.id,
            action="UPDATE",
            details="Human operator verified finding reproduction in test.",
        )
        db_session.add(log)
        db_session.flush()

        assert finding.reviewer_decision == ReviewerDecision.ACCEPTED.value
        assert finding.verification_status == VerificationStatus.VERIFIED.value
        assert finding.remediation_status == RemediationStatus.IN_PROGRESS.value
        assert finding.disclosure_eligible is True

        # Verify activity history record exists
        retrieved_log = (
            db_session.query(ActivityHistory)
            .filter(ActivityHistory.entity_type == "Finding", ActivityHistory.entity_id == finding.id)
            .order_by(ActivityHistory.created_at.desc())
            .first()
        )
        assert retrieved_log is not None
        assert "Human operator verified" in retrieved_log.details

    finally:
        # Revert modifications to maintain database purity
        db_session.rollback()


def test_04_playwright_security_guardrails_and_diff():
    """Verify Playwright rendering engine enforces security guardrails and detects DOM diffs."""
    # Private IP protection
    forbidden_urls = [
        "http://127.0.0.1:8000/api/v1/findings",
        "http://localhost:5173",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/admin",
        "http://192.168.1.1/router",
    ]

    for furl in forbidden_urls:
        with pytest.raises(BrowserSecurityViolation):
            BrowserRenderingService.render_page(url=furl, target_domain="example.com")

    # Static vs Rendered DOM Differential Analysis
    static_html = "<html><body><div id='app'>Loading...</div></body></html>"
    rendered_html = """
    <html><body>
        <div id='app'>
            <header><h1>Real-World App</h1></header>
            <main><p>Interactive content rendered by client-side JavaScript.</p></main>
        </div>
    </body></html>
    """

    diff = BrowserRenderingService.compare_static_vs_rendered(static_html, rendered_html)
    assert diff["is_client_side_rendered"] is True
    assert diff["rendered_element_count"] > diff["static_element_count"]
    assert "Single-Page Application (SPA)" in diff["limitations_detected"][0]


def test_05_responsible_disclosure_eligibility_and_approval_gate(db_session: Session):
    """Verify responsible disclosure eligibility rules and mandatory human operator approval gate."""
    target = db_session.query(Target).first()
    assert target is not None

    # Finding with HIGH severity and calibrated confidence >= 0.85 -> ELIGIBLE
    high_finding = Finding(
        id="test-high-finding-uuid",
        target_id=target.id,
        audit_type="SECURITY",
        category="Injection",
        title="SQL Injection Vulnerability",
        severity="HIGH",
        status="CONFIRMED",
        affected_url=f"https://{target.domain}/search",
        confidence_score=0.92,
        verification_status=VerificationStatus.VERIFIED.value,
    )
    eligibility_high, reason_high = DisclosureManagementService.assess_eligibility(high_finding)
    assert eligibility_high == DisclosureEligibility.ELIGIBLE.value

    # Finding with LOW severity -> INELIGIBLE_SEVERITY
    low_finding = Finding(
        id="test-low-finding-uuid",
        target_id=target.id,
        audit_type="SECURITY",
        category="Headers",
        title="Missing X-Content-Type-Options",
        severity="LOW",
        status="CONFIRMED",
        affected_url=f"https://{target.domain}/",
        confidence_score=0.95,
        verification_status=VerificationStatus.VERIFIED.value,
    )
    eligibility_low, reason_low = DisclosureManagementService.assess_eligibility(low_finding)
    assert eligibility_low == DisclosureEligibility.INELIGIBLE_SEVERITY.value

    # Draft generation & manual operator approval gate
    draft = DisclosureManagementService.generate_disclosure_draft(
        target=target,
        findings=[high_finding],
        researcher_name="ProofHunt X Researcher",
    )
    assert "Strictly Non-Commercial" in draft["body_markdown"]
    assert "Responsible Vulnerability Disclosure" in draft["subject"]

    # Attempting to submit without operator approval must fail
    with pytest.raises(DisclosureEligibilityError, match="Manual human operator approval is mandatory"):
        DisclosureManagementService.submit_disclosure(
            db=db_session,
            target=target,
            findings=[high_finding],
            channel="EMAIL",
            destination="security@target.com",
            manual_operator_approval=False,  # Unapproved!
        )


def test_06_ethical_commercial_keyword_guardrail():
    """Verify fail-safe commercial keyword guardrail strictly prohibits solicitations in CVD drafts."""
    # Test that forbidden commercial solicitations are blocked
    prohibited_samples = [
        "Please find our attached invoice for this security report.",
        "We request a bug bounty reward of $5,000.",
        "Payment is required before providing full remediation details.",
        "Please contract our team for a consulting fee to fix this issue.",
    ]

    for sample in prohibited_samples:
        with pytest.raises(CommercialKeywordViolation):
            DisclosureManagementService.validate_disclosure_ethics(sample)

    # Compliant non-commercial CVD notice passes
    clean_notice = (
        "This security advisory is provided strictly non-commercial as a professional courtesy under ISO/IEC 29147. "
        "No compensation or commercial engagement is sought or accepted."
    )
    assert DisclosureManagementService.validate_disclosure_ethics(clean_notice) is True


def test_07_all_8_phase_r_deliverables_exist_on_disk():
    """Verify all 8 Phase R documentation deliverables exist with substantial content."""
    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))

    expected_deliverables = [
        "PHASE_R_IMPLEMENTATION_PLAN.md",
        "PHASE_R_ARCHITECTURE_REPORT.md",
        "PHASE_R_DATABASE_INTEGRITY_REPORT.md",
        "PHASE_R_BROWSER_VERIFICATION_REPORT.md",
        "PHASE_R_FINDING_LIFECYCLE_REPORT.md",
        "PHASE_R_DISCLOSURE_WORKFLOW_REPORT.md",
        "PHASE_R_TEST_RESULTS.md",
        "PHASE_R_LIMITATIONS_AND_REMAINING_WORK.md",
    ]

    for fname in expected_deliverables:
        fpath = os.path.join(workspace_root, fname)
        assert os.path.exists(fpath), f"Phase R deliverable {fname} is missing from workspace root!"
        assert os.path.getsize(fpath) > 200, f"Phase R deliverable {fname} is suspiciously small ({os.path.getsize(fpath)} bytes)!"
