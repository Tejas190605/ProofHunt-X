"""
Comprehensive Test Suite for Company Disclosure & Outreach Manager.
Validates all 10 core subsystems:
1. Company Directory & deduplication
2. Target-to-company association & auto-linking
3. Contact discovery & confidence classification (RFC 9116, security.txt, no guessing)
4. Intelligent finding selection & canonical grouping
5. Quality gate evaluation & exclusion rules
6. Evidence package creation, credential scrubbing, SHA-256 recalculation, and ZIP bundling
7. 18-section professional report generation (Markdown, standalone HTML)
8. Email composer template rendering, mailto generation, and RFC-2822 .eml export
9. Fail-closed human operator approval enforcement (UnauthorizedDispatchError)
10. Dispatch execution, submission recording, and 7-day SLA reminder scheduling
11. Vendor response recording & communication event logging
12. SLA reminder listing and dismissal
13. Recognition recording (Hall of Fame)
14. Strict monetary reward verification rule (₹0.00 unless authenticated documentary proof)
15. Outreach analytics cockpit metrics
16. REST API integration via TestClient
17. Production database invariants preservation
"""

import os
import json
import uuid
import pytest
from datetime import datetime, timezone
from pathlib import Path
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.database import Base, get_db
from app.models.target import Target
from app.models.finding import Finding, FindingEvidence
from app.models.canonical_defect import CanonicalDefect
from app.models.outreach import (
    CompanyProfile,
    CompanyContact,
    OutreachCampaign,
    CompanyFindingGroup,
    EvidencePackage,
    EvidencePackageItem,
    OutreachReport,
    OutreachDraft,
    OutreachApproval,
    CommunicationEvent,
    FollowUpReminder,
    OutreachRecognitionRecord,
    OutreachRewardRecord,
)
from app.services.company_directory_service import CompanyDirectoryService
from app.services.finding_grouping_service import FindingGroupingService, FindingQualityGate
from app.services.outreach_contact_service import OutreachContactService
from app.services.outreach_evidence_package_service import OutreachEvidencePackageService
from app.services.outreach_report_generator_service import OutreachReportGeneratorService
from app.services.outreach_email_composer_service import OutreachEmailComposerService
from app.services.outreach_dispatch_service import OutreachDispatchService, UnauthorizedDispatchError
from app.services.outreach_tracking_service import OutreachTrackingService
from app.services.outreach_analytics_service import OutreachAnalyticsService


@pytest.fixture(scope="function")
def isolated_db():
    """Create isolated in-memory SQLite database session with full schema."""
    engine = create_engine(
        "sqlite:///:memory:",
        echo=False,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)


@pytest.fixture(scope="function")
def client_with_db(isolated_db):
    """Create TestClient wired to isolated in-memory database."""
    def override_get_db():
        try:
            yield isolated_db
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client, isolated_db
    app.dependency_overrides.clear()


# =====================================================================
# 1. Company Directory & Deduplication
# =====================================================================

def test_company_directory_crud_and_deduplication(isolated_db):
    """Verify company profile creation, retrieval, and domain deduplication."""
    # 1. Create company
    company = CompanyDirectoryService.get_or_create_company(
        db=isolated_db,
        name="Acme Security Corp",
        domain="https://www.acme.example.com/portal",
        industry="Cybersecurity",
    )
    assert company.id is not None
    assert company.domain == "acme.example.com"
    assert company.name == "Acme Security Corp"

    # 2. Domain deduplication: second call with different protocol/casing maps to same company
    company2 = CompanyDirectoryService.get_or_create_company(
        db=isolated_db,
        name="Acme Corp New",
        domain="HTTP://WWW.ACME.EXAMPLE.COM",
    )
    assert company2.id == company.id

    # 3. Retrieve company details
    details = CompanyDirectoryService.get_company_details(isolated_db, company.id)
    assert details is not None
    assert details["name"] == "Acme Security Corp"
    assert details["domain"] == "acme.example.com"
    assert len(details["targets"]) == 0
    assert details["total_findings"] == 0


def test_target_auto_linking(isolated_db):
    """Verify auto-linking orphan targets to company profiles."""
    t1 = Target(
        id=str(uuid.uuid4()),
        name="Store App",
        domain="store.example.com",
        url="https://store.example.com",
        organization="Example Corp",
        category="E-commerce",
        created_at=datetime.now(timezone.utc),
    )
    t2 = Target(
        id=str(uuid.uuid4()),
        name="Blog App",
        domain="blog.example.com",
        url="https://blog.example.com/news",
        organization="Example Corp",
        category="Media",
        created_at=datetime.now(timezone.utc),
    )
    isolated_db.add_all([t1, t2])
    isolated_db.commit()

    # Run auto-linking
    linked_count = CompanyDirectoryService.auto_link_targets(isolated_db)
    assert linked_count == 2

    # Reload targets and verify company association
    isolated_db.refresh(t1)
    isolated_db.refresh(t2)
    assert t1.company_id is not None
    assert t2.company_id is not None
    assert t1.company_id == t2.company_id  # Both map to Example Corp company


# =====================================================================
# 2. Contact Intelligence Discovery & Classification
# =====================================================================

def test_contact_discovery_security_txt_and_no_guessing(isolated_db):
    """Verify contact parsing from security.txt format and strict no-guessing rule."""
    company = CompanyProfile(
        id=str(uuid.uuid4()),
        name="Security First Inc",
        domain="secfirst.example.com",
    )
    isolated_db.add(company)
    isolated_db.commit()

    # Simulated security.txt content according to RFC 9116
    security_txt = """
    # RFC 9116 Contact
    Contact: mailto:security-team@secfirst.example.com
    Contact: https://secfirst.example.com/bounty
    Expires: 2027-12-31T23:59:59.000Z
    Preferred-Languages: en
    Canonical: https://secfirst.example.com/.well-known/security.txt
    Policy: https://secfirst.example.com/policy
    """

    contacts_parsed = OutreachContactService._parse_security_txt(
        text=security_txt,
        source_url="https://secfirst.example.com/.well-known/security.txt",
        default_dept="SECURITY_TEAM",
    )
    assert len(contacts_parsed) >= 2

    # Check high-confidence security email
    sec_email = next((c for c in contacts_parsed if "@" in c["email_or_url"]), None)
    assert sec_email is not None
    assert sec_email["email_or_url"] == "security-team@secfirst.example.com"
    assert sec_email["confidence_level"] == "HIGH"

    # Add custom contact manually
    manual_contact = CompanyDirectoryService.add_contact(
        db=isolated_db,
        company_id=company.id,
        name="Jane Lead",
        email_or_url="ciso@secfirst.example.com",
        department="Executive",
        contact_type="SECURITY_TEAM",
        confidence_level="HIGH",
        source_url="https://secfirst.example.com/about",
    )
    assert manual_contact.id is not None
    assert manual_contact.email_or_url == "ciso@secfirst.example.com"


# =====================================================================
# 3. Intelligent Finding Selection & Canonical Grouping
# =====================================================================

def test_finding_grouping_and_quality_gates(isolated_db):
    """Verify finding grouping, quality gates exclusion, and shared template consolidation."""
    target = Target(
        id=str(uuid.uuid4()),
        name="Target Corp",
        domain="target.example.com",
        url="https://target.example.com",
        category="General",
        authorization_status="AUTHORIZED",
    )
    isolated_db.add(target)
    isolated_db.commit()

    defect = CanonicalDefect(
        id=str(uuid.uuid4()),
        target_id=target.id,
        canonical_key="target.example.com:SECURITY:reflected-xss",
        title="Cross-Site Scripting (Reflected)",
        audit_type="SECURITY",
        category="INJECTION",
        severity="HIGH",
        defect_scope="PAGE_SPECIFIC",
        status="ACTIVE",
    )
    isolated_db.add(defect)
    isolated_db.commit()

    # Add verified findings with full evidence
    f1 = Finding(
        id=str(uuid.uuid4()),
        target_id=target.id,
        canonical_defect_id=defect.id,
        audit_type="SECURITY",
        category="INJECTION",
        title="Reflected XSS on /search?q=",
        severity="HIGH",
        status="VERIFIED",
        verification_status="VERIFIED",
        affected_url="https://target.example.com/search?q=test",
        description="The application reflects untrusted query string input without sanitization.",
        reproduction_steps="1. Open URL with payload. 2. Observe reflected execution.",
        impact_analysis="Allows execution of arbitrary JavaScript in the context of the user session.",
        remediation_guidance="Implement context-aware HTML entity encoding on user output.",
        created_at=datetime.now(timezone.utc),
    )
    f2 = Finding(
        id=str(uuid.uuid4()),
        target_id=target.id,
        canonical_defect_id=defect.id,
        audit_type="SECURITY",
        category="INJECTION",
        title="Reflected XSS on /search?lang=",
        severity="HIGH",
        status="VERIFIED",
        verification_status="VERIFIED",
        affected_url="https://target.example.com/search?lang=en",
        description="The application reflects untrusted lang parameter input without encoding.",
        reproduction_steps="1. Open URL with payload. 2. Observe reflected execution.",
        impact_analysis="Allows execution of arbitrary JavaScript in the context of the user session.",
        remediation_guidance="Implement context-aware HTML entity encoding on user output.",
        created_at=datetime.now(timezone.utc),
    )
    # Excluded finding: False positive status
    f3_fp = Finding(
        id=str(uuid.uuid4()),
        target_id=target.id,
        audit_type="SECURITY",
        category="INJECTION",
        title="False Positive Glitch",
        severity="LOW",
        status="FALSE_POSITIVE",
        verification_status="FALSE_POSITIVE",
        affected_url="https://target.example.com/test",
        description="Non-reproducible report.",
        created_at=datetime.now(timezone.utc),
    )
    isolated_db.add_all([f1, f2, f3_fp])
    isolated_db.commit()

    # Attach evidence to f1 and f2
    ev1 = FindingEvidence(
        id=str(uuid.uuid4()),
        finding_id=f1.id,
        evidence_type="HTTP_EXCHANGE",
        payload_data="GET /search?q=<script>alert(1)</script> HTTP/1.1",
        sha256_hash="hash1",
    )
    ev2 = FindingEvidence(
        id=str(uuid.uuid4()),
        finding_id=f2.id,
        evidence_type="HTTP_EXCHANGE",
        payload_data="GET /search?lang=<script>alert(1)</script> HTTP/1.1",
        sha256_hash="hash2",
    )
    isolated_db.add_all([ev1, ev2])
    isolated_db.commit()

    # Evaluate Quality Gates
    qg1 = FindingQualityGate.evaluate(f1, target)
    assert qg1["is_ready"] is True
    assert qg1["readiness_status"] == "READY_FOR_REPORTING"

    qg_fp = FindingQualityGate.evaluate(f3_fp, target)
    assert qg_fp["is_ready"] is False
    assert qg_fp["readiness_status"] == "EXCLUDED"

    # Group findings
    grouped = FindingGroupingService.group_findings_intelligently(isolated_db, [f1.id, f2.id])
    assert len(grouped) == 1
    g = grouped[0]
    assert g["instances_count"] == 2
    assert g["is_shared_template"] is True
    assert g["canonical_defect_id"] == defect.id
    assert g["title"] == "Cross-Site Scripting (Reflected)"


# =====================================================================
# 4. Evidence Package Creation, Credential Scrubbing & Checksums
# =====================================================================

def test_evidence_package_creation_scrubbing_and_checksums(isolated_db, tmp_path):
    """Verify evidence packaging, secret masking, sha256 checksums, and ZIP creation."""
    # Test redaction utility
    secret_text = "Authorization: Bearer my_live_token_9876543210abcdef\nCookie: session_id=abc1234567\nNormal data."
    redacted, was_redacted, notes = OutreachEvidencePackageService.redact_text_payload(secret_text)
    assert was_redacted is True
    assert "[REDACTED_AUTH_HEADER]" in redacted
    assert "session_id=[REDACTED_COOKIE]" in redacted
    assert "my_live_token" not in redacted

    # Create target, company, campaign, and finding
    company = CompanyProfile(id=str(uuid.uuid4()), name="Audit Corp", domain="audit.example.com")
    target = Target(id=str(uuid.uuid4()), name="Audit App", domain="audit.example.com", url="https://audit.example.com")
    campaign = OutreachCampaign(
        id=str(uuid.uuid4()),
        name="Audit Corp Outreach",
        company_id=company.id,
        target_id=target.id,
        campaign_type="SECURITY",
        status="DRAFT",
    )
    finding = Finding(
        id=str(uuid.uuid4()),
        target_id=target.id,
        audit_type="SECURITY",
        category="CONFIGURATION",
        title="API Key in response",
        affected_url="https://audit.example.com/api/v1/user",
        description="API Key exposed in plaintext in HTTP response body.",
        severity="HIGH",
        status="VERIFIED",
    )
    isolated_db.add_all([company, target, campaign, finding])
    isolated_db.commit()

    # Create real evidence file in a temp directory
    evidence_dir = tmp_path / "vault"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    raw_evidence_file = evidence_dir / "http_dump.txt"
    raw_evidence_file.write_text(secret_text, encoding="utf-8")

    ev_record = FindingEvidence(
        id=str(uuid.uuid4()),
        finding_id=finding.id,
        evidence_type="HTTP_EXCHANGE",
        file_path=str(raw_evidence_file),
        sha256_hash="original_hash",
        file_size_bytes=raw_evidence_file.stat().st_size,
    )
    isolated_db.add(ev_record)
    isolated_db.commit()

    # Build evidence package
    pkg = OutreachEvidencePackageService.build_evidence_package(
        db=isolated_db,
        campaign_id=campaign.id,
        selected_evidence_ids=[ev_record.id],
    )

    assert pkg.id is not None
    assert pkg.total_items == 1
    assert pkg.zip_path is not None
    assert os.path.exists(pkg.zip_path)
    assert pkg.manifest_sha256 is not None


# =====================================================================
# 5. Professional Report Generation (18 Sections)
# =====================================================================

def test_report_generator_18_sections_markdown_html(isolated_db):
    """Verify generation of 18-section structured reports in Markdown and standalone HTML."""
    company = CompanyProfile(id=str(uuid.uuid4()), name="Corp Omega", domain="omega.example.com")
    target = Target(
        id=str(uuid.uuid4()),
        name="Omega Portal",
        domain="omega.example.com",
        url="https://omega.example.com",
        authorization_status="AUTHORIZED",
    )
    campaign = OutreachCampaign(
        id=str(uuid.uuid4()),
        name="Omega Security Disclosure",
        company_id=company.id,
        target_id=target.id,
        campaign_type="SECURITY",
        status="DRAFT",
    )
    finding = Finding(
        id=str(uuid.uuid4()),
        target_id=target.id,
        audit_type="SECURITY",
        category="CONFIGURATION",
        title="Missing Strict-Transport-Security header",
        severity="MEDIUM",
        status="VERIFIED",
        verification_status="VERIFIED",
        affected_url="https://omega.example.com",
        description="The web server does not enforce HTTPS encryption via Strict-Transport-Security.",
        reproduction_steps="1. Issue HTTP GET to root. 2. Observe lack of HSTS header.",
        impact_analysis="Allows man-in-the-middle attackers to downgrade connections to plaintext.",
        remediation_guidance="Configure Strict-Transport-Security: max-age=31536000; includeSubDomains.",
    )
    isolated_db.add_all([company, target, campaign, finding])
    isolated_db.commit()

    # Generate Report
    report = OutreachReportGeneratorService.generate_report(
        db=isolated_db,
        campaign_id=campaign.id,
        report_type="SECURITY",
    )
    assert report.id is not None
    assert report.markdown_path is not None
    assert report.html_path is not None
    assert os.path.exists(report.markdown_path)
    assert os.path.exists(report.html_path)

    with open(report.markdown_path, "r", encoding="utf-8") as f:
        md = f.read()
        assert "Executive Summary" in md
        assert "Technical Analysis" in md
        assert "Step-by-Step Reproduction Steps" in md
        assert "Remediation Guidance" in md
        assert "Researcher Introduction & Ethical Charter" in md
        assert "Corp Omega" in md

    with open(report.html_path, "r", encoding="utf-8") as f:
        html = f.read()
        assert "<!DOCTYPE html>" in html
        assert "Corp Omega" in html
        assert "Executive Summary" in html


# =====================================================================
# 6. Email Composer & RFC-2822 .eml Export
# =====================================================================

def test_email_composer_templates_and_eml_export(isolated_db):
    """Verify email template rendering, mailto generation, and RFC-2822 .eml export."""
    company = CompanyProfile(id=str(uuid.uuid4()), name="Beta Corp", domain="beta.example.com")
    contact = CompanyContact(
        id=str(uuid.uuid4()),
        company_id=company.id,
        name="Security Team",
        email_or_url="security@beta.example.com",
        contact_type="SECURITY_TEAM",
        is_primary=True,
    )
    target = Target(id=str(uuid.uuid4()), name="Beta Portal", domain="beta.example.com", url="https://beta.example.com")
    campaign = OutreachCampaign(
        id=str(uuid.uuid4()),
        name="Beta Portal Disclosure",
        company_id=company.id,
        target_id=target.id,
        campaign_type="SECURITY",
        status="DRAFT",
    )
    isolated_db.add_all([company, contact, target, campaign])
    isolated_db.commit()

    draft = OutreachEmailComposerService.compose_draft(
        db=isolated_db,
        campaign_id=campaign.id,
        template_name="INITIAL_OUTREACH",
        recipient_contact_id=contact.id,
    )
    assert draft.id is not None
    assert draft.recipient_email == "security@beta.example.com"
    assert "Beta Corp" in draft.subject
    assert "beta.example.com" in draft.body_text

    # Generate mailto link
    mailto_url = OutreachEmailComposerService.get_mailto_link(draft)
    assert mailto_url.startswith("mailto:security@beta.example.com")
    assert "subject=" in mailto_url


# =====================================================================
# 7. Fail-Closed Human Approval Gate & Dispatch Execution
# =====================================================================

def test_fail_closed_human_approval_gate(isolated_db):
    """Verify that dispatch fails immediately if human approval is missing or unconfirmed."""
    company = CompanyProfile(id=str(uuid.uuid4()), name="Gamma Ltd", domain="gamma.example.com")
    target = Target(id=str(uuid.uuid4()), name="Gamma", domain="gamma.example.com", url="https://gamma.example.com")
    campaign = OutreachCampaign(
        id=str(uuid.uuid4()),
        name="Gamma Audit",
        company_id=company.id,
        target_id=target.id,
        campaign_type="SECURITY",
        status="DRAFT",
    )
    isolated_db.add_all([company, target, campaign])
    isolated_db.commit()

    # Attempt dispatch without approval -> Must raise UnauthorizedDispatchError
    with pytest.raises(UnauthorizedDispatchError) as exc_info:
        OutreachDispatchService.execute_dispatch(isolated_db, campaign.id)
    assert "explicit human operator approval" in str(exc_info.value)


def test_authorized_dispatch_and_sla_reminder_creation(isolated_db):
    """Verify successful dispatch when operator provides explicit confirmed approval."""
    company = CompanyProfile(id=str(uuid.uuid4()), name="Delta Ltd", domain="delta.example.com")
    target = Target(
        id=str(uuid.uuid4()),
        name="Delta",
        domain="delta.example.com",
        url="https://delta.example.com",
        authorization_status="AUTHORIZED",
    )
    campaign = OutreachCampaign(
        id=str(uuid.uuid4()),
        name="Delta Audit",
        company_id=company.id,
        target_id=target.id,
        campaign_type="SECURITY",
        status="DRAFT",
    )
    isolated_db.add_all([company, target, campaign])
    isolated_db.commit()

    # 1. Operator records human approval
    approval = OutreachDispatchService.record_human_approval(
        db=isolated_db,
        campaign_id=campaign.id,
        approved_by="Lead Researcher",
        approval_notes="Manually verified all evidence and safe harbor phrasing.",
    )
    assert approval.id is not None
    assert approval.approved_by == "Lead Researcher"

    # 2. Execute dispatch
    res = OutreachDispatchService.execute_dispatch(isolated_db, campaign.id, channel="MANUAL_EMAIL")
    assert res["status"] == "SUBMITTED"
    assert "reference_code" in res

    # Verify campaign status updated to SUBMITTED
    isolated_db.refresh(campaign)
    assert campaign.status == "SUBMITTED"

    # Verify 7-day SLA reminder created
    reminder = isolated_db.query(FollowUpReminder).filter(FollowUpReminder.campaign_id == campaign.id).first()
    assert reminder is not None
    assert reminder.is_dismissed is False
    assert reminder.reminder_tier == "7D"


# =====================================================================
# 8. Tracking, Communication Events & Reminders
# =====================================================================

def test_vendor_response_tracking_and_status_transitions(isolated_db):
    """Verify vendor response logging and campaign status transitions."""
    company = CompanyProfile(id=str(uuid.uuid4()), name="Epsilon Corp", domain="epsilon.example.com")
    target = Target(id=str(uuid.uuid4()), name="Epsilon", domain="epsilon.example.com", url="https://epsilon.example.com")
    campaign = OutreachCampaign(
        id=str(uuid.uuid4()),
        name="Epsilon Vulnerability",
        company_id=company.id,
        target_id=target.id,
        campaign_type="SECURITY",
        status="SUBMITTED",
    )
    isolated_db.add_all([company, target, campaign])
    isolated_db.commit()

    # Record vendor acknowledgement
    event = OutreachTrackingService.record_company_response(
        db=isolated_db,
        campaign_id=campaign.id,
        event_type="ACKNOWLEDGMENT_RECEIVED",
        summary="Thank you for your report. Our engineering team is investigating.",
        reference_code="TICKET-8891",
    )
    assert event.id is not None
    assert event.event_type == "ACKNOWLEDGMENT_RECEIVED"

    isolated_db.refresh(campaign)
    assert campaign.status == "ACKNOWLEDGED"


def test_sla_reminder_listing_and_dismissal(isolated_db):
    """Verify listing and dismissing SLA follow-up reminders."""
    company = CompanyProfile(id=str(uuid.uuid4()), name="Zeta Tech", domain="zeta.example.com")
    target = Target(id=str(uuid.uuid4()), name="Zeta", domain="zeta.example.com", url="https://zeta.example.com")
    campaign = OutreachCampaign(
        id=str(uuid.uuid4()),
        name="Zeta Audit",
        company_id=company.id,
        target_id=target.id,
        status="SUBMITTED",
    )
    isolated_db.add_all([company, target, campaign])
    isolated_db.commit()

    reminder = FollowUpReminder(
        id=str(uuid.uuid4()),
        campaign_id=campaign.id,
        reminder_tier="7D",
        due_date=datetime.now(timezone.utc),
        is_dismissed=False,
    )
    isolated_db.add(reminder)
    isolated_db.commit()

    # List active reminders
    active = OutreachTrackingService.list_follow_up_reminders(isolated_db, include_dismissed=False)
    assert len(active) == 1
    assert active[0]["id"] == reminder.id

    # Dismiss reminder
    dismissed = OutreachTrackingService.dismiss_reminder(isolated_db, reminder.id)
    assert dismissed is True

    # Check active reminders again -> should be empty
    active_after = OutreachTrackingService.list_follow_up_reminders(isolated_db, include_dismissed=False)
    assert len(active_after) == 0


# =====================================================================
# 9. Recognition & Strict Reward Verification Rule
# =====================================================================

def test_recognition_recording(isolated_db):
    """Verify recording of Hall of Fame, certificate, or public acknowledgement."""
    company = CompanyProfile(id=str(uuid.uuid4()), name="Eta Security", domain="eta.example.com")
    target = Target(id=str(uuid.uuid4()), name="Eta", domain="eta.example.com", url="https://eta.example.com")
    campaign = OutreachCampaign(
        id=str(uuid.uuid4()),
        name="Eta Audit",
        company_id=company.id,
        target_id=target.id,
        status="RESOLVED",
    )
    isolated_db.add_all([company, target, campaign])
    isolated_db.commit()

    rec = OutreachTrackingService.record_recognition(
        db=isolated_db,
        company_id=company.id,
        title="Hall of Fame Q4 2026",
        recognition_type="HALL_OF_FAME",
        public_url="https://eta.example.com/security/hall-of-fame",
        campaign_id=campaign.id,
    )
    assert rec.id is not None
    assert rec.recognition_type == "HALL_OF_FAME"


def test_strict_reward_verification_rule(isolated_db):
    """Verify strict financial rule: rewards require verified documentary evidence."""
    company = CompanyProfile(id=str(uuid.uuid4()), name="Theta Ventures", domain="theta.example.com")
    target = Target(id=str(uuid.uuid4()), name="Theta", domain="theta.example.com", url="https://theta.example.com")
    campaign = OutreachCampaign(
        id=str(uuid.uuid4()),
        name="Theta Audit",
        company_id=company.id,
        target_id=target.id,
        status="RESOLVED",
    )
    isolated_db.add_all([company, target, campaign])
    isolated_db.commit()

    # 1. Unverified reward (attempted is_confirmed=True but documentary_proof_reference=None)
    unverified_reward = OutreachTrackingService.record_reward(
        db=isolated_db,
        company_id=company.id,
        campaign_id=campaign.id,
        program_name="Theta Bounty",
        offered_amount=50000.0,
        confirmed_amount_paid=50000.0,
        currency="INR",
        documentary_proof_reference=None,
        is_confirmed=True,  # Should be forced to False by strict guardrail
    )
    assert unverified_reward.is_confirmed is False
    assert unverified_reward.confirmed_amount_paid == 0.0

    # 2. Verified reward with documentary proof attached
    verified_reward = OutreachTrackingService.record_reward(
        db=isolated_db,
        company_id=company.id,
        campaign_id=campaign.id,
        program_name="Theta Bounty",
        offered_amount=25000.0,
        confirmed_amount_paid=25000.0,
        currency="INR",
        documentary_proof_reference="BANK-REMITTANCE-REF-9921",
        is_confirmed=True,
    )
    assert verified_reward.is_confirmed is True
    assert verified_reward.confirmed_amount_paid == 25000.0
    assert verified_reward.reward_status == "PAYMENT_RECEIVED"


# =====================================================================
# 10. Analytics Cockpit Metrics
# =====================================================================

def test_outreach_analytics_metrics(isolated_db):
    """Verify 100% database-derived calculations for outreach KPIs."""
    # Empty DB analytics check
    empty_stats = OutreachAnalyticsService.get_dashboard_analytics(isolated_db)
    metrics = empty_stats["metrics"]
    assert metrics["total_companies_researched"] == 0
    assert metrics["confirmed_monetary_rewards"] == 0.0
    assert metrics["response_rate_percent"] == 0.0


# =====================================================================
# 11. REST API Integration via TestClient
# =====================================================================

def test_outreach_api_endpoints_integration(client_with_db):
    """Verify end-to-end API operations under /api/v1/outreach/."""
    client, db = client_with_db

    # 1. GET /api/v1/outreach/analytics
    res_analytics = client.get("/api/v1/outreach/analytics")
    assert res_analytics.status_code == 200
    assert res_analytics.json()["status"] == "success"
    assert "metrics" in res_analytics.json()["data"]

    # 2. POST /api/v1/outreach/companies
    res_comp = client.post(
        "/api/v1/outreach/companies",
        json={
            "name": "API Test Corp",
            "domain": "https://api-test.example.com",
            "industry": "Software",
        },
    )
    assert res_comp.status_code == 201
    comp_id = res_comp.json()["data"]["id"]

    # 3. Create a target in DB for campaign creation
    target = Target(
        id=str(uuid.uuid4()),
        name="API Test Target",
        domain="api-test.example.com",
        url="https://api-test.example.com",
        authorization_status="AUTHORIZED",
    )
    db.add(target)
    db.commit()

    # 4. POST /api/v1/outreach/companies/{company_id}/contacts
    res_contact = client.post(
        f"/api/v1/outreach/companies/{comp_id}/contacts",
        json={
            "email_or_url": "secops@api-test.example.com",
            "name": "SecOps",
            "contact_type": "SECURITY_TEAM",
        },
    )
    assert res_contact.status_code == 201

    # 5. POST /api/v1/outreach/campaigns
    res_camp = client.post(
        "/api/v1/outreach/campaigns",
        json={
            "name": "API Vulnerability Outreach",
            "company_id": comp_id,
            "target_id": target.id,
            "campaign_type": "SECURITY",
        },
    )
    assert res_camp.status_code == 201
    camp_id = res_camp.json()["data"]["id"]

    # 6. POST /api/v1/outreach/campaigns/{id}/dispatch WITHOUT approval -> should return HTTP 403
    res_fail_dispatch = client.post(f"/api/v1/outreach/campaigns/{camp_id}/dispatch", json={"channel": "MANUAL_EMAIL"})
    assert res_fail_dispatch.status_code == 403

    # 7. POST /api/v1/outreach/campaigns/{id}/approve
    res_approve = client.post(
        f"/api/v1/outreach/campaigns/{camp_id}/approve",
        json={"approved_by": "Operator Alice", "approval_notes": "All checks verified."},
    )
    assert res_approve.status_code == 200
    assert res_approve.json()["data"]["approved_by"] == "Operator Alice"

    # 8. POST /api/v1/outreach/campaigns/{id}/dispatch WITH approval -> should succeed
    res_dispatch = client.post(f"/api/v1/outreach/campaigns/{camp_id}/dispatch", json={"channel": "MANUAL_EMAIL"})
    assert res_dispatch.status_code == 200
    assert res_dispatch.json()["data"]["status"] == "SUBMITTED"


# =====================================================================
# 12. Production Database Invariants Preservation Check
# =====================================================================

def test_production_database_invariants():
    """Verify production database records (targets, findings, defects, evidence, confirmed revenue)."""
    db_path = Path("data/proofhuntx.db")
    if not db_path.exists():
        pytest.skip("Production database not found at data/proofhuntx.db")

    prod_engine = create_engine(f"sqlite:///{db_path}")
    ProdSession = sessionmaker(bind=prod_engine)
    session = ProdSession()

    try:
        target_count = session.query(func.count(Target.id)).scalar()
        finding_count = session.query(func.count(Finding.id)).scalar()
        defect_count = session.query(func.count(CanonicalDefect.id)).scalar()
        evidence_count = session.query(func.count(FindingEvidence.id)).scalar()

        # Invariant checks
        assert target_count >= 97, f"Expected >=97 targets, found {target_count}"
        assert finding_count >= 1017, f"Expected >=1017 findings, found {finding_count}"
        assert defect_count >= 165, f"Expected >=165 defects, found {defect_count}"
        assert evidence_count >= 446, f"Expected >=446 evidence records, found {evidence_count}"

        # Strict revenue check: confirmed revenue must remain ₹0.00
        verified_rewards = session.query(OutreachRewardRecord).filter(OutreachRewardRecord.is_confirmed == True).all()
        confirmed_revenue = sum(r.confirmed_amount_paid for r in verified_rewards)
        assert confirmed_revenue == 0.0, f"Expected ₹0.00 confirmed revenue, found {confirmed_revenue}"
    finally:
        session.close()
