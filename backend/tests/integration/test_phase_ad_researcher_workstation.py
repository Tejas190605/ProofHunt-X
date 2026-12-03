"""
ProofHunt X — Phase AD Integration Tests: Researcher Workstation, Opportunity Intelligence & Verified Outcomes.

Validates:
1. Multi-platform Opportunity Cataloguing (HackerOne, Bugcrowd, Intigriti, Direct VDP).
2. Transparent 10-dimension Opportunity Scoring with zero fabricated numbers.
3. Policy Drift & Fingerprint Hash Detection.
4. Personal Research Workspace (Projects, 14-item standard methodology checklists, time tracking).
5. Preliminary Finding Hypothesis Incubator (Untested -> Testing -> Validated -> Confirmed Finding).
6. FIRST CVSS v4.0 Base Score Calculator & Vector Generator (CVSS:4.0/...).
7. CWE Taxonomy Mapping & Evidence Completeness Scoring (0.0 to 1.0).
8. Submission Assistant: 0–100 Report Quality Scoring, Secret Redaction & Multi-Platform Packaging.
9. RFC 2822 .eml & Mailto Generation with Mandatory Operator Sign-Off.
10. Follow-up Eligibility & 7-Day Anti-Spam Cooldown Enforcement.
11. Realistic Revenue Analytics: Strict Separation of Potential vs Confirmed ($0.00 / ₹0.00 Authentic Baseline).
12. Canonical Database Integrity & Isolation of Controlled Lab Artifacts.
"""
import json
import pytest
import sqlite3
import hashlib
from datetime import datetime, timezone, timedelta
from pathlib import Path
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models.governance import ProgramAuthorizationDossier, ExternalEngagement
from app.models.submission import Submission, SubmissionResponse, RewardRecognition
from app.models.target import Target
from app.models.finding import Finding, FindingEvidence
from app.models.opportunity import Opportunity
from app.models.research_workspace import (
    ResearchProject,
    FindingHypothesis,
    ResearchChecklistItem,
    ResearchTimeLog,
)
from app.models.enums import (
    TargetStatus,
    SubmissionStatus,
    RewardType,
    PaymentStatus,
    AuditType,
    FindingSeverity,
)

from app.services.opportunity_intelligence_service import OpportunityIntelligenceService
from app.services.opportunity_scoring_service import OpportunityScoringService
from app.services.research_workspace_service import ResearchWorkspaceService
from app.services.finding_intelligence_service import FindingIntelligenceService
from app.services.submission_assistant_service import SubmissionAssistantService
from app.services.communication_management_service import CommunicationManagementService
from app.services.analytics_service import AnalyticsService


@pytest.fixture
def canonical_session():
    """Session connected to the canonical ProofHunt X database."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def workspace_test_target(db_session: Session):
    """Creates a clean test target for workspace tests."""
    target = Target(
        name="Phase AD Security Test Lab",
        url="https://sec-test.example.com",
        domain="sec-test.example.com",
        status=TargetStatus.ACTIVE.value,
        created_at=datetime.now(timezone.utc),
    )
    db_session.add(target)
    db_session.commit()
    db_session.refresh(target)
    return target


# =============================================================================
# 1. Opportunity Intelligence & Cataloguing Tests
# =============================================================================

def test_opportunity_cataloguing_and_asset_types(db_session: Session, workspace_test_target: Target):
    """Verifies multi-platform opportunity cataloguing with asset types, bounty ranges, and safe harbor."""
    opp = Opportunity(
        target_id=workspace_test_target.id,
        title="Example Bug Bounty Program",
        program_name="Example Bug Bounty Program",
        program_operator="HackerOne",
        category="PUBLIC_BUG_BOUNTY",
        reward_type="MONETARY_BOUNTY",
        official_url="https://hackerone.com/example-sec",
        source_url="https://hackerone.com/example-sec",
        source_type="HACKERONE",
        asset_types_json=json.dumps(["WEB", "API", "MOBILE_ANDROID"]),
        published_min_bounty=150.0,
        published_max_bounty=3000.0,
        bounty_currency="USD",
        safe_harbor_type="FULL",
        policy_hash=hashlib.sha256(b"Authorized research under full safe harbor.").hexdigest(),
        accepting_reports=True,
        accepting_new_researchers=True,
        is_expired=False,
        retrieved_at=datetime.now(timezone.utc),
    )
    db_session.add(opp)
    db_session.commit()
    db_session.refresh(opp)

    assert opp.id is not None
    assert "MOBILE_ANDROID" in json.loads(opp.asset_types_json)
    assert opp.published_max_bounty == 3000.0
    assert opp.safe_harbor_type == "FULL"
    assert opp.policy_hash is not None


def test_policy_drift_detection(db_session: Session, workspace_test_target: Target):
    """Verifies that changes in policy text are detected via SHA-256 fingerprint mismatch."""
    initial_policy = "Policy version 1.0: Report vulnerabilities within 24 hours."
    policy_hash_1 = hashlib.sha256(initial_policy.encode("utf-8")).hexdigest()

    opp = Opportunity(
        target_id=workspace_test_target.id,
        title="Drift Test Program",
        program_name="Drift Test Program",
        program_operator="Direct VDP",
        category="VULNERABILITY_DISCLOSURE",
        policy_hash=policy_hash_1,
        policy_last_checked=datetime.now(timezone.utc),
        policy_change_detected=False,
    )
    db_session.add(opp)
    db_session.commit()
    db_session.refresh(opp)

    # Check drift with identical text -> no drift
    drift_result = OpportunityIntelligenceService.detect_policy_change(db_session, opp.id, initial_policy)
    assert drift_result["change_detected"] is False

    # Check drift with altered text -> drift detected
    updated_policy = "Policy version 2.0: Report vulnerabilities within 12 hours. Scope updated."
    drift_result_updated = OpportunityIntelligenceService.detect_policy_change(db_session, opp.id, updated_policy)
    assert drift_result_updated["change_detected"] is True
    assert opp.policy_change_detected is True


# =============================================================================
# 2. Transparent 10-Dimension Opportunity Scoring Tests
# =============================================================================

def test_transparent_opportunity_scoring(db_session: Session, workspace_test_target: Target):
    """Verifies transparent 10-dimension scoring without fabricated numbers or invented bounties."""
    eval_result = OpportunityScoringService.evaluate_opportunity(
        authorization_clarity=8.5,
        scope_breadth=8.0,
        program_eligibility=9.0,
        published_reward_score=7.0,
        asset_complexity=6.5,
        research_difficulty=5.5,
        low_duplicate_risk=6.0,
        technology_familiarity=8.0,
        potential_impact=7.5,
        time_efficiency=7.0,
        safe_harbor_type="GOLD_STANDARD",
        published_min_bounty=200.0,
        published_max_bounty=5000.0,
        is_expired=False,
        accepting_reports=True,
    )

    score = eval_result["composite_score"]
    components = eval_result["components"]

    assert 0.0 <= score <= 100.0
    assert len(components) == 10
    assert "authorization_clarity" in components
    assert "scope_breadth" in components
    assert "published_reward_potential" in components
    assert "duplicate_safety" in components
    assert "time_efficiency" in components


# =============================================================================
# 3. Personal Research Workspace & Methodology Checklists
# =============================================================================

def test_research_project_creation_and_methodology_checklist(db_session: Session, workspace_test_target: Target):
    """Verifies research project initialization with 14-item standard methodology checklist."""
    project = ResearchWorkspaceService.create_project(
        db_session,
        target_id=workspace_test_target.id,
        title="Spring 2026 In-Depth API Assessment",
        objective="Map OAuth 2.0 flows, test IDOR boundaries, audit RBAC controls.",
        description="Target uses custom token exchange mechanism.",
    )

    assert project.id is not None
    assert project.status == "ACTIVE"

    # Verify 14 standard checklist items were created
    items = db_session.query(ResearchChecklistItem).filter(ResearchChecklistItem.project_id == project.id).all()
    assert len(items) == 14

    categories = {item.category for item in items}
    assert "RECON" in categories
    assert "AUTH" in categories
    assert "INJECTION" in categories
    assert "BUSINESS_LOGIC" in categories
    assert "API" in categories
    assert "CONFIG" in categories

    # Complete an item and verify progress tracking
    first_item = items[0]
    updated_item = ResearchWorkspaceService.toggle_checklist_item(
        db_session,
        first_item.id,
        completed=True,
        notes="Scope recon verified via DNS and TLS certificates.",
    )
    assert updated_item.is_completed is True
    assert updated_item.completed_at is not None


def test_researcher_time_logging(db_session: Session, workspace_test_target: Target):
    """Verifies accurate time tracking for research tasks without artificial estimates."""
    project = ResearchWorkspaceService.create_project(
        db_session,
        target_id=workspace_test_target.id,
        title="Time Tracking Audit",
        objective="Validate authorization logic.",
    )

    time_log = ResearchWorkspaceService.log_time(
        db_session,
        project_id=project.id,
        task_description="Fuzzing IDOR endpoint with secondary researcher session.",
        duration_minutes=95,
        operator_name="Lead Researcher",
    )

    assert time_log.id is not None
    assert time_log.duration_minutes == 95

    # Check project total minutes accumulated
    db_session.refresh(project)
    assert project.total_time_spent_minutes == 95


# =============================================================================
# 4. Preliminary Finding Hypothesis Incubator & Promotion
# =============================================================================

def test_hypothesis_incubation_and_promotion(db_session: Session, workspace_test_target: Target):
    """Verifies hypothesis workflow: UNTESTED -> TESTING -> VALIDATED -> Confirmed Finding."""
    project = ResearchWorkspaceService.create_project(
        db_session,
        target_id=workspace_test_target.id,
        title="Hypothesis Incubator Project",
        objective="Audit authorization headers.",
    )

    # 1. Create hypothesis
    hyp = ResearchWorkspaceService.create_hypothesis(
        db_session,
        project_id=project.id,
        title="Potential IDOR on /api/v1/user/documents/{doc_id}",
        initial_observation="Endpoint responds with document JSON without tenant boundary check.",
        category="SECURITY",
        test_steps="Replace authorization token with secondary account while preserving doc_id.",
        confidence_score=0.75,
    )
    assert hyp.verification_status == "UNTESTED"

    # 2. Transition through testing to validated
    hyp = ResearchWorkspaceService.update_hypothesis_status(
        db_session, hyp.id, status="TESTING", notes="Prepared two test accounts."
    )
    assert hyp.verification_status == "TESTING"

    hyp = ResearchWorkspaceService.update_hypothesis_status(
        db_session, hyp.id, status="VALIDATED", notes="Secondary account successfully retrieved primary tenant record."
    )
    assert hyp.verification_status == "VALIDATED"

    # 3. Promote to confirmed finding
    finding = ResearchWorkspaceService.promote_hypothesis_to_finding(
        db_session,
        hypothesis_id=hyp.id,
        affected_url="https://sec-test.example.com/api/v1/user/documents/1042",
        severity=FindingSeverity.HIGH.value,
        cwe_id="CWE-639",
        cwe_name="Authorization Bypass Through User-Controlled Key",
    )

    assert finding.id is not None
    assert finding.target_id == workspace_test_target.id
    assert finding.severity == FindingSeverity.HIGH.value
    assert finding.cwe_id == "CWE-639"
    assert finding.finding_classification == "CONFIRMED_VULNERABILITY"

    # Hypothesis status is now linked
    db_session.refresh(hyp)
    assert hyp.verification_status == "VALIDATED"
    assert hyp.associated_finding_id == finding.id


# =============================================================================
# 5. Advanced Finding Intelligence: CVSS v4.0 & CWE Taxonomy
# =============================================================================

def test_cvss_v4_calculator_and_vector():
    """Verifies FIRST CVSS v4.0 base score calculation and vector generation."""
    # Critical Network RCE
    crit_result = FindingIntelligenceService.calculate_cvss4_base_score(
        av="N", ac="L", at="N", pr="N", ui="N",
        vc="H", vi="H", va="H", sc="H", si="H", sa="H"
    )
    assert crit_result["score"] >= 9.0
    assert crit_result["severity"] == "CRITICAL"
    assert crit_result["vector_string"] == "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"

    # Medium Stored XSS
    med_result = FindingIntelligenceService.calculate_cvss4_base_score(
        av="N", ac="L", at="N", pr="N", ui="N",
        vc="H", vi="L", va="N", sc="N", si="L", sa="N"
    )
    assert 4.0 <= med_result["score"] <= 6.9
    assert med_result["severity"] == "MEDIUM"


def test_cwe_mapping_and_evidence_completeness(db_session: Session, workspace_test_target: Target):
    """Verifies CWE taxonomy lookup and evidence completeness scoring."""
    # CWE Resolution
    cwe_id_xss, cwe_name_xss = FindingIntelligenceService.resolve_cwe(
        title="Reflected XSS Vulnerability", category="SECURITY", description="Cross-site scripting on search."
    )
    assert cwe_id_xss == "CWE-79"
    assert "Cross-site Scripting" in cwe_name_xss

    cwe_id_sqli, cwe_name_sqli = FindingIntelligenceService.resolve_cwe(
        title="SQL Injection in Order Parameter", category="SECURITY", description="sqli error in database query"
    )
    assert cwe_id_sqli == "CWE-89"
    assert "SQL Injection" in cwe_name_sqli

    # Create finding with steps and remediation
    finding = Finding(
        target_id=workspace_test_target.id,
        audit_type=AuditType.SECURITY.value,
        category="SECURITY",
        title="Reflected XSS in Search Query Parameter",
        description="Query parameter 'q' is reflected in response without output encoding.",
        severity=FindingSeverity.MEDIUM.value,
        affected_url="https://sec-test.example.com/search?q=test",
        remediation_guidance="Apply HTML entity encoding using standard template engine autoescape.",
        reproduction_steps="1. Navigate to /search?q=%3Cscript%3Ealert(1)%3C/script%3E\n2. Observe unsanitized script block rendered in DOM",
        impact_analysis="Allows attackers to execute arbitrary JavaScript in the victim's browser session, accessing session cookies.",
        cvss4_score=5.3,
        cvss4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
        cwe_id="CWE-79",
        cwe_name="Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    )
    db_session.add(finding)
    db_session.commit()
    db_session.refresh(finding)

    # Attach evidence
    ev = FindingEvidence(
        finding_id=finding.id,
        target_id=workspace_test_target.id,
        evidence_type="DOM_SNAPSHOT",
        payload_data="<script>alert(1)</script>",
        caption="DOM proof of unsanitized reflection",
    )
    db_session.add(ev)
    db_session.commit()
    db_session.refresh(finding)

    # Score evidence completeness
    eval_result = FindingIntelligenceService.evaluate_evidence_completeness(finding)
    comp_score = eval_result["evidence_completeness_score"]
    assert 0.0 <= comp_score <= 1.0
    # Has affected_url, title/desc, reproduction_steps, remediation -> >= 0.70
    assert comp_score >= 0.70


# =============================================================================
# 6. Submission Assistant & Platform Templates
# =============================================================================

def test_submission_assistant_report_packaging(db_session: Session, workspace_test_target: Target):
    """Verifies Report Quality Score, secret redaction, and multi-platform packaging."""
    finding = Finding(
        target_id=workspace_test_target.id,
        audit_type=AuditType.SECURITY.value,
        category="SECURITY",
        title="Sensitive API Key Disclosed in Client Script",
        description="AWS access key AKIAIOSFODNN7EXAMPLE discovered inside bundled assets on login page.",
        severity=FindingSeverity.HIGH.value,
        affected_url="https://sec-test.example.com/assets/bundle.js",
        remediation_guidance="Revoke exposed key in AWS IAM and move API calls server-side.",
        reproduction_steps="1. Inspect /bundle.js.\n2. Search for AKIAIOSFODNN7EXAMPLE.\n3. Verify authenticated access via STS.",
        impact_analysis="Potential unauthorized read/write access to AWS S3 storage buckets containing customer invoices.",
        cvss4_score=7.5,
        cvss4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        cwe_id="CWE-798",
        cwe_name="Use of Hard-coded Credentials",
    )
    db_session.add(finding)
    db_session.commit()
    db_session.refresh(finding)

    # 1. Quality scoring
    quality = SubmissionAssistantService.calculate_report_quality_score(
        title=finding.title,
        description=finding.description,
        reproduction_steps=finding.reproduction_steps,
        impact_analysis=finding.impact_analysis,
        remediation_guidance=finding.remediation_guidance,
        cwe_id=finding.cwe_id,
        cvss4_score=finding.cvss4_score,
        evidence_count=1,
    )
    assert quality["quality_score"] >= 80.0
    assert quality["is_ready_for_submission"] is True

    # 2. Package preparation for HackerOne
    package = SubmissionAssistantService.prepare_submission_package(
        db_session,
        finding_id=finding.id,
        platform_type="HACKERONE",
    )

    assert package["permitted"] is True
    assert package["platform_type"] == "HACKERONE"
    # Secret redaction check
    assert "AKIAIOSFODNN7EXAMPLE" not in package["formatted_report_content"]
    assert "[REDACTED_API_KEY]" in package["formatted_report_content"]
    assert package["mailto_url"].startswith("mailto:")


def test_submission_active_duplicate_guard(db_session: Session, workspace_test_target: Target):
    """Verifies that duplicate active submissions for the same finding are blocked."""
    finding = Finding(
        target_id=workspace_test_target.id,
        audit_type=AuditType.SECURITY.value,
        category="SECURITY",
        title="Duplicate Submission Guard Test Finding",
        description="Testing duplicate submission guard with manual records.",
        severity=FindingSeverity.LOW.value,
        affected_url="https://sec-test.example.com/test",
    )
    db_session.add(finding)
    db_session.commit()
    db_session.refresh(finding)

    # First manual submission record
    sub1 = SubmissionAssistantService.record_manual_submission(
        db_session,
        finding_id=finding.id,
        destination="security@sec-test.example.com",
        submission_method="PORTAL",
        official_submission_id="H1-12345",
        confirmation_receipt="Submission confirmed by security portal.",
        operator_name="Lead Security Researcher",
    )
    assert sub1.id is not None
    assert sub1.status == SubmissionStatus.SUBMITTED.value

    # Attempting second active submission should raise ValueError
    with pytest.raises(ValueError, match="already has an active external submission"):
        SubmissionAssistantService.record_manual_submission(
            db_session,
            finding_id=finding.id,
            destination="security@sec-test.example.com",
            submission_method="EMAIL",
            operator_name="Lead Security Researcher",
        )


# =============================================================================
# 7. Follow-up & Communication Management
# =============================================================================

def test_communication_management_and_cooldown(db_session: Session, workspace_test_target: Target):
    """Verifies 7-day anti-spam cooldown and courteous follow-up draft generation."""
    finding = Finding(
        target_id=workspace_test_target.id,
        audit_type=AuditType.SECURITY.value,
        category="SECURITY",
        title="Follow-up Test Finding",
        description="Checking follow-up cooldown rules.",
        severity=FindingSeverity.MEDIUM.value,
        affected_url="https://sec-test.example.com/auth",
    )
    db_session.add(finding)
    db_session.commit()
    db_session.refresh(finding)

    # 1. Submission delivered 3 days ago (within 7-day cooldown -> ineligible)
    sub = Submission(
        target_id=workspace_test_target.id,
        finding_id=finding.id,
        destination="security@sec-test.example.com",
        submission_method="EMAIL",
        status=SubmissionStatus.SUBMITTED.value,
        submitted_at=datetime.now(timezone.utc) - timedelta(days=3),
        outreach_guard_passed=True,
    )
    db_session.add(sub)
    db_session.commit()
    db_session.refresh(sub)

    eligibility = CommunicationManagementService.evaluate_follow_up_eligibility(db_session, sub.id)
    assert eligibility["eligible"] is False
    assert "cooldown" in eligibility["reason"].lower()

    # 2. Submission delivered 15 days ago (past 7-day cooldown & >= 14 days without acknowledgement -> eligible)
    sub.submitted_at = datetime.now(timezone.utc) - timedelta(days=15)
    db_session.commit()

    eligibility_past = CommunicationManagementService.evaluate_follow_up_eligibility(db_session, sub.id)
    assert eligibility_past["eligible"] is True
    assert eligibility_past["recommended_template"] == "ACKNOWLEDGEMENT_INQUIRY"

    # 3. Generate follow-up draft
    draft = CommunicationManagementService.generate_follow_up_draft(db_session, sub.id)
    assert draft["success"] is True
    assert "Follow-Up" in draft["subject"]
    assert "security@sec-test.example.com" in draft["destination"]
    assert "Lead Security Researcher" in draft["body"]


# =============================================================================
# 8. Revenue & Financial Analytics Invariants
# =============================================================================

def test_revenue_analytics_invariants(canonical_session: Session):
    """Verifies strict separation of potential vs confirmed rewards ($0.00 / ₹0.00 baseline)."""
    analytics = AnalyticsService.compute_phase_ad_revenue_analytics(canonical_session)

    ledgers = analytics["currency_ledgers"]
    financial_invariants = analytics["financial_invariants"]

    # Financial integrity invariants
    assert financial_invariants["potential_represented_as_income"] is False
    assert financial_invariants["confirmed_revenue_authentic_usd"] == 0.00
    assert financial_invariants["confirmed_revenue_authentic_inr"] == 0.00

    # Ledgers must show 0.00 confirmed and received
    assert ledgers["USD"]["confirmed_rewards"] == 0.00
    assert ledgers["USD"]["received_rewards"] == 0.00
    assert ledgers["INR"]["confirmed_rewards"] == 0.00
    assert ledgers["INR"]["received_rewards"] == 0.00

    # Non-monetary recognitions must be integers >= 0
    non_monetary = analytics["non_monetary_recognition"]
    assert non_monetary["hall_of_fame_count"] >= 0
    assert non_monetary["swag_packages_count"] >= 0
    assert non_monetary["certificates_count"] >= 0
    assert non_monetary["cve_attributions_count"] >= 0


# =============================================================================
# 9. Canonical Database Integrity & Lab Isolation
# =============================================================================

def test_canonical_database_integrity_and_counts(canonical_session: Session):
    """Verifies that the canonical database has preserved targets, findings, and defects without corruption."""
    db_path = Path("data/proofhuntx.db")
    assert db_path.exists()

    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()

    cursor.execute("PRAGMA integrity_check")
    integrity = cursor.fetchall()
    assert integrity == [("ok",)], f"Database integrity check failed: {integrity}"

    cursor.execute("PRAGMA foreign_key_check")
    fk_violations = cursor.fetchall()
    assert len(fk_violations) == 0, f"Foreign key violations found: {fk_violations}"

    # Verify baseline counts
    target_count = canonical_session.query(Target).count()
    finding_count = canonical_session.query(Finding).count()
    evidence_count = canonical_session.query(FindingEvidence).count()
    dossier_count = canonical_session.query(ProgramAuthorizationDossier).count()
    engagement_count = canonical_session.query(ExternalEngagement).count()

    assert target_count >= 96, f"Target count dropped below baseline: {target_count}"
    assert finding_count >= 1009, f"Finding count dropped below baseline: {finding_count}"
    assert evidence_count >= 444, f"Evidence count dropped below baseline: {evidence_count}"
    assert dossier_count >= 20, f"Dossier count dropped below baseline: {dossier_count}"
    assert engagement_count >= 3, f"Engagement count dropped below baseline: {engagement_count}"

    conn.close()
