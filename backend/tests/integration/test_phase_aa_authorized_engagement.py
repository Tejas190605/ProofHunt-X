"""
Integration tests for ProofHunt X — Phase AA: Authorized Research Activation & Outcomes.
Covers:
- 10-point activation checklist evaluation and validation
- Strict promotion to ACTIVE_TESTING_PERMITTED
- Boundary-enforced ExternalEngagement recording
- Commercial Quality Proposal generation (Category B isolation)
- Submission manual tracking, response stage logging, and ethical reward accounting
"""
import pytest
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy.orm import Session

from app.models.governance import ProgramAuthorizationDossier, ExternalEngagement, BackupAuditRecord
from app.models.submission import Submission, SubmissionResponse, RewardRecognition
from app.models.target import Target
from app.models.finding import Finding
from app.models.enums import (
    ProgramAuthorizationStatus,
    ResponseStage,
    RewardType,
    PaymentStatus,
    SubmissionStatus,
    AuditType,
)
from app.services.program_authorization_service import ProgramAuthorizationService
from app.services.external_engagement_service import ExternalEngagementService
from app.services.submission_service import SubmissionService
from app.services.commercial_proposal_service import CommercialProposalService


@pytest.fixture
def test_dossier(db_session: Session):
    dossier = ProgramAuthorizationDossier(
        organization_name="Test Organization Security",
        official_domain="testorg.example.com",
        program_name="TestOrg Bug Bounty",
        platform="Self-Hosted VDP",
        program_type="COORDINATED_DISCLOSURE",
        program_url="https://testorg.example.com/bounty",
        policy_url="https://testorg.example.com/security",
        security_txt_url="https://testorg.example.com/.well-known/security.txt",
        reporting_channel="security@testorg.example.com",
        in_scope_assets="testorg.example.com, api.testorg.example.com",
        out_of_scope_assets="thirdparty.example.com",
        permitted_testing_methods="Non-destructive HTTP requests",
        prohibited_activities="Denial of service, data destruction",
        rate_limit_spec="<= 1 req/sec",
        data_handling_restrictions="Zero customer data modification",
        safe_harbor_conditions="Good-faith research protected",
        safe_harbor_verified=True,
        reward_eligibility=True,
        reward_range_summary="Hall of Fame & Swag",
        authorization_status=ProgramAuthorizationStatus.PASSIVE_ONLY.value,
        human_operator_approved=False,
        is_controlled_lab=False,
    )
    db_session.add(dossier)
    db_session.commit()
    db_session.refresh(dossier)
    return dossier


@pytest.fixture
def test_target(db_session: Session):
    t = Target(
        name="Test Quality Site",
        domain="quality.example.com",
        url="https://quality.example.com",
        status="ACTIVE",
    )
    db_session.add(t)
    db_session.commit()
    db_session.refresh(t)

    # Add a Category B quality finding
    f = Finding(
        target_id=t.id,
        audit_type=AuditType.ACCESSIBILITY.value,
        category="WCAG-1.4.3",
        title="Color Contrast Insufficient on Navigation Links",
        description="Text elements have contrast ratio below 4.5:1",
        affected_url="https://quality.example.com/nav",
        severity="MEDIUM",
        status="CONFIRMED",
    )
    db_session.add(f)
    db_session.commit()
    return t


def test_activation_checklist_retrieval(db_session: Session, test_dossier):
    checklist_info = ProgramAuthorizationService.get_activation_checklist(db_session, test_dossier.id)
    assert checklist_info["dossier_id"] == test_dossier.id
    assert checklist_info["official_domain"] == "testorg.example.com"
    assert len(checklist_info["activation_criteria"]) == 10
    keys = [c["key"] for c in checklist_info["activation_criteria"]]
    assert "policy_url_verified" in keys
    assert "exact_asset_confirmed" in keys
    assert "operator_signature_confirmed" in keys


def test_activation_checklist_rejection_on_missing_criteria(db_session: Session, test_dossier):
    incomplete_checklist = {
        "policy_url_verified": True,
        "exact_asset_confirmed": True,
        # missing remaining 8 criteria
    }
    with pytest.raises(ValueError, match="Activation rejected: missing confirmation"):
        ProgramAuthorizationService.submit_activation_checklist(
            db=db_session,
            dossier_id=test_dossier.id,
            operator_name="Auditor Alpha",
            target_asset="testorg.example.com",
            checklist_data=incomplete_checklist,
        )


def test_activation_success_and_status_promotion(db_session: Session, test_dossier):
    complete_checklist = {
        "policy_url_verified": True,
        "exact_asset_confirmed": True,
        "permitted_methods_confirmed": True,
        "scope_exclusions_acknowledged": True,
        "rate_limits_acknowledged": True,
        "data_handling_acknowledged": True,
        "program_rules_acknowledged": True,
        "researcher_eligibility_confirmed": True,
        "safe_harbor_reviewed": True,
        "operator_signature_confirmed": True,
    }
    res = ProgramAuthorizationService.submit_activation_checklist(
        db=db_session,
        dossier_id=test_dossier.id,
        operator_name="Auditor Alpha",
        target_asset="testorg.example.com",
        checklist_data=complete_checklist,
        notes="All 10 gates satisfied and verified",
    )
    assert res["effective_status"] == ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value
    assert res["active_testing_permitted"] is True

    # Verify database persistence
    db_session.refresh(test_dossier)
    assert test_dossier.authorization_status == ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value
    assert test_dossier.activated_asset == "testorg.example.com"
    assert test_dossier.human_approved_by == "Auditor Alpha"
    assert test_dossier.activation_confirmed_at is not None


def test_record_authorized_engagement_metadata(db_session: Session, test_dossier):
    # Ensure dossier is activated
    test_dossier.authorization_status = ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value
    test_dossier.human_operator_approved = True
    test_dossier.human_approved_by = "Auditor Alpha"
    test_dossier.activated_asset = "testorg.example.com"
    db_session.commit()

    checks = ["TLS_CONFIGURATION", "SECURITY_TXT_DISCOVERY", "SENSITIVE_PATH_CHECK"]
    eng = ExternalEngagementService.record_engagement(
        db=db_session,
        dossier_id=test_dossier.id,
        engagement_mode="ACTIVE_AUTHORIZED",
        pilot_outcome="AUTHORIZED_ASSESSMENT_COMPLETED_NO_REPORTABLE_VULN",
        assets_inspected_count=1,
        raw_observations_count=3,
        verified_findings_count=0,
        reportable_vulnerabilities_count=0,
        operator_actor="Auditor Alpha",
        summary="Authorized assessment completed with polite pacing.",
        authorized_asset="testorg.example.com",
        checks_performed=checks,
        rate_limit_observed="<= 1 req/sec",
        closure_reason="COMPLETED_WITHIN_PERMITTED_SCOPE",
    )

    assert eng.engagement_code.startswith("ENG-")
    assert eng.authorized_asset == "testorg.example.com"
    assert eng.rate_limit_observed == "<= 1 req/sec"
    assert eng.closure_reason == "COMPLETED_WITHIN_PERMITTED_SCOPE"
    assert "TLS_CONFIGURATION" in eng.checks_performed_json


def test_commercial_quality_proposal_service(db_session: Session, test_target):
    proposal = CommercialProposalService.generate_proposal(
        db=db_session,
        target_id=test_target.id,
        currency="INR",
        custom_hourly_rate=4000.0,
    )
    assert proposal["target_id"] == test_target.id
    assert proposal["currency"] == "INR"
    assert proposal["total_estimated_hours"] > 0
    assert proposal["total_proposed_cost"] > 0
    assert len(proposal["services"]) > 0

    md = CommercialProposalService.render_markdown(proposal)
    assert "# Website Quality & User Experience Enhancement Proposal" in md
    assert "WCAG 2.2" in md
    assert "Zero penetration testing" in md or "Penetration testing is excluded" in md


def test_submission_phase_aa_lifecycle_and_accounting(db_session: Session, test_target):
    # 1. Create a submission
    sub = Submission(
        target_id=test_target.id,
        reference_code="SEC-TEST-001",
        destination="security@testorg.example.com",
        proposal_type="SECURITY_DISCLOSURE",
        status=SubmissionStatus.DRAFT.value,
    )
    db_session.add(sub)
    db_session.commit()
    db_session.refresh(sub)

    # 2. Record manual submission
    updated_sub = SubmissionService.record_manual_submission(
        db=db_session,
        submission_id=sub.id,
        operator_name="Lead Security Auditor",
        official_submission_id="TICKET-2026-9988",
        submission_url="https://testorg.example.com/vdp/submit",
        confirmation_receipt="Receipt #9988 acknowledged by portal",
        report_version="1.0",
        notes="Manual delivery via web intake form.",
    )
    assert updated_sub.status == SubmissionStatus.SUBMITTED.value
    assert updated_sub.official_submission_id == "TICKET-2026-9988"
    assert updated_sub.confirmation_receipt == "Receipt #9988 acknowledged by portal"

    # 3. Record vendor response with response stage
    resp = SubmissionService.record_vendor_response(
        db=db_session,
        submission_id=sub.id,
        responder_name="Triage Engineer Jane",
        message="Vulnerability report received and assigned to security team.",
        response_stage=ResponseStage.TRIAGE_RESPONSE.value,
        status_update=SubmissionStatus.ACKNOWLEDGED.value,
    )
    assert resp.responder_name == "Triage Engineer Jane"
    assert resp.response_stage == ResponseStage.TRIAGE_RESPONSE.value
    assert sub.is_acknowledged is True

    # 4. Record reward recognition (strict accounting check)
    rew = SubmissionService.record_reward_recognition(
        db=db_session,
        submission_id=sub.id,
        reward_type=RewardType.HALL_OF_FAME,
        monetary_amount=0.0,
        currency="USD",
        hall_of_fame_url="https://testorg.example.com/hall-of-fame",
        recognition_details="Listed on Q4 2026 Security Hall of Fame",
        cve_id="CVE-2026-0001",
        advisory_url="https://testorg.example.com/advisories/2026-0001",
        reward_stage="CONFIRMED",
    )
    assert rew.cve_id == "CVE-2026-0001"
    assert rew.hall_of_fame_url == "https://testorg.example.com/hall-of-fame"

    # Check metrics
    metrics = SubmissionService.calculate_metrics(db_session)
    assert metrics.acknowledged_reports >= 1
    assert metrics.recognition_received >= 1

