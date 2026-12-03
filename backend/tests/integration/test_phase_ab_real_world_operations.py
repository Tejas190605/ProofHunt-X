"""
ProofHunt X — Phase AB Integration Tests: Real-World Operations & Verified Lifecycle.

Verifies:
1. Authorization expiry.
2. Policy changes detection and fail-closed status downgrade.
3. Scope enforcement and unauthorized active engagement rejection.
4. Genuine finding validation (missing headers downgraded to INFORMATIONAL_OBSERVATION).
5. Mandatory manual review stage for high-impact or uncertain findings.
6. Evidence dossier ZIP packaging with original/derived separation and SHA-256 manifest.
7. Disclosure report generation across 5 platform formats.
8. Submission manual approval and duplicate submission prevention.
9. 13-stage organization response lifecycle event logging.
10. Remediation verification with before/after comparison and human sign-off.
11. Reward accounting with mandatory documentary proof for CONFIRMED/RECEIVED.
12. Strict Category A (security) vs Category B (quality) commercial proposal separation.
13. SQLite backup creation, SHA-256 verification, and restore integrity.
"""
import json
import pytest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from sqlalchemy.orm import Session

from app.models.governance import (
    ProgramAuthorizationDossier,
    ExternalEngagement,
    BackupAuditRecord,
    AuthorizationApprovalLog,
)
from app.models.submission import Submission, SubmissionResponse, RewardRecognition
from app.models.target import Target
from app.models.finding import Finding, FindingEvidence
from app.models.remediation import RemediationRetestRecord
from app.models.enums import (
    TargetStatus,
    ProgramAuthorizationStatus,
    AuthorizationType,
    FindingClassification,
    ManualReviewStatus,
    RetestOutcome,
    OrganizationResponseEvent,
    SubmissionStatus,
    RewardType,
    PaymentStatus,
    AuditType,
    FindingSeverity,
    ReportTemplate,
    ReportFormat,
)
from app.services.program_authorization_service import ProgramAuthorizationService
from app.services.external_engagement_service import ExternalEngagementService
from app.services.finding_verification_service import FindingVerificationService
from app.services.evidence_vault import EvidenceVaultService
from app.services.submission_service import SubmissionService
from app.services.remediation_verification_service import RemediationVerificationService
from app.services.commercial_proposal_service import CommercialProposalService
from app.services.report_generator import ReportGeneratorService


@pytest.fixture
def auth_dossier(db_session: Session):
    now = datetime.now(timezone.utc)
    target = Target(
        name="SecureCorp Inc",
        domain="securecorp.example.com",
        url="https://securecorp.example.com",
        status=TargetStatus.ACTIVE.value,
    )
    db_session.add(target)
    db_session.flush()

    dossier = ProgramAuthorizationDossier(
        target_id=target.id,
        organization_name="SecureCorp Inc",
        official_domain="securecorp.example.com",
        program_name="SecureCorp VDP",
        platform="Direct VDP",
        program_type="VDP",
        authorization_type=AuthorizationType.PUBLIC_VDP.value,
        program_url="https://securecorp.example.com/vdp",
        policy_url="https://securecorp.example.com/security-policy",
        policy_sha256="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        in_scope_assets="securecorp.example.com, *.securecorp.example.com",
        out_of_scope_assets="internal.securecorp.example.com",
        permitted_testing_methods="Non-destructive HTTP requests, security header inspection",
        prohibited_activities="Denial of service, data exfiltration, social engineering",
        rate_limit_spec="<= 1 req/sec",
        data_handling_restrictions="No modification or access to customer data",
        reporting_channel="security@securecorp.example.com",
        safe_harbor_conditions="Good-faith research within scope will not be subjected to legal action",
        safe_harbor_verified=True,
        reward_eligibility="Hall of Fame & Swag",
        reward_range_summary="Recognition Only",
        authorization_status=ProgramAuthorizationStatus.SCOPE_CONFIRMED.value,
        human_operator_approved=False,
        is_controlled_lab=False,
        policy_valid_until=now + timedelta(days=90),
    )
    db_session.add(dossier)
    db_session.commit()
    db_session.refresh(dossier)
    return dossier


@pytest.fixture
def target_and_finding(db_session: Session):
    target = Target(
        name="SecureCorp Main",
        domain="securecorp-main.example.com",
        url="https://securecorp-main.example.com",
        status=TargetStatus.ACTIVE.value,
    )
    db_session.add(target)
    db_session.flush()

    finding = Finding(
        target_id=target.id,
        audit_type=AuditType.SECURITY.value,
        category="Information Disclosure",
        title="Server Version Banner Exposure",
        description="Target leaks detailed server version via HTTP Server header: nginx/1.18.0",
        severity=FindingSeverity.HIGH.value,  # Intentionally set HIGH to test downgrade gate
        status="DRAFT",
        affected_url="https://securecorp.example.com/",
        impact_analysis="Information disclosure allows an attacker to tailor version-specific exploits.",
        remediation_guidance="Configure server_tokens off in nginx.",
        confidence_score=0.85,
    )
    db_session.add(finding)
    db_session.flush()

    ev = EvidenceVaultService.store_metadata(
        db=db_session,
        target_id=target.id,
        finding_id=finding.id,
        evidence_type="HTTP_RESPONSE",
        metadata_dict={"status_code": 200, "headers": {"Server": "nginx/1.18.0"}, "body": "<html>SecureCorp</html>"},
        caption="HTTP Response with Server banner",
    )
    db_session.commit()
    db_session.refresh(finding)
    return target, finding, ev


def test_authorization_expiry(db_session: Session, auth_dossier: ProgramAuthorizationDossier):
    """Verifies that expired authorizations fail closed and are blocked from active testing."""
    # Set expiration in the past
    auth_dossier.policy_valid_until = datetime.now(timezone.utc) - timedelta(days=2)
    db_session.commit()

    eval_res = ProgramAuthorizationService.evaluate_dossier(auth_dossier)
    assert eval_res["is_expired"] is True
    assert eval_res["effective_status"] == ProgramAuthorizationStatus.AUTHORIZATION_EXPIRED.value
    assert eval_res["active_testing_permitted"] is False

    eligibility = ProgramAuthorizationService.verify_engagement_eligibility(
        db=db_session,
        dossier_id=auth_dossier.id,
        target_asset="securecorp.example.com",
        requested_mode="ACTIVE_AUTHORIZED",
    )
    assert eligibility["permitted"] is False
    assert "expired" in eligibility["reason"].lower()


def test_policy_changes_detection_and_downgrade(db_session: Session, auth_dossier: ProgramAuthorizationDossier):
    """Verifies that policy text changes trigger SHA-256 mismatch and fail closed."""
    # First promote dossier to ACTIVE_TESTING_PERMITTED with human signature
    auth_dossier.authorization_status = ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value
    auth_dossier.human_operator_approved = True
    auth_dossier.human_approved_by = "Lead Auditor"
    db_session.commit()

    # Revalidate policy with modified policy text
    new_policy_text = "New terms: Testing is strictly prohibited without explicit contract."
    res = ProgramAuthorizationService.revalidate_program_policy(
        db=db_session,
        dossier_id=auth_dossier.id,
        operator_actor="lead_auditor",
        policy_text=new_policy_text,
    )

    assert res["policy_change_detected"] is True
    assert res["hash_matches"] is False
    assert res["new_status"] == ProgramAuthorizationStatus.SCOPE_CONFIRMED.value
    assert res["active_testing_permitted"] is False

    # Check that immutable audit log was recorded
    log = db_session.query(AuthorizationApprovalLog).filter(
        AuthorizationApprovalLog.action == "POLICY_CHANGE_DETECTED"
    ).first()
    assert log is not None
    assert log.actor == "lead_auditor"


def test_scope_enforcement_and_unauthorized_rejection(db_session: Session, auth_dossier: ProgramAuthorizationDossier):
    """Verifies that active testing against out-of-scope assets is rejected."""
    auth_dossier.authorization_status = ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value
    auth_dossier.human_operator_approved = True
    auth_dossier.human_approved_by = "Lead Auditor"
    db_session.commit()

    # In-scope asset check
    in_scope_check = ProgramAuthorizationService.verify_engagement_eligibility(
        db=db_session,
        dossier_id=auth_dossier.id,
        target_asset="securecorp.example.com",
        requested_mode="ACTIVE_AUTHORIZED",
    )
    assert in_scope_check["permitted"] is True

    # Out-of-scope asset check
    out_of_scope_check = ProgramAuthorizationService.verify_engagement_eligibility(
        db=db_session,
        dossier_id=auth_dossier.id,
        target_asset="unrelated-vendor.com",
        requested_mode="ACTIVE_AUTHORIZED",
    )
    assert out_of_scope_check["permitted"] is False
    assert "not listed" in out_of_scope_check["reason"].lower()


def test_finding_validation_missing_headers_and_gates(db_session: Session, target_and_finding):
    """Verifies that missing headers/version banners are strictly classified as INFORMATIONAL_OBSERVATION and downgraded."""
    target, finding, ev = target_and_finding
    assert finding.severity == FindingSeverity.HIGH.value

    # Run classification and gate enforcement
    classified = FindingVerificationService.classify_finding_and_enforce_gates(
        db=db_session,
        finding=finding,
    )

    # Must be downgraded from HIGH to LOW because it's a version banner disclosure without exploit
    assert classified.severity == FindingSeverity.LOW.value
    assert classified.finding_classification == FindingClassification.INFORMATIONAL_OBSERVATION.value
    assert classified.disclosure_eligible is False
    assert "Downgraded to LOW" in (classified.severity_justification or "")


def test_manual_review_gate_for_high_impact_findings(db_session: Session, target_and_finding):
    """Verifies mandatory manual review stage for high-impact or uncertain findings."""
    target, finding, ev = target_and_finding

    # Set up a high-severity authentic vulnerability
    finding.title = "Reflected Cross-Site Scripting in Search Query"
    finding.category = "Cross-Site Scripting (XSS)"
    finding.severity = FindingSeverity.HIGH.value
    finding.confidence_score = 0.80  # Uncertain confidence triggers review
    finding.impact_analysis = "Demonstrated exploit: arbitrary JavaScript execution in victim session."
    db_session.commit()

    FindingVerificationService.classify_finding_and_enforce_gates(db=db_session, finding=finding)
    assert finding.manual_review_status == ManualReviewStatus.PENDING_MANUAL_REVIEW.value

    # Perform manual review sign-off
    reviewed = FindingVerificationService.review_finding_manual_gate(
        db=db_session,
        finding_id=finding.id,
        decision=ManualReviewStatus.MANUAL_REVIEW_APPROVED.value,
        operator_name="Senior PenTester",
        rationale="Verified reflected XSS payload reproduces in headless browser session.",
    )
    assert reviewed.manual_review_status == ManualReviewStatus.MANUAL_REVIEW_APPROVED.value
    assert reviewed.manual_review_by == "Senior PenTester"
    assert reviewed.disclosure_eligible is True


def test_evidence_dossier_packaging_and_verification(db_session: Session, target_and_finding, tmp_path: Path):
    """Verifies that evidence ZIP dossiers separate original/derived and generate verified checksums."""
    target, finding, ev = target_and_finding
    out_zip = tmp_path / "test_dossier.zip"

    dossier = EvidenceVaultService.generate_dossier_package(
        db=db_session,
        finding_id=finding.id,
        operator_actor="Lead Auditor",
        output_zip_path=str(out_zip),
    )

    assert Path(dossier["dossier_path"]).exists()
    assert dossier["integrity_verified"] is True
    assert dossier["original_items_count"] >= 1
    assert dossier["derived_items_count"] >= 1

    # Verify archive integrity
    verify_res = EvidenceVaultService.verify_export_archive(out_zip)
    assert verify_res["all_checksums_matched"] is True


def test_disclosure_report_generation_formats(db_session: Session, target_and_finding):
    """Verifies that ReportGeneratorService produces professional reports for all 5 disclosure platforms."""
    target, finding, ev = target_and_finding

    templates_to_test = [
        ReportTemplate.STANDARD_DISCLOSURE.value,
        ReportTemplate.HACKERONE_DISCLOSURE.value,
        ReportTemplate.BUGCROWD_DISCLOSURE.value,
        ReportTemplate.DIRECT_VDP_EMAIL.value,
        ReportTemplate.CERT_IN_REPORT.value,
    ]

    for tmpl in templates_to_test:
        report = ReportGeneratorService.generate_report(
            db=db_session,
            target_id=target.id,
            finding_id=finding.id,
            template=tmpl,
            format_type=ReportFormat.MARKDOWN.value,
            author_name="Security Research Lead",
        )
        assert report is not None
        assert report.id is not None
        assert report.template_type == tmpl
        assert Path(report.file_path).exists()
        content = Path(report.file_path).read_text(encoding="utf-8")
        assert len(content) > 100
        assert target.domain in content


def test_submission_duplicate_prevention_and_manual_guard(db_session: Session, target_and_finding):
    """Verifies duplicate submission detection and manual approval enforcement."""
    target, finding, ev = target_and_finding

    # 1. Check duplicate on clean state
    check1 = SubmissionService.prevent_duplicate_submission(db=db_session, target_id=target.id, finding_id=finding.id)
    assert check1["is_duplicate"] is False

    # 2. Record manual submission
    sub = Submission(
        target_id=target.id,
        finding_id=finding.id,
        destination="security@securecorp.example.com",
        submission_method="EMAIL",
        status=SubmissionStatus.SUBMITTED.value,
        manual_approval_by="Lead Operator",
        manual_approval_at=datetime.now(timezone.utc),
        outreach_guard_passed=True,
    )
    db_session.add(sub)
    db_session.commit()

    # 3. Check duplicate again -> must detect active submission
    check2 = SubmissionService.prevent_duplicate_submission(db=db_session, target_id=target.id, finding_id=finding.id)
    assert check2["is_duplicate"] is True
    assert check2["existing_submission_id"] == sub.id


def test_thirteen_stage_response_lifecycle(db_session: Session, target_and_finding):
    """Verifies complete 13-stage organization response lifecycle event logging."""
    target, finding, ev = target_and_finding
    sub = Submission(
        target_id=target.id,
        finding_id=finding.id,
        destination="security@securecorp.example.com",
        submission_method="EMAIL",
        status=SubmissionStatus.DRAFT.value,
    )
    db_session.add(sub)
    db_session.commit()

    # Log events from the 13-event lifecycle
    events = [
        (OrganizationResponseEvent.REPORT_PREPARED.value, "Report drafted and verified by lead researcher."),
        (OrganizationResponseEvent.REPORT_SUBMITTED.value, "Report sent via encrypted PGP email to security@securecorp.example.com."),
        (OrganizationResponseEvent.SUBMISSION_RECEIPT_OBTAINED.value, "SMTP mail delivery receipt confirmed (Message-ID: <1234@securecorp>)."),
        (OrganizationResponseEvent.ACKNOWLEDGEMENT_RECEIVED.value, "Auto-reply ticket #SEC-9921 created by SecureCorp PSIRT."),
        (OrganizationResponseEvent.TRIAGE_INITIATED.value, "Triaged by security analyst Alice."),
        (OrganizationResponseEvent.ADDITIONAL_INFO_REQUESTED.value, "Analyst requested target build environment details."),
        (OrganizationResponseEvent.VULNERABILITY_ACCEPTED.value, "Security team confirmed vulnerability reproduction."),
        (OrganizationResponseEvent.REMEDIATION_IN_PROGRESS.value, "Engineering team began patch deployment in staging."),
        (OrganizationResponseEvent.FIX_RELEASED.value, "Hotfix released to production."),
        (OrganizationResponseEvent.RETEST_REQUESTED.value, "Organization invited researcher to retest."),
        (OrganizationResponseEvent.FIX_VERIFIED.value, "Retest probe confirmed defect neutralized."),
        (OrganizationResponseEvent.DISCLOSURE_CLOSED.value, "Coordinated disclosure closed with mutual consensus."),
    ]

    for ev_type, msg in events:
        resp = SubmissionService.record_lifecycle_event(
            db=db_session,
            submission_id=sub.id,
            event_type=ev_type,
            message=msg,
            responder_name="SecureCorp PSIRT",
            communication_channel="EMAIL",
            contact_identifier="security@securecorp.example.com",
            verified_by_operator=True,
        )
        assert resp.id is not None
        assert resp.event_type == ev_type

    db_session.refresh(sub)
    assert sub.is_acknowledged is True
    assert sub.is_resolved is True
    assert sub.status == SubmissionStatus.CLOSED.value
    assert len(sub.responses) == len(events)


def test_remediation_retesting_and_human_signoff(db_session: Session, target_and_finding):
    """Verifies empirical before/after remediation comparison, diff calculation, and human sign-off."""
    target, finding, ev = target_and_finding

    # 1. Execute retest where endpoint now returns 404 (removed) -> outcome FIXED
    retest_record = RemediationVerificationService.execute_retest_and_compare(
        db=db_session,
        finding_id=finding.id,
        claimed_fix_date=datetime.now(timezone.utc) - timedelta(days=1),
        claimed_fix_notes="Decommissioned unhardened legacy endpoint.",
        probe_response_status=404,
        probe_response_headers={"Server": "cloudflare"},
        probe_response_body="<html>404 Not Found</html>",
        retest_tool_version="ProofHuntX-RetestEngine v2.6.0",
        operator_notes="Retested against production endpoint.",
    )

    assert retest_record.retest_outcome == RetestOutcome.FIXED.value
    assert retest_record.http_status_before == 200
    assert retest_record.http_status_after == 404
    assert retest_record.human_signoff is False

    # 2. Perform human operator sign-off
    signoff = RemediationVerificationService.sign_off_remediation(
        db=db_session,
        retest_record_id=retest_record.id,
        operator_name="Lead Security Architect",
        close_finding=True,
        signoff_notes="Empirical retest confirmed defect is neutralized.",
    )

    assert signoff["human_signoff"] is True
    assert signoff["signed_off_by"] == "Lead Security Architect"
    assert signoff["finding_remediation_status"] == "FIX_VERIFIED"
    assert signoff["finding_status"] == "RESOLVED"


def test_reward_verification_documentary_proof_guard(db_session: Session, target_and_finding):
    """Verifies that CONFIRMED and RECEIVED rewards require documentary proof and reject speculative claims."""
    target, finding, ev = target_and_finding
    sub = Submission(
        target_id=target.id,
        finding_id=finding.id,
        destination="security@securecorp.example.com",
        status=SubmissionStatus.RESOLVED.value,
    )
    db_session.add(sub)
    db_session.commit()

    # 1. Speculative/Unconfirmed reward without proof succeeds as EXPECTED
    r_exp = SubmissionService.record_reward_recognition(
        db=db_session,
        submission_id=sub.id,
        reward_type=RewardType.BOUNTY_CASH,
        monetary_amount=1000.0,
        currency="USD",
        reward_stage="EXPECTED",
    )
    assert r_exp.is_confirmed is False
    assert r_exp.reward_stage == "EXPECTED"

    # 2. Confirmed reward WITHOUT documentary proof must fail
    with pytest.raises(ValueError, match="Documentary evidence"):
        SubmissionService.record_reward_recognition(
            db=db_session,
            submission_id=sub.id,
            reward_type=RewardType.BOUNTY_CASH,
            monetary_amount=1000.0,
            currency="USD",
            reward_stage="CONFIRMED",
            # No payment_evidence_path, transaction_reference, or HoF link!
        )

    # 3. Confirmed reward WITH documentary proof succeeds
    r_conf = SubmissionService.record_reward_recognition(
        db=db_session,
        submission_id=sub.id,
        reward_type=RewardType.BOUNTY_CASH,
        monetary_amount=1000.0,
        currency="USD",
        reward_stage="CONFIRMED",
        transaction_reference="H1-PAY-9921448",
        payment_evidence_sha256="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
    assert r_conf.is_confirmed is True
    assert r_conf.reward_stage == "CONFIRMED"


def test_commercial_quality_proposal_separation(db_session: Session, target_and_finding):
    """Verifies strict separation: Category B proposals include only website quality findings."""
    target, finding, ev = target_and_finding

    # Create a Category B Accessibility finding
    a11y_finding = Finding(
        target_id=target.id,
        audit_type=AuditType.ACCESSIBILITY.value,
        category="Color Contrast",
        title="Insufficient Text Contrast in Navigation",
        description="Text contrast ratio 2.8:1 fails WCAG 2.1 AA minimum 4.5:1.",
        severity=FindingSeverity.MEDIUM.value,
        status="DRAFT",
        affected_url="https://securecorp.example.com/",
    )
    db_session.add(a11y_finding)
    db_session.commit()

    # Generate Category B proposal
    proposal = CommercialProposalService.generate_proposal(
        db=db_session,
        target_id=target.id,
        currency="INR",
        custom_hourly_rate=4500.0,
    )

    assert proposal["proposal_type"] == "BUSINESS_PROPOSAL"
    assert proposal["assessment_domain"] == "WEBSITE_QUALITY"
    assert proposal["total_quality_observations_analyzed"] == 1
    assert proposal["total_proposed_cost"] > 0
    # Security finding must NOT be counted as quality observation
    assert finding.title not in [s["title"] for s in proposal["services"]]


def test_sqlite_backup_creation_and_restore_verification(db_session: Session, tmp_path: Path):
    """Verifies online SQLite backup creation, SHA-256 calculation, and test restore integrity."""
    # Create a temporary source database
    src_db = tmp_path / "src_test.db"
    import sqlite3
    con = sqlite3.connect(str(src_db))
    con.execute("CREATE TABLE test_data (id INT PRIMARY KEY, val TEXT)")
    con.execute("INSERT INTO test_data VALUES (1, 'secure_backup_test')")
    con.commit()
    con.close()

    backup_dir = tmp_path / "backups"
    rec = ExternalEngagementService.create_verified_backup(
        db=db_session,
        db_file_path=src_db,
        backup_phase="PRE_ENGAGEMENT",
        backups_dir=backup_dir,
        export_authorized_by="Lead Security Auditor",
        notes="Automated test pre-engagement backup",
    )

    assert Path(rec.file_path).exists()
    assert rec.integrity_check_result == "ok"
    assert len(rec.file_sha256) == 64

    # Verify restore into isolated check dir
    restore_dir = tmp_path / "restore_test"
    verify_res = ExternalEngagementService.verify_backup_restore(
        db=db_session,
        record_id=rec.id,
        temp_restore_dir=restore_dir,
    )

    assert verify_res["sha256_match"] is True
    assert verify_res["restore_verified"] is True
    assert verify_res["integrity_check"] == [("ok",)]
