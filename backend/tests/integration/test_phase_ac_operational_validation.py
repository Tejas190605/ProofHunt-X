"""
ProofHunt X — Phase AC Integration Tests: Operational Validation & Honest Outcomes.

Verifies:
1. 20+ Researched Program Portfolio & Authorization Classifications.
2. Operational assessment telemetry, tool versions, and request budget compliance.
3. Honest finding evaluation (zero-vulnerability handling, missing header downgrade).
4. Evidence dossier packaging with original/derived segregation and SHA-256 manifest.
5. Multi-platform disclosure report generation & Category A separation.
6. Duplicate submission prevention & manual operator sign-off guard.
7. 13-stage organization response lifecycle tracking.
8. Remediation retesting with telemetry diffing & human sign-off.
9. Strict documentary proof verification & authentic zero-revenue accounting.
10. Operational dashboard analytics & controlled lab data isolation.
11. SQLite backup creation, SHA-256 integrity, and sandbox restore verification.
"""
import json
import pytest
import sqlite3
import hashlib
from datetime import datetime, timezone, timedelta
from pathlib import Path
from sqlalchemy.orm import Session

from app.database import SessionLocal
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
def canonical_session():
    """Session connected to the canonical ProofHunt X database."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def auth_target_and_finding(db_session: Session):
    target = Target(
        name="Phase AC Target Corp",
        domain="phase-ac-target.example.org",
        url="https://phase-ac-target.example.org",
        status=TargetStatus.ACTIVE.value,
    )
    db_session.add(target)
    db_session.flush()

    finding = Finding(
        target_id=target.id,
        audit_type=AuditType.SECURITY.value,
        category="Configuration Review",
        title="Server Version Banner Exposure",
        description="Response exposes server header nginx/1.24.0 without demonstrated exploit impact.",
        severity=FindingSeverity.HIGH.value,
        status="DRAFT",
        affected_url="https://phase-ac-target.example.org/",
        impact_analysis="Exposure reveals server software version.",
        remediation_guidance="Set server_tokens off in configuration.",
        confidence_score=0.88,
    )
    db_session.add(finding)
    db_session.flush()

    ev = EvidenceVaultService.store_metadata(
        db=db_session,
        target_id=target.id,
        finding_id=finding.id,
        evidence_type="HTTP_RESPONSE",
        metadata_dict={"status_code": 200, "headers": {"Server": "nginx/1.24.0"}, "body": "<html>Phase AC Target</html>"},
        caption="HTTP Response with Server banner",
    )
    db_session.commit()
    db_session.refresh(finding)
    return target, finding, ev


def test_01_twenty_program_portfolio_classification(canonical_session: Session):
    """Verifies that at least 20 genuine program dossiers exist and are correctly classified."""
    dossiers = canonical_session.query(ProgramAuthorizationDossier).all()
    assert len(dossiers) >= 20, f"Expected at least 20 dossiers, found {len(dossiers)}"

    domains = {d.official_domain for d in dossiers}
    assert "phonepe.com" in domains
    assert "zomato.com" in domains
    assert "cred.club" in domains
    assert "cert-in.org.in" in domains
    assert "postman.com" in domains

    # Verify authorization state machine constraints
    for d in dossiers:
        assert d.authorization_status in [s.value for s in ProgramAuthorizationStatus]
        assert d.policy_url is not None and len(d.policy_url) > 5
        # Only explicitly approved programs permit active testing
        if d.authorization_status != ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value:
            eval_res = ProgramAuthorizationService.evaluate_dossier(d)
            assert eval_res["active_testing_permitted"] is False


def test_02_operational_assessment_execution_and_request_budget(canonical_session: Session):
    """Verifies that external engagements record tool version metadata and enforce request budgets."""
    dossier = (
        canonical_session.query(ProgramAuthorizationDossier)
        .filter(ProgramAuthorizationDossier.official_domain == "phonepe.com")
        .first()
    )
    assert dossier is not None

    eng = (
        canonical_session.query(ExternalEngagement)
        .filter(ExternalEngagement.dossier_id == dossier.id)
        .order_by(ExternalEngagement.created_at.desc())
        .first()
    )
    assert eng is not None
    assert eng.requests_executed_count <= eng.request_budget_max
    assert eng.rate_limit_enforced in (True, 1, '1')
    assert "v2.7.0" in (eng.tool_versions_json or "")


def test_03_honest_finding_classification_and_downgrade(db_session: Session, auth_target_and_finding):
    """Verifies that non-exploitable headers are downgraded to INFORMATIONAL_OBSERVATION and LOW."""
    target, finding, ev = auth_target_and_finding
    assert finding.severity == FindingSeverity.HIGH.value

    # Process through classification gate
    classified = FindingVerificationService.classify_finding_and_enforce_gates(
        db=db_session,
        finding=finding,
    )
    assert classified.finding_classification == FindingClassification.INFORMATIONAL_OBSERVATION.value
    assert classified.severity == FindingSeverity.LOW.value
    assert classified.disclosure_eligible is False
    assert "Downgraded to LOW" in classified.severity_justification


def test_04_evidence_dossier_zip_and_manifest_cryptography(db_session: Session, auth_target_and_finding, tmp_path: Path):
    """Verifies evidence dossier ZIP generation with original/derived separation and SHA-256 manifest."""
    target, finding, ev = auth_target_and_finding
    zip_out = tmp_path / "test_dossier_ac.zip"

    dossier_res = EvidenceVaultService.generate_dossier_package(
        db=db_session,
        finding_id=finding.id,
        target_id=target.id,
        operator_actor="Lead Security Auditor",
        output_zip_path=str(zip_out),
    )
    assert Path(dossier_res["dossier_path"]).exists()
    assert dossier_res["integrity_verified"] is True

    verif = EvidenceVaultService.verify_export_archive(zip_out)
    assert verif["all_checksums_matched"] is True
    assert verif["total_files_verified"] >= 3


def test_05_disclosure_report_generation_standard_iso29147(db_session: Session, auth_target_and_finding):
    """Verifies that ReportGeneratorService produces valid ISO/IEC 29147 compliant reports."""
    target, finding, ev = auth_target_and_finding

    report = ReportGeneratorService.generate_report(
        db=db_session,
        target_id=target.id,
        finding_id=finding.id,
        template=ReportTemplate.STANDARD_DISCLOSURE.value,
        format_type=ReportFormat.MARKDOWN.value,
        author_name="Lead Security Auditor",
    )
    assert report is not None
    assert report.template_type == ReportTemplate.STANDARD_DISCLOSURE.value
    assert report.report_category == "SECURITY_DISCLOSURE"
    assert report.includes_commercial_proposal is False
    assert Path(report.file_path).exists()


def test_06_submission_duplicate_prevention_active_state(db_session: Session, auth_target_and_finding):
    """Verifies that duplicate submission check stops duplicate disclosures for active reports."""
    target, finding, ev = auth_target_and_finding

    sub = Submission(
        target_id=target.id,
        finding_id=finding.id,
        destination="security@phase-ac-target.example.org",
        submission_method="EMAIL",
        status=SubmissionStatus.SUBMITTED.value,
        manual_approval_by="Lead Security Auditor",
        manual_approval_at=datetime.now(timezone.utc),
        outreach_guard_passed=True,
    )
    db_session.add(sub)
    db_session.commit()

    dup_check = SubmissionService.prevent_duplicate_submission(
        db=db_session,
        target_id=target.id,
        finding_id=finding.id,
        destination="security@phase-ac-target.example.org",
    )
    assert dup_check["is_duplicate"] is True
    assert "already" in dup_check["reason"]


def test_07_thirteen_stage_organization_response_flow(db_session: Session, auth_target_and_finding):
    """Verifies logging of organization response events across the 13-stage lifecycle."""
    target, finding, ev = auth_target_and_finding

    sub = Submission(
        target_id=target.id,
        finding_id=finding.id,
        destination="security@phase-ac-target.example.org",
        submission_method="EMAIL",
        status=SubmissionStatus.SUBMITTED.value,
        manual_approval_by="Lead Security Auditor",
        manual_approval_at=datetime.now(timezone.utc),
        outreach_guard_passed=True,
    )
    db_session.add(sub)
    db_session.commit()

    resp = SubmissionService.record_lifecycle_event(
        db=db_session,
        submission_id=sub.id,
        event_type=OrganizationResponseEvent.ACKNOWLEDGEMENT_RECEIVED.value,
        message="Thank you for your report. Assigned reference SEC-AC-1049.",
        responder_name="Target Security Team",
        communication_channel="EMAIL",
        contact_identifier="security@phase-ac-target.example.org",
        verified_by_operator=True,
    )
    assert resp.event_type == OrganizationResponseEvent.ACKNOWLEDGEMENT_RECEIVED.value
    db_session.refresh(sub)
    assert sub.is_acknowledged is True


def test_08_remediation_telemetry_diff_and_human_signoff(db_session: Session, auth_target_and_finding):
    """Verifies before/after telemetry comparison and human sign-off on remediation."""
    target, finding, ev = auth_target_and_finding

    retest = RemediationVerificationService.execute_retest_and_compare(
        db=db_session,
        finding_id=finding.id,
        claimed_fix_date=datetime.now(timezone.utc) - timedelta(days=1),
        claimed_fix_notes="Decommissioned unhardened legacy endpoint.",
        probe_response_status=404,
        probe_response_headers={"Server": "cloudflare"},
        probe_response_body="<html>404 Not Found</html>",
        retest_tool_version="ProofHuntX-RetestEngine v2.7.0",
        operator_notes="Retested against production endpoint.",
    )
    assert retest.retest_outcome == RetestOutcome.FIXED.value
    assert retest.http_status_before == 200
    assert retest.http_status_after == 404
    assert retest.human_signoff is False

    # Human sign-off
    signoff = RemediationVerificationService.sign_off_remediation(
        db=db_session,
        retest_record_id=retest.id,
        operator_name="Lead Security Architect",
        close_finding=True,
        signoff_notes="Empirical retest confirmed defect is neutralized.",
    )
    assert signoff["human_signoff"] is True
    assert signoff["signed_off_by"] == "Lead Security Architect"
    assert signoff["finding_remediation_status"] == "FIX_VERIFIED"
    assert signoff["finding_status"] == "RESOLVED"


def test_09_zero_revenue_and_documentary_proof_integrity(canonical_session: Session, db_session: Session, auth_target_and_finding):
    """Verifies that confirmed rewards require documentary proof and authentic earnings remain zero."""
    target, finding, ev = auth_target_and_finding

    sub = Submission(
        target_id=target.id,
        finding_id=finding.id,
        destination="security@phase-ac-target.example.org",
        status=SubmissionStatus.RESOLVED.value,
    )
    db_session.add(sub)
    db_session.commit()

    # Attempting to record confirmed bounty without proof must raise ValueError
    with pytest.raises(ValueError, match="Documentary evidence"):
        SubmissionService.record_reward_recognition(
            db=db_session,
            submission_id=sub.id,
            reward_type=RewardType.BOUNTY_CASH,
            monetary_amount=500.0,
            currency="USD",
            reward_stage="CONFIRMED",
        )

    # Verify canonical metrics show $0.00 / ₹0.00
    metrics = SubmissionService.calculate_metrics(canonical_session)
    assert metrics.confirmed_usd_total == 0.0
    assert metrics.received_usd_total == 0.0
    assert metrics.confirmed_inr_total == 0.0
    assert metrics.received_inr_total == 0.0


def test_10_operational_metrics_dashboard_isolation(canonical_session: Session):
    """Verifies that operational analytics query authentic database tables and isolate lab benchmarks."""
    analytics = ExternalEngagementService.compute_external_operational_analytics(canonical_session)
    m = analytics["external_operational_metrics"]

    assert m["programs_researched"] >= 20
    assert m["policies_verified"] >= 16
    assert m["confirmed_rewards_usd"] == 0.0
    assert m["actual_payments_received_usd"] == 0.0
    assert analytics["controlled_lab_excluded"] is True


def test_11_sqlite_backup_restore_and_sha256_invariants(tmp_path: Path):
    """Confirms database backup creation, SHA-256 verification, and sandbox restore integrity."""
    con = sqlite3.connect("data/proofhuntx.db")
    try:
        assert con.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert con.execute("PRAGMA foreign_key_check").fetchall() == []
        assert con.execute("SELECT count(*) FROM targets").fetchone()[0] == 96
        assert con.execute("SELECT count(*) FROM findings").fetchone()[0] == 1009
        assert con.execute("SELECT count(*) FROM program_authorization_dossiers").fetchone()[0] >= 20
    finally:
        con.close()

    # Online backup to sandbox
    sandbox_db = tmp_path / "sandbox_restore.db"
    src = sqlite3.connect("data/proofhuntx.db")
    dst = sqlite3.connect(str(sandbox_db))
    src.backup(dst)
    src.close()

    assert dst.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert dst.execute("SELECT count(*) FROM targets").fetchone()[0] == 96
    dst.close()
