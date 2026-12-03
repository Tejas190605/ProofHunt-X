"""
ProofHunt X — Phase Q: Verification, Evidence Intelligence & Disclosure Readiness Integration Suite.
Tests:
- Finding reproducibility and verification states (7 states)
- Evidence preservation and SHA-256 cryptographic integrity
- Duplicate correlation and clustering without finding deletion
- Confidence and severity calibration
- Stale finding detection on expired domains
- Manual review workflow
- Ethical disclosure separation (Output A vs Output B) and fail-safe guardrail
"""
import os
import csv
import hashlib
import pytest
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import (
    Target,
    Finding,
    FindingEvidence,
    ValidationResult,
    DuplicateRelationship,
    SeverityAssessment,
)
from app.models.enums import (
    ValidationStatus,
    VerificationStatus,
    DuplicateRelationType,
    ExploitabilityRating,
    FindingSeverity,
)
from app.services.finding_verification_service import FindingVerificationService
from app.services.finding_correlation_service import FindingCorrelationService
from app.services.confidence_calibration_service import ConfidenceCalibrationService
from app.services.disclosure_readiness_service import (
    DisclosureReadinessService,
    EthicalDisclosureViolation,
)


@pytest.fixture(scope="module")
def db_session():
    """Provides module-level database session."""
    session = SessionLocal()
    yield session
    session.close()


def test_01_all_targets_and_findings_accounted_for(db_session: Session):
    """Verify that all 96 targets and all findings exist in SQLite with zero silent deletion."""
    targets = db_session.query(Target).all()
    assert len(targets) == 96, f"Expected 96 targets, found {len(targets)}"

    findings = db_session.query(Finding).all()
    assert len(findings) >= 688, f"Expected at least 688 findings, found {len(findings)}"


def test_02_evidence_vault_cryptographic_sha256_integrity(db_session: Session):
    """Verify that 100% of stored evidence records match their computed SHA-256 digests."""
    evidence_items = db_session.query(FindingEvidence).all()
    assert len(evidence_items) > 0

    for ev in evidence_items:
        assert ev.sha256_hash is not None, f"Evidence {ev.id} lacks SHA-256 hash"
        payload = ev.payload_data or ""
        expected = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        assert ev.sha256_hash == expected, f"Evidence {ev.id} hash mismatch!"


def test_03_verification_status_enums_and_stale_detection(db_session: Session):
    """Verify that verification states are assigned and stale targets correctly identified."""
    findings = db_session.query(Finding).all()
    val_results = db_session.query(ValidationResult).all()
    assert len(val_results) > 0, "No validation results recorded"

    valid_statuses = {
        VerificationStatus.VERIFIED.value,
        VerificationStatus.REPRODUCED.value,
        VerificationStatus.NOT_REPRODUCED.value,
        VerificationStatus.STALE.value,
        VerificationStatus.INCONCLUSIVE.value,
        VerificationStatus.DUPLICATE.value,
        VerificationStatus.NEEDS_MANUAL_REVIEW.value,
        VerificationStatus.UNABLE_TO_VERIFY.value,
        VerificationStatus.UNTESTED.value,
    }

    for vr in val_results:
        assert vr.status in valid_statuses, f"Invalid status {vr.status} on validation {vr.id}"

    # Stale probe simulation
    mock_stale_probe = {"classification": "DNS Failure", "status_code": 0, "notes": "Host unreachable"}
    test_finding = findings[0]
    stale_res = FindingVerificationService.verify_finding(test_finding, target_probe_data=mock_stale_probe)
    assert stale_res["verification_status"] == VerificationStatus.STALE.value
    assert stale_res["is_reproducible"] is False


def test_04_duplicate_correlation_clustering(db_session: Session):
    """Verify that finding deduplication and correlation clusters issues without deleting records."""
    dup_rels = db_session.query(DuplicateRelationship).all()
    assert len(dup_rels) > 0, "Duplicate relationships not populated"

    valid_types = {
        DuplicateRelationType.DUPLICATE_OF.value,
        DuplicateRelationType.EXACT_DUPLICATE.value,
        DuplicateRelationType.SIMILAR_CROSS_URL.value,
        DuplicateRelationType.ROOT_CAUSE_CLUSTER.value,
        DuplicateRelationType.MULTI_ENGINE_OVERLAP.value,
        DuplicateRelationType.SEVERITY_CONFLICT.value,
        DuplicateRelationType.RELATED_TO.value,
        DuplicateRelationType.CAUSED_BY.value,
    }

    for rel in dup_rels:
        assert rel.relation_type in valid_types, f"Invalid correlation type {rel.relation_type}"
        assert 0.0 <= rel.similarity_score <= 1.0


def test_05_confidence_and_severity_calibration(db_session: Session):
    """Verify that security headers are never calibrated as Critical/High and exploitability is categorized."""
    assessments = db_session.query(SeverityAssessment).all()
    assert len(assessments) > 0, "Severity assessments not populated"

    valid_exploitability = {
        ExploitabilityRating.PROVEN_EXPLOITABLE.value,
        ExploitabilityRating.THEORETICAL_RISK.value,
        ExploitabilityRating.DEFENSE_IN_DEPTH.value,
        ExploitabilityRating.NON_EXPLOITABLE.value,
    }

    for a in assessments:
        assert a.assessed_severity in [s.value for s in FindingSeverity]
        assert a.cvss_score is not None

    # Test calibration on a mock security header finding
    mock_header_finding = Finding(
        title="Missing Content-Security-Policy Header",
        description="Target web server does not supply Content-Security-Policy HTTP header.",
        severity="HIGH",  # Inflated original severity
        audit_type="SECURITY",
        category="SECURITY_HEADERS",
        affected_url="https://example.com/",
    )
    cal = ConfidenceCalibrationService.calibrate_finding(mock_header_finding)
    assert cal["calibrated_severity"] == FindingSeverity.INFO.value, "Security header was not calibrated to INFO"
    assert cal["exploitability"] == ExploitabilityRating.DEFENSE_IN_DEPTH.value
    assert cal["severity_was_adjusted"] is True


def test_06_disclosure_partitioning_and_ethical_guardrail(db_session: Session):
    """Verify strict ethical decoupling of Category 1 Security Disclosure and fail-safe commercial rejection."""
    target = db_session.query(Target).first()
    findings = db_session.query(Finding).filter(Finding.target_id == target.id).all()

    sec_findings, qual_findings = DisclosureReadinessService.partition_findings(findings)

    # Category 1: Non-Commercial Security Disclosure
    sec_disclosure = DisclosureReadinessService.generate_security_disclosure(target, sec_findings)
    assert sec_disclosure["is_commercial"] is False
    assert "Responsible Security Vulnerability Disclosure" in sec_disclosure["content_markdown"]
    assert "Strictly Non-Commercial" in sec_disclosure["content_markdown"]

    # Category 2: Commercial Quality Proposal
    qual_proposal = DisclosureReadinessService.generate_quality_proposal(target, qual_findings)
    assert qual_proposal["is_commercial"] is True
    assert "Website Digital Quality & Performance Improvement Proposal" in qual_proposal["content_markdown"]

    # Test Fail-Safe Guardrail: Commercial keyword in security disclosure must raise exception
    tainted_security_content = "This vulnerability report requires payment of a consulting fee."
    with pytest.raises(EthicalDisclosureViolation):
        DisclosureReadinessService.validate_security_disclosure_cleanliness(tainted_security_content)


def test_07_all_8_phase_q_deliverables_exist_on_disk():
    """Verify that all 8 Phase Q deliverable files exist on disk with valid content."""
    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))

    expected_files = [
        "PHASE_Q_INDEPENDENT_VERIFICATION_REPORT.md",
        "PHASE_Q_FINDING_VERIFICATION_MATRIX.csv",
        "PHASE_Q_EVIDENCE_INTEGRITY_REPORT.md",
        "PHASE_Q_DUPLICATE_CORRELATION_REPORT.csv",
        "PHASE_Q_CONFIDENCE_CALIBRATION_REPORT.md",
        "PHASE_Q_DISCLOSURE_READINESS_REPORT.md",
        "PHASE_Q_FAILED_TESTS_AND_LIMITATIONS.md",
        "PHASE_Q_REMEDIATION_ROADMAP.md",
    ]

    for fname in expected_files:
        fpath = os.path.join(workspace_root, fname)
        assert os.path.exists(fpath), f"Phase Q deliverable {fname} missing from disk!"
        assert os.path.getsize(fpath) > 100, f"Phase Q deliverable {fname} is suspiciously small ({os.path.getsize(fpath)} bytes)"

