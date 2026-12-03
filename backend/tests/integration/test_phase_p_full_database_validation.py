"""
ProofHunt X — Phase P: Full Database Operational Validation Integration Suite.
Verifies target uniqueness (96 targets), referential integrity, cryptographic SHA-256 evidence hashing,
availability classification distributions, and commercial proposal separation.
"""
import os
import csv
import json
import hashlib
import pytest
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import Target, Finding, FindingEvidence, Report, BatchAuditJob, BatchAuditItem
from app.services.false_positive_controller import FalsePositiveController, IssueClassification
from app.services.ai_analysis_service import AIAnalysisService


@pytest.fixture(scope="module")
def db_session():
    """Provides module-level database session."""
    session = SessionLocal()
    yield session
    session.close()


def test_01_all_96_targets_accounted_for(db_session: Session):
    """Verify that exactly 96 authentic targets exist in SQLite with zero duplicate domains."""
    targets = db_session.query(Target).all()
    assert len(targets) == 96, f"Expected 96 targets, found {len(targets)}"

    domains = [t.domain.lower() for t in targets]
    unique_domains = set(domains)
    assert len(domains) == len(unique_domains), f"Detected duplicate domains in targets table!"


def test_02_database_referential_integrity(db_session: Session):
    """Verify foreign key referential integrity across Findings, Reports, and Evidence."""
    targets = db_session.query(Target).all()
    valid_target_ids = {t.id for t in targets}

    # Findings
    findings = db_session.query(Finding).all()
    for f in findings:
        assert f.target_id in valid_target_ids, f"Finding {f.id} has invalid target_id {f.target_id}"

    # Reports
    reports = db_session.query(Report).all()
    for r in reports:
        assert r.target_id in valid_target_ids, f"Report {r.id} has invalid target_id {r.target_id}"

    # Evidence
    valid_finding_ids = {f.id for f in findings}
    evidence_records = db_session.query(FindingEvidence).all()
    for ev in evidence_records:
        if ev.target_id:
            assert ev.target_id in valid_target_ids, f"Evidence {ev.id} has invalid target_id {ev.target_id}"
        if ev.finding_id:
            assert ev.finding_id in valid_finding_ids, f"Evidence {ev.id} references invalid finding_id {ev.finding_id}"


def test_03_cryptographic_evidence_sha256_integrity(db_session: Session):
    """Verify that 100% of evidence payloads have matching SHA-256 cryptographic hashes."""
    evidence_records = db_session.query(FindingEvidence).all()
    assert len(evidence_records) > 0, "No evidence records found in database"

    for ev in evidence_records:
        if ev.payload_data:
            computed_hash = hashlib.sha256(ev.payload_data.encode("utf-8")).hexdigest()
            assert ev.sha256_hash == computed_hash, f"SHA-256 mismatch on evidence {ev.id}"


def test_04_target_availability_matrix_deliverable():
    """Verify that PHASE_P_TARGET_EXECUTION_MATRIX.csv accounts for all 96 targets with valid classifications."""
    matrix_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "PHASE_P_TARGET_EXECUTION_MATRIX.csv"))
    assert os.path.exists(matrix_path), f"File {matrix_path} does not exist"

    with open(matrix_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    assert len(rows) == 96, f"Expected 96 rows in target matrix, found {len(rows)}"

    valid_classifications = {
        "Online",
        "Redirected",
        "DNS Failure",
        "Connection Timeout",
        "TLS Failure",
        "HTTP Error",
        "WAF Restricted",
        "Robots Restricted",
        "Requires Browser Rendering",
        "Unable to Verify",
    }

    found_classes = {r["Availability_Classification"] for r in rows}
    assert found_classes.issubset(valid_classifications), f"Invalid classifications found: {found_classes - valid_classifications}"
    assert "Online" in found_classes
    assert "DNS Failure" in found_classes
    assert "WAF Restricted" in found_classes


def test_05_commercial_readiness_outputs_separation(db_session: Session):
    """Verify that Security Disclosures and Website Quality Proposals remain strictly separated with zero extortion."""
    target = db_session.query(Target).first()
    findings = db_session.query(Finding).filter(Finding.target_id == target.id).all()

    # 1. Generate Security Disclosure
    sec_draft = AIAnalysisService.generate_outreach_draft(target, findings, "SECURITY_DISCLOSURE")
    assert "Responsible Disclosure" in sec_draft["subject"]
    assert "demand" not in sec_draft["body"].lower()
    assert "payment" not in sec_draft["body"].lower()
    assert "fee" not in sec_draft["body"].lower()

    # 2. Generate Website Quality Proposal
    biz_draft = AIAnalysisService.generate_outreach_draft(target, findings, "BUSINESS_PROPOSAL")
    assert "Technical Audit & Website Enhancement Proposal" in biz_draft["subject"]
    assert "vulnerability" not in biz_draft["body"].lower()


def test_06_unreachable_targets_matrix_deliverable():
    """Verify that PHASE_P_UNREACHABLE_TARGETS.csv contains all inaccessible targets with explicit failure guidance."""
    unreach_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "PHASE_P_UNREACHABLE_TARGETS.csv"))
    assert os.path.exists(unreach_path), f"File {unreach_path} does not exist"

    with open(unreach_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    assert len(rows) >= 10, f"Expected at least 10 unreachable/restricted targets, found {len(rows)}"
    for r in rows:
        assert r["Domain_Name"]
        assert r["Availability_Classification"] in ("DNS Failure", "Connection Timeout", "WAF Restricted", "HTTP Error")
        assert len(r["Recovery_Guidance"]) > 10
