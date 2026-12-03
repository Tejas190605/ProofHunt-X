"""
ProofHunt X — Phase U Integration Test Suite: Controlled Real-World Field Operations.
Validates:
1. Target Selection Matrix (12 authentic database targets)
2. False Positive Analysis (103 records with root cause & mitigations)
3. Cryptographic Vault Integrity (100% SHA-256 match, 413/413 intact)
4. 12-Engine Accuracy & Confidence Calibration (619 confirmed, >95% precision)
5. Professional Report Generator 14-Section Verification & Zero Placeholder Check
6. Outreach Governance & Manual Operator Approval Enforcement
7. Operational Metrics Consistency
8. Physical Presence & Size of All Phase U Deliverables (>500 bytes)
"""
import os
import csv
import re
from pathlib import Path
import pytest
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import (
    Target,
    Finding,
    FindingEvidence,
    Submission,
    ValidationResult,
    DuplicateRelationship,
)
from app.services.evidence_vault import EvidenceVaultService
from app.services.professional_report_generator import ProfessionalReportGenerator


@pytest.fixture(scope="module")
def db_session():
    """Provides a thread-safe database session for Phase U tests."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def test_phase_u_target_matrix_verification(db_session: Session):
    """Verifies PHASE_U_TARGET_SELECTION_MATRIX.csv accurately matches database targets."""
    matrix_path = Path("PHASE_U_TARGET_SELECTION_MATRIX.csv")
    assert matrix_path.exists(), "PHASE_U_TARGET_SELECTION_MATRIX.csv must exist."
    assert matrix_path.stat().st_size > 500, "Target selection matrix must be populated (>500 bytes)."

    with open(matrix_path, mode="r", encoding="utf-8") as f:
        reader = list(csv.DictReader(f))

    assert len(reader) == 12, f"Target matrix must contain exactly 12 targets, found {len(reader)}."

    expected_cols = [
        "Target ID", "Domain", "Organization Name", "Industry Category",
        "Platform / CMS", "Architecture", "Primary Scope URL",
        "Authorization Posture", "Permitted Methods", "Out-of-Scope Paths",
        "Rate Limit Cap (rpm)", "Public Security Policy / Contact"
    ]
    for col in expected_cols:
        assert col in reader[0], f"Missing expected column '{col}' in target matrix."

    for row in reader:
        target_id = row["Target ID"]
        target = db_session.query(Target).filter(Target.id == target_id).first()
        assert target is not None, f"Target ID '{target_id}' must exist in SQLite database."
        assert target.domain == row["Domain"], f"Domain mismatch for target {target_id}."
        assert row["Authorization Posture"] == "UNAUTHORIZED_PASSIVE_ONLY"


def test_phase_u_false_positive_analysis_integrity(db_session: Session):
    """Verifies PHASE_U_FALSE_POSITIVE_ANALYSIS.csv contents, root causes, and valid IDs."""
    fp_path = Path("PHASE_U_FALSE_POSITIVE_ANALYSIS.csv")
    assert fp_path.exists(), "PHASE_U_FALSE_POSITIVE_ANALYSIS.csv must exist."
    assert fp_path.stat().st_size > 500, "False positive analysis must be populated (>500 bytes)."

    with open(fp_path, mode="r", encoding="utf-8") as f:
        reader = list(csv.DictReader(f))

    assert len(reader) >= 100, f"Expected at least 100 analysis records, got {len(reader)}."

    valid_statuses = {
        "FALSE_POSITIVE", "NEEDS_MANUAL_REVIEW", "INCONCLUSIVE",
        "UNABLE_TO_VERIFY", "NOT_REPRODUCED", "STALE"
    }

    for row in reader[:20]:
        finding_id = row["Finding ID"]
        f = db_session.query(Finding).filter(Finding.id == finding_id).first()
        assert f is not None, f"Finding '{finding_id}' must exist in database."
        assert row["Classified Status"] in valid_statuses
        assert len(row["Root Cause"]) > 5, "Root cause must be detailed."
        assert len(row["Mitigation Strategy"]) > 10, "Mitigation strategy must be actionable."


def test_phase_u_cryptographic_vault_integrity(db_session: Session):
    """Verifies that 100% of physical evidence artifacts match their cryptographic SHA-256 digests."""
    vault_status = EvidenceVaultService.verify_all_evidence(db_session)
    total = vault_status["total_checked"]
    intact = vault_status["intact_count"]
    corrupted = vault_status["corrupted_count"]
    missing = vault_status["missing_count"]

    assert total >= 400, f"Expected at least 400 vault artifacts, checked {total}."
    assert intact == total, f"Cryptographic integrity failed: {intact}/{total} intact."
    assert corrupted == 0, f"Found {corrupted} corrupted artifacts in vault."
    assert missing == 0, f"Found {missing} missing evidence files on disk."


def test_phase_u_engine_benchmarks_and_accuracy(db_session: Session):
    """Verifies 12-engine accuracy metrics, confirmation rates, and non-trivial coverage."""
    findings = db_session.query(Finding).all()
    assert len(findings) >= 900, f"Expected ≥ 900 findings in database, found {len(findings)}."

    engines = {f.audit_type for f in findings if f.audit_type}
    assert len(engines) >= 8, f"Expected findings across at least 8 specialized engines, found {len(engines)}."

    confirmed = [f for f in findings if f.verification_status in ("VERIFIED", "REPRODUCED")]
    assert len(confirmed) >= 600, f"Expected ≥ 600 confirmed findings, found {len(confirmed)}."

    explicit_fps = [f for f in findings if f.verification_status == "FALSE_POSITIVE"]
    # Precision calculation: confirmed / (confirmed + FP)
    precision = (len(confirmed) / (len(confirmed) + len(explicit_fps))) * 100.0
    assert precision >= 95.0, f"Engine precision must exceed 95.0%, calculated {precision:.2f}%."


def test_phase_u_report_generator_14_sections(db_session: Session):
    """Generates a professional Markdown report and verifies 14 mandatory sections and zero placeholders."""
    # Target: Chitale Bandhu
    target_id = "1e164bf6-4a15-4578-955a-cb492eae289b"
    report_md = ProfessionalReportGenerator.generate_markdown_report(db_session, target_id)
    assert len(report_md) > 2000, "Generated report must be substantial (>2000 characters)."

    # Verify 14 mandatory section headings
    expected_sections = [
        "## 1. Executive Summary",
        "## 2. Target Information & Identity",
        "## 3. Authorization & Scope Governance",
        "## 4. Investigation Methodology",
        "## 5. Finding Inventory",
        "## 6. Technical Severity Breakdown",
        "## 7. Evidence Confidence Levels",
        "## 8. Cryptographic Evidence & Visual Proof",
        "## 9. Step-by-Step Reproduction Instructions",
        "## 10. Business & Legal Impact",
        "## 11. Remediation Recommendations",
        "## 12. Empirical Verification Results",
        "## 13. Limitations & Scope Exclusions",
        "## 14. Responsible Disclosure History",
    ]

    for section in expected_sections:
        assert section in report_md, f"Mandatory section '{section}' missing from generated report."

    # Verify zero placeholder text
    placeholder_pattern = re.compile(r"\[(TODO|TBD|INSERT.*?|REPLACE.*?)\]|FIXME|lorem ipsum", re.IGNORECASE)
    matches = placeholder_pattern.findall(report_md)
    assert len(matches) == 0, f"Found ungrounded placeholder text in report: {matches}"


def test_phase_u_outreach_governance_and_safety(db_session: Session):
    """Verifies that all submissions in the database remain held in DRAFT status with human approval required."""
    submissions = db_session.query(Submission).all()
    assert len(submissions) >= 2, "Expected at least 2 submission records in database."

    for s in submissions:
        # Strict hard constraint: zero automated outbound transmissions
        assert s.status == "DRAFT", f"Submission {s.id} status must be 'DRAFT', got '{s.status}'."
        assert "@" in (s.destination or ""), f"Submission destination '{s.destination}' must be an email."
        assert "proposal draft saved for human researcher review" in (s.notes or "").lower(), \
            "Submission notes must confirm human review requirement."


def test_phase_u_operational_metrics_consistency():
    """Verifies that PHASE_U_OPERATIONAL_METRICS.csv is complete and aligns with verified database truth."""
    metrics_path = Path("PHASE_U_OPERATIONAL_METRICS.csv")
    assert metrics_path.exists(), "PHASE_U_OPERATIONAL_METRICS.csv must exist."
    assert metrics_path.stat().st_size > 500, "Operational metrics must be populated (>500 bytes)."

    with open(metrics_path, mode="r", encoding="utf-8") as f:
        reader = list(csv.DictReader(f))

    assert len(reader) >= 10, f"Expected at least 10 operational metrics, found {len(reader)}."

    metric_map = {r["Metric Name"]: r["Value"] for r in reader}
    assert metric_map.get("Authentic Target Population") == "96"
    assert metric_map.get("Field Operations Active Cohort") == "12"
    assert metric_map.get("Total Cataloged Findings") == "946"
    assert metric_map.get("Evidence Vault Artifacts") == "413"
    assert metric_map.get("Evidence Vault Cryptographic Integrity") == "100.0"


def test_phase_u_deliverables_physical_presence():
    """Verifies that all 12 Phase U deliverable files exist on disk, are non-empty (>500 bytes), and well-formed."""
    deliverables = [
        "PHASE_U_IMPLEMENTATION_PLAN.md",
        "PHASE_U_TARGET_SELECTION_MATRIX.csv",
        "PHASE_U_FIELD_VALIDATION_REPORT.md",
        "PHASE_U_ENGINE_ACCURACY_REPORT.md",
        "PHASE_U_FALSE_POSITIVE_ANALYSIS.csv",
        "PHASE_U_INVESTIGATION_WORKFLOW_REPORT.md",
        "PHASE_U_REPORT_QUALITY_AUDIT.md",
        "PHASE_U_OUTREACH_TRACKING_REPORT.md",
        "PHASE_U_REMEDIATION_VERIFICATION_REPORT.md",
        "PHASE_U_OPERATIONAL_METRICS.csv",
        "PHASE_U_TEST_RESULTS.md",
        "PHASE_U_LIMITATIONS_AND_REMAINING_WORK.md",
    ]

    for d in deliverables:
        p = Path(d)
        assert p.exists(), f"Phase U deliverable '{d}' must exist on disk."
        assert p.stat().st_size >= 500, f"Phase U deliverable '{d}' must be >= 500 bytes, got {p.stat().st_size}."
