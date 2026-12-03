"""
ProofHunt X — Phase V Integration Test Suite: Independent Verification, Data Integrity & Benchmarks.
Target Release: v2.0.0

Validates:
1. Deliverables existence and size (>500 bytes)
2. Database baseline integrity (96 targets, 1,009 findings, 444 evidence records)
3. Cryptographic evidence verification (100% SHA-256 match on all 444 records)
4. Finding Database Quality CSV structure, scoring (0-100), and deduplication metrics (165 canonical, 844 duplicate)
5. Ground Truth Benchmark CSV (48 benchmark cases across 4 cohorts covering all 12 engines)
6. Controlled demonstration lab server fixtures (/compliant, /vulnerable, /a11y-defects, /broken-links)
7. Cold backup file existence, size (>5MB), and SQLite PRAGMA integrity
8. Outreach safety guardrails (0 auto-dispatched submissions, all in DRAFT status)
"""
import os
import sys
import csv
import hashlib
import sqlite3
import pytest
from pathlib import Path
from sqlalchemy.orm import Session

# Ensure project root is in sys.path
PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.database import SessionLocal
from app.models import (
    Target,
    Finding,
    FindingEvidence,
    Submission,
    ValidationResult,
    DuplicateRelationship,
)
from scripts.controlled_lab_server import (
    HTML_COMPLIANT,
    HTML_VULNERABLE,
    HTML_SPA,
    HTML_A11Y,
    HTML_BROKEN_LINKS,
    HTML_SEO_DEFECTS,
    HTML_RESPONSIVE_DEFECTS,
)


@pytest.fixture(scope="module")
def db_session():
    """Provides a database session for Phase V tests."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def test_phase_v_deliverables_exist_and_non_empty():
    """Verify all required Phase V documentation, data, and script deliverables exist and are non-empty."""
    required_files = [
        "PHASE_V_IMPLEMENTATION_PLAN.md",
        "PHASE_V_BASELINE_VERIFICATION_REPORT.md",
        "PHASE_V_METRIC_INTEGRITY_AUDIT.md",
        "PHASE_V_FINDING_DATABASE_QUALITY.csv",
        "PHASE_V_ENGINE_RELIABILITY_REPORT.md",
        "PHASE_V_GROUND_TRUTH_BENCHMARK.csv",
        "PHASE_V_CONTROLLED_LAB_REPORT.md",
        "PHASE_V_PROFESSIONAL_CASE_STUDY.md",
        "PHASE_V_COMMERCIAL_READINESS_REPORT.md",
        "PHASE_V_OUTREACH_WORKFLOW_REPORT.md",
        "PHASE_V_UI_UX_AUDIT.md",
        "PHASE_V_BACKUP_RESTORE_REPORT.md",
        "scripts/controlled_lab_server.py",
        "scripts/execute_backup_restore_verification.py",
    ]

    for fname in required_files:
        p = Path(fname)
        assert p.exists(), f"Phase V deliverable missing: {fname}"
        assert p.stat().st_size >= 500, f"Phase V deliverable too small (<500 bytes): {fname} ({p.stat().st_size} bytes)"


def test_phase_v_database_population_and_integrity(db_session: Session):
    """Verify active SQLite database population matches independent baseline verification."""
    targets_count = db_session.query(Target).count()
    assert targets_count == 96, f"Expected exactly 96 authentic targets, found {targets_count}"

    findings_count = db_session.query(Finding).count()
    assert findings_count == 1009, f"Expected 1,009 findings, found {findings_count}"

    evidence_count = db_session.query(FindingEvidence).count()
    assert evidence_count == 444, f"Expected 444 evidence records, found {evidence_count}"

    # Verify SQLite low-level PRAGMA integrity
    db_path = Path("data/proofhuntx.db")
    assert db_path.exists(), "Active database file data/proofhuntx.db does not exist!"
    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()

    cursor.execute("PRAGMA integrity_check;")
    integrity = cursor.fetchall()
    assert integrity == [("ok",)], f"Database PRAGMA integrity_check failed: {integrity}"

    cursor.execute("PRAGMA foreign_key_check;")
    fk_errors = cursor.fetchall()
    assert len(fk_errors) == 0, f"Database has foreign key inconsistencies: {fk_errors}"

    cursor.execute("PRAGMA journal_mode;")
    j_mode = cursor.fetchone()[0]
    assert j_mode.lower() == "wal", f"Expected WAL journal mode, got {j_mode}"
    conn.close()


def test_phase_v_evidence_cryptographic_integrity(db_session: Session):
    """Verify 100% cryptographic SHA-256 match across all FindingEvidence payloads."""
    evidence_records = db_session.query(FindingEvidence).all()
    assert len(evidence_records) == 444

    verified_count = 0
    for ev in evidence_records:
        assert ev.payload_data is not None, f"FindingEvidence {ev.id} has null payload_data!"
        assert ev.sha256_hash is not None, f"FindingEvidence {ev.id} has null sha256_hash!"

        calc_hash = hashlib.sha256(ev.payload_data.encode("utf-8")).hexdigest()
        assert calc_hash == ev.sha256_hash, f"SHA-256 mismatch for evidence {ev.id}!"
        verified_count += 1

    assert verified_count == 444


def test_phase_v_finding_quality_csv_structure_and_deduplication():
    """Verify structure, scoring range, and deduplication logic of PHASE_V_FINDING_DATABASE_QUALITY.csv."""
    csv_path = Path("PHASE_V_FINDING_DATABASE_QUALITY.csv")
    assert csv_path.exists()

    with open(csv_path, mode="r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    assert len(rows) == 1009, f"Expected 1,009 rows in quality CSV, found {len(rows)}"

    canonical_count = 0
    duplicate_count = 0
    tier_counts = {}

    for row in rows:
        assert "Finding ID" in row
        assert "Target ID" in row
        assert "Finding Quality Score" in row
        assert "Quality Tier" in row
        assert "Is Duplicate Row" in row
        assert "Canonical Finding ID" in row

        score = int(row["Finding Quality Score"])
        assert 0 <= score <= 100, f"Quality score out of range (0-100): {score}"

        tier = row["Quality Tier"]
        tier_counts[tier] = tier_counts.get(tier, 0) + 1

        if row["Is Duplicate Row"].strip().lower() == "false":
            canonical_count += 1
            assert row["Canonical Finding ID"] == row["Finding ID"]
        else:
            duplicate_count += 1
            assert row["Canonical Finding ID"] != ""

    assert canonical_count == 165, f"Expected 165 canonical findings, got {canonical_count}"
    assert duplicate_count == 844, f"Expected 844 duplicate crawl findings, got {duplicate_count}"
    assert canonical_count + duplicate_count == 1009

    expected_tiers = {
        "HIGH_CONFIDENCE",
        "ACCEPTABLE",
        "NEEDS_TRIAGE",
        "POOR_SIGNAL",
    }
    for t in tier_counts:
        assert t in expected_tiers, f"Unexpected quality tier: {t}"


def test_phase_v_ground_truth_benchmark_csv_integrity():
    """Verify 48 ground truth benchmark cases across 4 cohorts covering all 12 engines."""
    csv_path = Path("PHASE_V_GROUND_TRUTH_BENCHMARK.csv")
    assert csv_path.exists()

    with open(csv_path, mode="r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    assert len(rows) == 48, f"Expected 48 benchmark records, found {len(rows)}"

    cohorts = set()
    engines = set()

    for row in rows:
        assert "Test Case ID" in row
        assert "Engine" in row
        assert "Dataset Category" in row
        assert "Expected Finding / Outcome" in row
        assert "Observed Output" in row

        cohorts.add(row["Dataset Category"])
        engines.add(row["Engine"])

    expected_cohorts = {
        "CONTROLLED_POSITIVE",
        "CONTROLLED_NEGATIVE",
        "REAL_WORLD_OBSERVATION",
        "MANUAL_REVIEW_EXAMPLE",
    }
    assert cohorts == expected_cohorts, f"Cohort set mismatch: {cohorts}"
    assert len(engines) == 12, f"Expected all 12 engines represented, found {len(engines)}"


def test_phase_v_controlled_lab_fixtures():
    """Verify controlled lab HTML templates contain strictly expected structural security and quality markers."""
    # 1. Compliant Fixture: must contain security elements, valid alt, proper form labels, and DPO disclosure
    assert "ProofHunt X Official Controlled Laboratory Logo" in HTML_COMPLIANT
    assert 'for="researcher_email"' in HTML_COMPLIANT
    assert "grievance@proofhuntx.local" in HTML_COMPLIANT
    assert "security.txt" in HTML_COMPLIANT

    # 2. Vulnerable Fixture: unhardened demo containing eval, exposed directories, dead links
    assert "Insecure Storefront" in HTML_VULNERABLE
    assert "insecure-http-destination.local" in HTML_VULNERABLE
    assert '<img src="/non-existent-logo.png">' in HTML_VULNERABLE
    assert "/non-existent-page-404" in HTML_VULNERABLE

    # 3. Accessibility Fixture: missing form labels and missing image alt tags
    assert 'name="unlabelled_field"' in HTML_A11Y
    assert "insufficient color contrast" in HTML_A11Y

    # 4. SEO Fixture: duplicate H1 and missing canonical tags
    assert "Duplicate H1" in HTML_SEO_DEFECTS
    assert 'rel="canonical"' not in HTML_SEO_DEFECTS

    # 5. Broken Links Fixture: deliberate 404 targets and malformed URLs
    assert "/non-existent-page-404" in HTML_BROKEN_LINKS
    assert "missing-style.css" in HTML_BROKEN_LINKS


def test_phase_v_backup_file_exists_and_valid():
    """Verify the binary backup file exists, is valid SQLite, and passes integrity checks."""
    backup_file = Path("data/backups/proofhuntx_backup_phase_v.db")
    assert backup_file.exists(), "Backup file data/backups/proofhuntx_backup_phase_v.db missing!"
    assert backup_file.stat().st_size > 5_000_000, f"Backup file too small: {backup_file.stat().st_size} bytes"

    conn = sqlite3.connect(str(backup_file))
    cur = conn.cursor()
    cur.execute("PRAGMA integrity_check;")
    res = cur.fetchall()
    assert res == [("ok",)], f"Backup integrity check failed: {res}"

    cur.execute("SELECT count(1) FROM findings;")
    count = cur.fetchone()[0]
    assert count == 1009, f"Backup contains {count} findings, expected 1009"
    conn.close()


def test_phase_v_safety_guardrails_and_submission_status(db_session: Session):
    """Verify zero automated outbound communication and manual operator approval enforcement."""
    submissions = db_session.query(Submission).all()
    assert len(submissions) == 2, f"Expected 2 submissions, found {len(submissions)}"

    for sub in submissions:
        assert sub.status == "DRAFT", f"Submission {sub.id} is not in DRAFT status: {sub.status}"
        assert sub.notes is not None
        assert "researcher review" in sub.notes.lower() or "draft saved" in sub.notes.lower()
