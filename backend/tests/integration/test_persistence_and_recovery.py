"""Database Persistence and Recovery Test Suite for ProofHunt X.

Verifies:
1. Complete lifecycle record creation across all entities:
   - Target -> Investigation -> Finding -> Evidence -> Report -> Submission -> Response -> Reward.
2. Persistence verification: closing DB connection, resetting session, re-opening DB, verifying all records.
3. Backup test:
   - Creating a backup using the backup utility.
   - Inspecting backup manifest and verifying SHA-256 integrity.
   - Restoring into a controlled isolated test directory (non-destructive).
   - Verifying restored record counts, evidence file hashes, and SQLite foreign key constraints.
"""
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models.enums import (
    TargetStatus, ScopeType, InvestigationStatus, AuditType,
    FindingSeverity, FindingStatus, ValidationStatus,
    ReportFormat, ReportStatus, ReportTemplate,
    SubmissionStatus, SubmissionMethod, PaymentStatus, RewardType
)
from app.models.target import Target
from app.models.investigation import Investigation
from app.models.finding import Finding, FindingEvidence, ValidationResult
from app.models.report import Report
from app.models.submission import Submission, SubmissionResponse, RewardRecognition
from app.utils.backup import calculate_sha256, create_backup, verify_backup, restore_backup


@pytest.fixture
def persistence_test_env():
    """Create a temporary isolated test environment with fresh SQLite DB and evidence vault."""
    temp_dir = Path(tempfile.mkdtemp(prefix="proofhuntx_persist_test_"))
    data_dir = temp_dir / "data"
    evidence_dir = data_dir / "evidence"
    data_dir.mkdir(parents=True, exist_ok=True)
    evidence_dir.mkdir(parents=True, exist_ok=True)

    db_path = data_dir / "proofhuntx.db"
    db_url = f"sqlite:///{db_path}"

    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)

    yield {
        "root": temp_dir,
        "data": data_dir,
        "evidence": evidence_dir,
        "db_path": db_path,
        "db_url": db_url,
        "engine": engine,
        "Session": Session,
    }

    engine.dispose()
    shutil.rmtree(temp_dir, ignore_errors=True)


def test_database_persistence_across_sessions(persistence_test_env):
    """Test full entity creation, session teardown, reconnection, and verification."""
    env = persistence_test_env
    Session = env["Session"]

    # 1. Target creation
    db = Session()
    target = Target(
        name="Persistence Target",
        url="https://persistence-test.org",
        domain="persistence-test.org",
        status=TargetStatus.ACTIVE.value,
        scope_type=ScopeType.IN_SCOPE.value,
    )
    db.add(target)
    db.commit()
    target_id = target.id

    # 2. Investigation creation
    investigation = Investigation(
        target_id=target_id,
        name="Automated persistence investigation run",
        status=InvestigationStatus.COMPLETED.value,
        summary="Complete investigation run covering security headers",
    )
    db.add(investigation)
    db.commit()
    investigation_id = investigation.id

    # 3. Findings generation
    finding = Finding(
        target_id=target_id,
        investigation_id=investigation_id,
        audit_type=AuditType.SECURITY.value,
        title="Missing Content-Security-Policy Header",
        category="Security Headers",
        severity=FindingSeverity.MEDIUM.value,
        status=FindingStatus.CONFIRMED.value,
        affected_url="https://persistence-test.org/",
        description="The target website lacks a CSP header.",
        reproduction_steps="1. Send GET request to target root.\n2. Inspect response headers.",
    )
    db.add(finding)
    db.commit()
    finding_id = finding.id

    val_res = ValidationResult(
        finding_id=finding_id,
        status=ValidationStatus.REPRODUCED.value,
        automated_reproduction=True,
        reproduction_output="Verified CSP is absent from headers",
    )
    db.add(val_res)
    db.commit()

    # 4. Attach evidence (create actual file in evidence vault)
    target_ev_dir = env["evidence"] / target_id
    target_ev_dir.mkdir(parents=True, exist_ok=True)
    test_evidence_file = target_ev_dir / "headers_proof.txt"
    test_evidence_file.write_text("HTTP/1.1 200 OK\nServer: nginx\nContent-Type: text/html\n")
    ev_sha256 = calculate_sha256(test_evidence_file)

    evidence = FindingEvidence(
        finding_id=finding_id,
        target_id=target_id,
        evidence_type="HTTP_RESPONSE_METADATA",
        file_path=str(test_evidence_file),
        sha256_hash=ev_sha256,
        caption="HTTP response headers without CSP",
    )
    db.add(evidence)
    db.commit()
    evidence_id = evidence.id

    # 5. Generate report
    report = Report(
        target_id=target_id,
        title="Persistence Security Audit Report",
        format=ReportFormat.MARKDOWN.value,
        template_type=ReportTemplate.TECHNICAL_AUDIT.value,
        status=ReportStatus.GENERATED.value,
        content="# Security Report\nMissing CSP",
    )
    db.add(report)
    db.commit()
    report_id = report.id

    # 6. Create submission
    submission = Submission(
        target_id=target_id,
        finding_id=finding_id,
        report_id=report_id,
        destination="security@persistence-test.org",
        submission_method=SubmissionMethod.EMAIL.value,
        status=SubmissionStatus.ACKNOWLEDGED.value,
    )
    db.add(submission)
    db.commit()
    submission_id = submission.id

    # 7. Record vendor response
    response = SubmissionResponse(
        submission_id=submission_id,
        responder_name="Security Team",
        response_date=datetime.now(timezone.utc),
        message="Report received and triaged as valid medium severity issue.",
    )
    db.add(response)
    db.commit()
    response_id = response.id

    # 8. Record confirmed reward / recognition
    reward = RewardRecognition(
        submission_id=submission_id,
        reward_type=RewardType.BOUNTY_CASH.value,
        monetary_amount=250.00,
        currency="USD",
        payment_status=PaymentStatus.PAID.value,
        is_confirmed=True,
        awarded_at=datetime.now(timezone.utc),
        hall_of_fame_url="https://persistence-test.org/hof",
        acknowledgement_details="Awarded $250 bounty for missing CSP analysis.",
    )
    db.add(reward)
    db.commit()
    reward_id = reward.id

    # Explicitly close and dispose database session and engine (simulating shutdown)
    db.close()
    env["engine"].dispose()

    # 9. RE-OPEN DATABASE (Simulating application restart)
    new_engine = create_engine(env["db_url"], connect_args={"check_same_thread": False})
    NewSession = sessionmaker(bind=new_engine)
    new_db = NewSession()

    # 10. VERIFY ALL RECORDS PERSISTED INTACT
    restored_target = new_db.query(Target).filter_by(id=target_id).first()
    assert restored_target is not None
    assert restored_target.name == "Persistence Target"
    assert restored_target.domain == "persistence-test.org"

    restored_inv = new_db.query(Investigation).filter_by(id=investigation_id).first()
    assert restored_inv is not None
    assert restored_inv.target_id == target_id

    restored_finding = new_db.query(Finding).filter_by(id=finding_id).first()
    assert restored_finding is not None
    assert restored_finding.title == "Missing Content-Security-Policy Header"
    assert restored_finding.severity == FindingSeverity.MEDIUM.value

    restored_ev = new_db.query(FindingEvidence).filter_by(id=evidence_id).first()
    assert restored_ev is not None
    assert restored_ev.sha256_hash == ev_sha256
    assert Path(restored_ev.file_path).exists()

    restored_report = new_db.query(Report).filter_by(id=report_id).first()
    assert restored_report is not None
    assert restored_report.title == "Persistence Security Audit Report"

    restored_sub = new_db.query(Submission).filter_by(id=submission_id).first()
    assert restored_sub is not None
    assert restored_sub.status == SubmissionStatus.ACKNOWLEDGED.value

    restored_resp = new_db.query(SubmissionResponse).filter_by(id=response_id).first()
    assert restored_resp is not None
    assert restored_resp.responder_name == "Security Team"

    restored_reward = new_db.query(RewardRecognition).filter_by(id=reward_id).first()
    assert restored_reward is not None
    assert restored_reward.monetary_amount == 250.00
    assert restored_reward.payment_status == PaymentStatus.PAID.value
    assert restored_reward.is_confirmed is True

    new_db.close()
    new_engine.dispose()


def test_isolated_backup_and_recovery_verification(persistence_test_env):
    """Test creating backup, verifying manifest, restoring in separate test environment."""
    env = persistence_test_env
    workspace_root = env["root"]

    # Populate sample target and evidence
    db = env["Session"]()
    t = Target(name="Backup Target", url="https://backup-verify.org", domain="backup-verify.org")
    db.add(t)
    db.commit()
    t_id = t.id

    f = Finding(
        target_id=t_id,
        title="Test Finding",
        category="Functional",
        severity=FindingSeverity.LOW.value,
        description="Functional issue detected during test run",
        affected_url="https://backup-verify.org/test",
    )
    db.add(f)
    db.commit()

    ev_dir = env["evidence"] / t_id
    ev_dir.mkdir(parents=True, exist_ok=True)
    sample_file = ev_dir / "sample_screenshot.png"
    sample_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRtest")
    file_sha256 = calculate_sha256(sample_file)

    fe = FindingEvidence(finding_id=f.id, evidence_type="BROWSER_SCREENSHOT", file_path=str(sample_file), sha256_hash=file_sha256)
    db.add(fe)
    db.commit()
    db.close()
    env["engine"].dispose()

    # 1. Create backup
    backup_path = create_backup(workspace_root)
    assert backup_path.exists()

    # 2. Inspect and verify manifest
    manifest_file = backup_path / "backup_manifest.json"
    assert manifest_file.exists()
    assert verify_backup(backup_path) is True

    # 3. Restore into controlled isolated test environment
    isolated_restore_root = Path(tempfile.mkdtemp(prefix="proofhuntx_isolated_restore_"))
    try:
        restore_success = restore_backup(isolated_restore_root, backup_path)
        assert restore_success is True

        # 4. Verify restored record counts and foreign keys via SQLite PRAGMA
        restored_db_path = isolated_restore_root / "data" / "proofhuntx.db"
        assert restored_db_path.exists()

        conn = sqlite3.connect(str(restored_db_path))
        cur = conn.cursor()

        # Check SQLite integrity
        cur.execute("PRAGMA integrity_check;")
        assert cur.fetchone()[0] == "ok"

        # Check foreign keys
        cur.execute("PRAGMA foreign_key_check;")
        fk_violations = cur.fetchall()
        assert len(fk_violations) == 0

        # Check table counts
        cur.execute("SELECT count(*) FROM targets;")
        assert cur.fetchone()[0] >= 1

        cur.execute("SELECT count(*) FROM findings;")
        assert cur.fetchone()[0] >= 1

        cur.execute("SELECT count(*) FROM finding_evidence;")
        assert cur.fetchone()[0] >= 1

        conn.close()

        # 5. Verify restored evidence file hash
        restored_evidence_file = isolated_restore_root / "data" / "evidence" / t_id / "sample_screenshot.png"
        assert restored_evidence_file.exists()
        assert calculate_sha256(restored_evidence_file) == file_sha256

    finally:
        shutil.rmtree(isolated_restore_root, ignore_errors=True)
