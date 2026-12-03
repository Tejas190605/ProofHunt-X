"""
Unit and Integration Tests for ProofHunt X Evidence Management System & Local Vault.
Tests file integrity, retrieval, associations, export functionality, and sensitive data redaction.
"""
import os
import json
import zipfile
from pathlib import Path
import pytest
from sqlalchemy.orm import Session

from app.models import Target, Finding, FindingEvidence
from app.models.enums import EvidenceType, EvidenceIntegrityStatus
from app.services.evidence_vault import EvidenceVaultService


def test_sensitive_data_sanitization():
    """Verifies that passwords, API keys, Bearer tokens, and session cookies are redacted."""
    sensitive_dict = {
        "user": "admin",
        "password": "SuperSecretPassword123!",
        "api_token": "sk-1234567890abcdef1234567890abcdef",
        "authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.dummy",
        "cookie": "sessionid=xyz987654321; secure; HttpOnly",
        "safe_field": "public_data",
    }
    cleaned = EvidenceVaultService.sanitize_payload(sensitive_dict)

    assert cleaned["user"] == "admin"
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["api_token"] == "[REDACTED]"
    assert cleaned["authorization"] == "Bearer [REDACTED]"
    assert "xyz987654321" not in cleaned["cookie"]
    assert "sessionid=[REDACTED]" in cleaned["cookie"]
    assert cleaned["safe_field"] == "public_data"


def test_file_storage_and_collision_prevention(db_session: Session):
    """Verifies organized directory storage, SHA-256 calculation, and collision handling."""
    target = Target(name="Vault Target", domain="vault.example.com", status="ACTIVE")
    db_session.add(target)
    db_session.commit()
    db_session.refresh(target)

    content = b"Binary screenshot data for ProofHunt X test"
    ev1 = EvidenceVaultService.store_file(
        db=db_session,
        target_id=target.id,
        finding_id=None,
        evidence_type="SCREENSHOT",
        file_bytes=content,
        content_type="image/png",
        extension="png",
        caption="First Screenshot",
    )

    assert ev1.id is not None
    assert ev1.file_path is not None
    assert Path(ev1.file_path).exists()
    assert ev1.file_size_bytes == len(content)
    assert ev1.sha256_hash == EvidenceVaultService.calculate_sha256(content)
    assert ev1.integrity_status == EvidenceIntegrityStatus.INTACT.value

    # Store identical second file: collision prevention ensures unique path
    ev2 = EvidenceVaultService.store_file(
        db=db_session,
        target_id=target.id,
        finding_id=None,
        evidence_type="SCREENSHOT",
        file_bytes=content,
        content_type="image/png",
        extension="png",
        caption="Second Screenshot",
    )
    assert ev2.id != ev1.id
    assert ev2.file_path != ev1.file_path
    assert Path(ev2.file_path).exists()


def test_file_integrity_verification_lifecycle(db_session: Session):
    """Verifies detection of INTACT, CORRUPTED, and MISSING evidence files."""
    target = Target(name="Integrity Target", domain="integrity.example.com", status="ACTIVE")
    db_session.add(target)
    db_session.commit()
    db_session.refresh(target)

    original_bytes = b"Original uncorrupted test file bytes"
    ev = EvidenceVaultService.store_file(
        db=db_session,
        target_id=target.id,
        finding_id=None,
        evidence_type="HTML_EXCERPT",
        file_bytes=original_bytes,
        content_type="text/html",
        extension="html",
        caption="Integrity Test File",
    )

    # 1. Test INTACT state
    res1 = EvidenceVaultService.verify_evidence_integrity(db_session, ev.id)
    assert res1["status"] == EvidenceIntegrityStatus.INTACT.value
    assert res1["file_missing"] is False
    assert res1["actual_hash"] == ev.sha256_hash

    # 2. Test CORRUPTED state (tampering with file on disk)
    with open(ev.file_path, "wb") as f:
        f.write(b"Tampered and modified bytes!")

    res2 = EvidenceVaultService.verify_evidence_integrity(db_session, ev.id)
    assert res2["status"] == EvidenceIntegrityStatus.CORRUPTED.value
    assert res2["file_missing"] is False
    assert res2["actual_hash"] != ev.sha256_hash

    # 3. Test MISSING state (file removed from disk)
    Path(ev.file_path).unlink()

    res3 = EvidenceVaultService.verify_evidence_integrity(db_session, ev.id)
    assert res3["status"] == EvidenceIntegrityStatus.MISSING.value
    assert res3["file_missing"] is True


def test_batch_integrity_audit(db_session: Session):
    """Verifies batch auditing across the vault."""
    target = Target(name="Batch Audit Target", domain="batch.example.com", status="ACTIVE")
    db_session.add(target)
    db_session.commit()
    db_session.refresh(target)

    # Create 1 intact, 1 missing
    ev_intact = EvidenceVaultService.store_file(
        db=db_session,
        target_id=target.id,
        finding_id=None,
        evidence_type="HTTP_REQUEST",
        file_bytes=b"GET /api HTTP/1.1",
        content_type="text/plain",
        extension="txt",
    )

    ev_missing = EvidenceVaultService.store_file(
        db=db_session,
        target_id=target.id,
        finding_id=None,
        evidence_type="HTTP_RESPONSE",
        file_bytes=b"HTTP/1.1 200 OK",
        content_type="text/plain",
        extension="txt",
    )
    Path(ev_missing.file_path).unlink()  # simulate file loss

    report = EvidenceVaultService.verify_all_evidence(db_session, target_id=target.id)
    assert report["total_checked"] == 2
    assert report["intact_count"] == 1
    assert report["missing_count"] == 1
    assert report["corrupted_count"] == 0


def test_evidence_package_export(db_session: Session, tmp_path: Path):
    """Verifies zip packaging with manifest.json and CHECKSUMS.sha256."""
    target = Target(name="Export Target", domain="export.example.com", status="ACTIVE")
    db_session.add(target)
    db_session.commit()
    db_session.refresh(target)

    finding = Finding(
        target_id=target.id,
        audit_type="SECURITY",
        category="XSS",
        title="Reflected XSS",
        description="Test Finding",
        affected_url="https://export.example.com/search",
    )
    db_session.add(finding)
    db_session.commit()
    db_session.refresh(finding)

    # Store 2 artifacts
    ev1 = EvidenceVaultService.store_file(
        db=db_session,
        target_id=target.id,
        finding_id=finding.id,
        evidence_type="SCREENSHOT",
        file_bytes=b"\x89PNG\r\n\x1a\nFakePngBytes",
        content_type="image/png",
        extension="png",
        caption="XSS Alert Box",
    )

    ev2 = EvidenceVaultService.store_metadata(
        db=db_session,
        target_id=target.id,
        finding_id=finding.id,
        evidence_type="SCANNER_OUTPUT",
        metadata_dict={"tool": "ProofHuntX", "details": "Safe payload reflected"},
        caption="Scanner Trace",
    )

    zip_dest = str(tmp_path / "test_package.zip")
    exported_zip = EvidenceVaultService.export_evidence_package(
        db=db_session,
        target_id=target.id,
        finding_id=finding.id,
        output_zip_path=zip_dest,
    )

    assert Path(exported_zip).exists()
    assert zipfile.is_zipfile(exported_zip)

    with zipfile.ZipFile(exported_zip, "r") as zf:
        namelist = zf.namelist()
        assert "manifest.json" in namelist
        assert "CHECKSUMS.sha256" in namelist

        # Inspect manifest
        manifest_raw = zf.read("manifest.json").decode("utf-8")
        manifest = json.loads(manifest_raw)
        assert manifest["package_format"] == "ProofHuntX-EvidenceVault-v1"
        assert manifest["total_items"] == 2
        assert len(manifest["artifacts"]) == 2

        # Inspect checksums file
        checksums = zf.read("CHECKSUMS.sha256").decode("utf-8")
        assert ev1.sha256_hash in checksums
        assert ev2.sha256_hash in checksums

