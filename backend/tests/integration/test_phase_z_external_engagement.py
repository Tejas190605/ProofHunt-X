"""
Phase Z Integration & Regression Test Suite:
Validates 10-point Program Authorization Dossiers, 8 authorization states,
external pilot gating, Lab vs External analytics separation, 5 external report templates,
Portfolio Lab isolation, SQLite Backup/Restore verification, and production DB invariants.
All mutating tests run exclusively against isolated `tmp_path` SQLite databases.
"""
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import get_db
from app.main import app
from app.models import Base, Target, Finding, FindingEvidence, ProgramAuthorizationDossier
from app.models.enums import (
    AuthorizationStatus,
    AuditType,
    FindingSeverity,
    FindingStatus,
    ProgramAuthorizationStatus,
    ReportFormat,
    ReportTemplate,
)
from app.services.assessment_category_service import DomainSeparationError
from app.services.external_engagement_service import ExternalEngagementService
from app.services.report_generator import ReportGeneratorService


@pytest.fixture
def isolated_client(tmp_path: Path):
    db_file = tmp_path / "phase_z_test.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def _override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    with TestClient(app) as client:
        yield client, TestingSession, db_file
    app.dependency_overrides.clear()
    engine.dispose()


def _base_program_payload(domain: str = "example-vdp.org") -> dict:
    return {
        "organization_name": "Example VDP Org",
        "official_domain": domain,
        "program_name": "Example VDP",
        "platform": "Direct VDP",
        "program_type": "VDP",
        "program_url": f"https://{domain}/security",
        "policy_url": f"https://{domain}/security/policy",
        "security_txt_url": f"https://{domain}/.well-known/security.txt",
        "reporting_channel": f"mailto:security@{domain}",
        "in_scope_assets": f"{domain}, api.{domain}",
        "out_of_scope_assets": "DoS, social engineering, missing headers",
        "permitted_testing_methods": "Manual low-impact verification on test accounts",
        "prohibited_activities": "Automated scanners, customer data access",
        "rate_limit_spec": "<= 5 req/sec manual",
        "data_handling_restrictions": "No PII extraction",
        "safe_harbor_conditions": "Explicit good-faith safe harbor clause",
        "safe_harbor_verified": True,
        "authorization_status": ProgramAuthorizationStatus.PASSIVE_ONLY.value,
        "human_operator_approved": False,
    }


def test_01_program_authorization_10_point_dossier_and_8_statuses(isolated_client):
    client, _, _ = isolated_client

    # Create dossier at PASSIVE_ONLY (9/10 points complete, pending Gate #10 human sign-off)
    r_create = client.post("/api/v1/engagements/programs", json=_base_program_payload("alpha-vdp.org"))
    assert r_create.status_code == 201
    data = r_create.json()["data"]
    dossier_id = data["dossier_id"]
    assert data["effective_status"] == ProgramAuthorizationStatus.PASSIVE_ONLY.value
    assert data["completed_points"] == 9
    assert data["active_testing_permitted"] is False
    assert data["missing_points"] == ["human_operator_approval"]

    # Attempt to jump to ACTIVE_TESTING_PERMITTED without human approval -> blocked 400
    r_denied = client.post(
        f"/api/v1/engagements/programs/{dossier_id}/transition",
        json={"new_status": "ACTIVE_TESTING_PERMITTED", "actor": "tester", "human_operator_approved": False},
    )
    assert r_denied.status_code == 400

    # Ambiguous wording -> fail-closed downgrade to ADDITIONAL_PERMISSION_REQUIRED
    r_ambig = client.post(
        f"/api/v1/engagements/programs/{dossier_id}/transition",
        json={
            "new_status": "SCOPE_CONFIRMED",
            "actor": "lead_researcher",
            "ambiguous_policy_wording": True,
            "clarification_notes": "Subdomain wildcard wording ambiguous",
        },
    )
    assert r_ambig.status_code == 200
    assert r_ambig.json()["data"]["effective_status"] == ProgramAuthorizationStatus.ADDITIONAL_PERMISSION_REQUIRED.value

    # Clear ambiguity & sign Gate #10 -> ACTIVE_TESTING_PERMITTED
    r_ok = client.post(
        f"/api/v1/engagements/programs/{dossier_id}/transition",
        json={
            "new_status": "ACTIVE_TESTING_PERMITTED",
            "actor": "lead_researcher",
            "human_operator_approved": True,
            "ambiguous_policy_wording": False,
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["data"]["completed_points"] == 10
    assert r_ok.json()["data"]["active_testing_permitted"] is True

    # Revoke authorization -> locks active testing out
    r_rev = client.post(
        f"/api/v1/engagements/programs/{dossier_id}/transition",
        json={"new_status": "AUTHORIZATION_REVOKED", "actor": "lead_researcher"},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["data"]["active_testing_permitted"] is False
    assert r_rev.json()["data"]["passive_observation_allowed"] is False


def test_02_external_pilot_gate_and_workstream_k_lab_isolation(isolated_client):
    client, SessionLocal, _ = isolated_client

    r_prog = client.post("/api/v1/engagements/programs", json=_base_program_payload("beta-vdp.org"))
    dossier_id = r_prog.json()["data"]["dossier_id"]

    # Inject a Controlled Lab dossier row directly to test strict Workstream K isolation
    db = SessionLocal()
    db.add(
        ProgramAuthorizationDossier(
            organization_name="Local Controlled Lab",
            official_domain="127.0.0.1",
            program_name="Controlled Lab Benchmark",
            program_url="http://127.0.0.1:8765/compliant",
            authorization_status=ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value,
            is_controlled_lab=True,
        )
    )
    db.commit()
    db.close()

    # Attempt ACTIVE_AUTHORIZED pilot without Gate #10 human sign-off -> HTTP 400
    r_active_fail = client.post(
        "/api/v1/engagements/pilots",
        json={"dossier_id": dossier_id, "engagement_mode": "ACTIVE_AUTHORIZED"},
    )
    assert r_active_fail.status_code == 400

    # Passive pilot succeeds and reports cleanly
    r_passive = client.post(
        "/api/v1/engagements/pilots",
        json={
            "dossier_id": dossier_id,
            "engagement_mode": "PASSIVE_ONLY",
            "pilot_outcome": "CLEAN_PASSIVE_BASELINE",
            "assets_inspected_count": 2,
            "reportable_vulnerabilities_count": 0,
            "summary": "Clean passive verification with zero unauthorized active probes.",
        },
    )
    assert r_passive.status_code == 201

    analytics = client.get("/api/v1/engagements/analytics").json()["data"]
    assert analytics["controlled_lab_excluded"] is True
    assert analytics["external_operational_metrics"]["programs_researched"] == 1
    assert analytics["external_operational_metrics"]["passive_pilot_engagements_completed"] == 1
    assert analytics["lab_isolation_check"]["lab_dossiers_excluded"] == 1


def test_03_workstream_e_five_external_report_templates_and_category_separation(isolated_client, tmp_path: Path, monkeypatch):
    _, SessionLocal, _ = isolated_client
    db = SessionLocal()
    monkeypatch.setattr(ReportGeneratorService, "get_reports_dir", classmethod(lambda cls: tmp_path / "reports"))

    target = Target(
        name="Example Authorized Org",
        domain="authorized.example",
        url="https://authorized.example",
        authorization_status=AuthorizationStatus.AUTHORIZED_VDP_POLICY.value,
        written_authorization_ref="VDP-AUTH-2026-01",
    )
    db.add(target)
    db.commit()

    finding = Finding(
        target_id=target.id,
        title="Reflected Input Echo Without Output Encoding",
        category="XSS_INPUT_HANDLING",
        audit_type=AuditType.SECURITY.value,
        severity=FindingSeverity.MEDIUM.value,
        status=FindingStatus.CONFIRMED.value,
        affected_url="https://authorized.example/search?q=probe",
        description="Response reflects test marker paired with Bearer secret_should_redact_123456789012345.",
        expected_behavior="Output should be HTML entity encoded.",
        actual_behavior="Test marker returned verbatim.",
        impact_analysis="Limited script execution risk in non-privileged context.",
        remediation_guidance="Apply context-aware HTML output encoding.",
    )
    db.add(finding)
    db.commit()

    templates = (
        ReportTemplate.HACKERONE_DISCLOSURE,
        ReportTemplate.BUGCROWD_DISCLOSURE,
        ReportTemplate.DIRECT_VDP_EMAIL,
        ReportTemplate.CERT_IN_REPORT,
        ReportTemplate.EXTERNAL_PORTAL_REPORT,
    )
    for tpl in templates:
        rep = ReportGeneratorService.compile_report(
            db=db,
            target=target,
            findings=[finding],
            template_type=tpl,
            output_format=ReportFormat.MARKDOWN,
            report_category="SECURITY_DISCLOSURE",
        )
        assert Path(rep.file_path).exists()
        assert "Severity Justification" in rep.content
        assert "Retesting Procedure" in rep.content
        assert "Researcher Contact Preferences" in rep.content
        assert "secret_should_redact_123456789012345" not in rep.content

    # Category A template must forbid commercial proposals
    with pytest.raises(DomainSeparationError):
        ReportGeneratorService.compile_report(
            db=db,
            target=target,
            findings=[finding],
            template_type=ReportTemplate.CERT_IN_REPORT,
            output_format=ReportFormat.MARKDOWN,
            includes_commercial_proposal=True,
        )
    db.close()


def test_04_workstream_j_portfolio_lab_separation_and_delivery_guard(isolated_client):
    client, SessionLocal, _ = isolated_client
    db = SessionLocal()
    ext_t = Target(name="External Site", domain="ext-portfolio.org", url="https://ext-portfolio.org")
    lab_t = Target(name="Lab Site", domain="127.0.0.1:8765", url="http://127.0.0.1:8765/compliant")
    db.add_all([ext_t, lab_t])
    db.commit()
    db.add(
        Finding(
            target_id=lab_t.id,
            title="Lab Sample Finding",
            category="SECURITY_HEADER",
            audit_type=AuditType.SECURITY.value,
            severity=FindingSeverity.LOW.value,
            status=FindingStatus.CONFIRMED.value,
            affected_url="http://127.0.0.1:8765/compliant",
            description="Controlled Lab finding should not inflate external portfolio metrics.",
        )
    )
    db.commit()
    db.close()

    res = client.get("/api/v1/portfolio?privacy_mode=anonymous").json()["data"]
    assert res["totals"]["targets_assessed"] == 1
    assert res["totals"]["raw_findings_count"] == 0
    assert res["controlled_lab_achievements"]["separated_from_external_metrics"] is True
    assert res["controlled_lab_achievements"]["lab_targets_count"] == 1
    assert res["controlled_lab_achievements"]["lab_findings_count"] == 1


def test_05_workstream_l_backup_restore_and_production_db_invariants(isolated_client, tmp_path: Path):
    client, SessionLocal, db_file = isolated_client
    db = SessionLocal()
    bkp = ExternalEngagementService.create_verified_backup(
        db=db,
        db_file_path=db_file,
        backup_phase="PRE_ENGAGEMENT",
        backups_dir=tmp_path / "backups",
    )
    restored = ExternalEngagementService.verify_backup_restore(
        db=db,
        record_id=bkp.id,
        temp_restore_dir=tmp_path / "restore_tmp",
    )
    assert restored["sha256_match"] is True
    assert restored["restore_verified"] is True
    assert restored["integrity_check"] == [("ok",)]
    db.close()

    resp = client.get("/api/v1/engagements/backups")
    assert resp.status_code == 200
    bkp_data = resp.json()["data"]
    assert len(bkp_data["backups"]) == 1
    assert bkp_data["security_privacy_audit"]["restore_verified_backups"] == 1
    assert "evidence_vault_summary" in bkp_data["security_privacy_audit"]

    # Verify authentic production DB invariants remain completely unpolluted
    con = sqlite3.connect("file:data/proofhuntx.db?mode=ro", uri=True)
    try:
        assert con.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert con.execute("PRAGMA foreign_key_check").fetchall() == []
        assert con.execute("SELECT version_num FROM alembic_version").fetchone()[0] in ("a1b2c3d4e5f6", "b2c3d4e5f6a7", "e8f9a0b1c2d3", "f9a0b1c2d3e4", "a0b1c2d3e4f5", "b1c2d3e4f5a6", "c2d3e4f5a6b7", "d3e4f5a6b7c8")
        assert con.execute("SELECT COUNT(*) FROM targets").fetchone()[0] == 96
        assert con.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1009
        assert con.execute("SELECT COUNT(*) FROM canonical_defects").fetchone()[0] == 165
        assert con.execute("SELECT COUNT(*) FROM finding_evidence").fetchone()[0] == 444
        assert con.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 10
        assert con.execute("SELECT COUNT(*) FROM submissions").fetchone()[0] == 2
        assert con.execute("SELECT COUNT(*) FROM program_authorization_dossiers").fetchone()[0] >= 18
        assert con.execute("SELECT COUNT(*) FROM external_engagements").fetchone()[0] >= 1
        assert con.execute("SELECT COUNT(*) FROM backup_audit_records WHERE restore_verified = 1").fetchone()[0] >= 2
    finally:
        con.close()
