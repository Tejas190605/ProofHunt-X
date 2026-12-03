"""
ProofHunt X — Phase Y Operational Readiness, Recovery, Delivery & Portfolio Integration Suite (`v2.3.0`).
All mutating tests run in strict isolation (`in-memory SQLite` + `tmp_path` + `app.dependency_overrides[get_db]`);
production `data/proofhuntx.db` baseline invariants (96/1009/165/444/10/2) are verified read-only.
"""
import asyncio
import csv
import hashlib
import shutil
import sqlite3
import tempfile
import threading
import zipfile
from datetime import datetime, timezone, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.database import Base, SessionLocal, get_db
from app.lab.lab_database import create_lab_session_factory
from app.main import app
from app.models import (
    Finding,
    FindingEvidence,
    Report,
    RewardRecognition,
    Submission,
    Target,
)
from app.models.enums import (
    AuditType,
    AuthorizationClassification,
    AuthorizationStatus,
    EvidenceClassification,
    FindingSeverity,
    FindingStatus,
    PaymentStatus,
    ProgramEligibilityClass,
    RewardType,
    SubmissionStatus,
)
from app.services.authorization_governance_service import AuthorizationScopeViolation
from app.services.authorization_readiness_service import AuthorizationReadinessService
from app.services.canonical_finding_service import CanonicalFindingService
from app.services.delivery_workflow_service import DeliveryWorkflowService
from app.services.detector_evaluation_service import DetectorEvaluationService
from app.services.disclosure_tracking_service import DisclosureTrackingService
from app.services.evidence_intelligence_service import EvidenceIntelligenceService, SensitiveDataRedactor
from app.services.evidence_recovery_service import EvidenceRecoveryService
from app.services.organization_intelligence_service import OrganizationIntelligenceService
from app.services.researcher_portfolio_service import ResearcherPortfolioService
from scripts.controlled_lab_server import ControlledLabHandler, ReusableTCPServer


FULL_CHECKLIST = {
    "scope_verified": True,
    "vdp_safe_harbor_checked": True,
    "rate_limit_confirmed": True,
    "excluded_paths_reviewed": True,
    "non_destructive_pledge": True,
    "reporting_channel_verified": True,
    "emergency_stop_defined": True,
}


@pytest.fixture(scope="function")
def isolated_api(tmp_path: Path):
    engine = create_engine(
        "sqlite:///:memory:",
        echo=False,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Sess = sessionmaker(bind=engine)
    db = Sess()

    def override_get_db():
        try:
            yield db
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    orig_ev = settings.EVIDENCE_DIR
    orig_rep = settings.REPORTS_DIR
    settings.EVIDENCE_DIR = str(tmp_path / "evidence")
    settings.REPORTS_DIR = str(tmp_path / "reports")
    try:
        yield TestClient(app), db, tmp_path
    finally:
        settings.EVIDENCE_DIR = orig_ev
        settings.REPORTS_DIR = orig_rep
        app.dependency_overrides.clear()
        db.close()
        Base.metadata.drop_all(engine)


@pytest.fixture(scope="module")
def ephemeral_lab():
    srv = ReusableTCPServer(("127.0.0.1", 0), ControlledLabHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# Workstream A: 7-Tier Authorization Readiness, Non-Promotion & Policy Hash
# ---------------------------------------------------------------------------
def test_01_authorization_7_tier_onboarding_expiry_and_policy_hash(isolated_api):
    client, db, _ = isolated_api
    now = datetime.now(timezone.utc)

    t_vdp = Target(name="VDP Pilot", domain="vdp-pilot.example.org", url="https://vdp-pilot.example.org")
    t_exp = Target(
        name="Expired Target",
        domain="expired.example.org",
        url="https://expired.example.org",
        authorization_status=AuthorizationStatus.AUTHORIZED_VDP_POLICY.value,
        authorized_until=now - timedelta(days=1),
        human_approved_by="tejas_operator",
        written_authorization_ref="https://expired.example.org/vdp",
    )
    t_oos = Target(
        name="Out of Scope Org",
        domain="oos.example.org",
        url="https://oos.example.org",
        scope_type="OUT_OF_SCOPE",
    )
    db.add_all([t_vdp, t_exp, t_oos])
    db.commit()
    db.refresh(t_vdp)

    # security.txt discovery NEVER promotes authorization_status or active permission
    sec_res = AuthorizationReadinessService.record_security_txt_discovery(
        db, t_vdp.id, "https://vdp-pilot.example.org/security", "https://vdp-pilot.example.org/.well-known/security.txt", "Contact: mailto:sec@example.org"
    )
    assert sec_res["legacy_authorization_status"] == AuthorizationStatus.UNAUTHORIZED_PASSIVE_ONLY.value
    assert sec_res["active_testing_allowed"] is False

    # Incomplete checklist blocked via API
    bad_onboard = client.post(
        f"/api/v1/targets/{t_vdp.id}/authorization/onboard",
        json={
            "authorization_classification": AuthorizationClassification.VDP_RESEARCH_AUTHORIZED.value,
            "approved_by": "tejas_operator",
            "written_authorization_ref": "https://vdp-pilot.example.org/security",
            "checklist": {**FULL_CHECKLIST, "non_destructive_pledge": False},
        },
    )
    assert bad_onboard.status_code == 400

    # Complete human onboarding + policy SHA-256 baseline
    ok_onboard = client.post(
        f"/api/v1/targets/{t_vdp.id}/authorization/onboard",
        json={
            "authorization_classification": AuthorizationClassification.VDP_RESEARCH_AUTHORIZED.value,
            "approved_by": "tejas_operator",
            "written_authorization_ref": "https://vdp-pilot.example.org/security",
            "emergency_stop_contact": "security@vdp-pilot.example.org",
            "in_scope_assets": ["https://vdp-pilot.example.org/*"],
            "out_of_scope_assets": ["/admin"],
            "permitted_methods": ["PASSIVE_INSPECTION"],
            "authorized_until": (now + timedelta(days=30)).isoformat(),
            "safe_harbor": True,
            "safe_harbor_excerpt": "Safe harbor applies to good-faith research.",
            "policy_text": "Original VDP Policy v1 text",
            "checklist": FULL_CHECKLIST,
        },
    )
    assert ok_onboard.status_code == 200
    assert ok_onboard.json()["data"]["authorization_classification"] == "VDP_RESEARCH_AUTHORIZED"
    assert ok_onboard.json()["data"]["active_testing_allowed"] is True

    # Policy hash drift triggers policy_change_detected and disables active_testing_allowed until re-review
    drift = client.post(
        f"/api/v1/targets/{t_vdp.id}/authorization/check-policy-hash",
        json={"policy_text": "Modified VDP Policy v2 prohibiting subdomains"},
    )
    assert drift.status_code == 200
    assert drift.json()["data"]["policy_change_detected"] is True

    history = client.get(f"/api/v1/targets/{t_vdp.id}/authorization/history").json()["data"]
    assert len(history) >= 3  # security.txt discovery + onboard + hash drift

    # Expired & Out-of-scope classification checks
    assert AuthorizationReadinessService.classify_target(t_exp)["authorization_classification"] == "EXPIRED_AUTHORIZATION"
    assert AuthorizationReadinessService.classify_target(t_exp)["active_testing_allowed"] is False
    assert AuthorizationReadinessService.classify_target(t_oos)["authorization_classification"] == "OUT_OF_SCOPE"


# ---------------------------------------------------------------------------
# Workstream B & D: 7-Tier Evidence Classification, Recovery & Secret Scan
# ---------------------------------------------------------------------------
def test_02_evidence_7_tier_recovery_and_secret_scan(isolated_api, tmp_path: Path):
    client, db, _ = isolated_api
    tgt = Target(name="Recovery Target", domain="rec.example.org", url="https://rec.example.org")
    db.add(tgt)
    db.commit()
    db.refresh(tgt)

    # Prepare synthetic backup dir inside tmp_path
    proj_root = tmp_path / "proj"
    bkp_dir = proj_root / "backups" / "snapshot_1"
    bkp_dir.mkdir(parents=True)
    good_png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\rIHDR"
        + (1280).to_bytes(4, "big")
        + (800).to_bytes(4, "big")
        + b"\x08\x06\x00\x00\x00"
        + b"\x00" * 300
    )
    backup_img = bkp_dir / "restorable.png"
    backup_img.write_bytes(good_png_bytes)
    good_hash = hashlib.sha256(good_png_bytes).hexdigest()

    # Row 1: Recoverable missing file
    ev_rec = FindingEvidence(
        target_id=tgt.id,
        evidence_type="FULLPAGE_SCREENSHOT",
        file_path=str(tmp_path / "gone" / "restorable.png"),
        sha256_hash=good_hash,
        integrity_status="MISSING",
    )
    # Row 2: Permanently missing file
    ev_miss = FindingEvidence(
        target_id=tgt.id,
        evidence_type="FULLPAGE_SCREENSHOT",
        file_path=str(tmp_path / "gone" / "never_backed_up.png"),
        sha256_hash="0" * 64,
        integrity_status="MISSING",
    )
    # Row 3: Metadata stub only
    stub_txt = '{"detection_method": "DOM Probe", "engine": "ProofHuntX"}'
    ev_stub = FindingEvidence(
        target_id=tgt.id,
        evidence_type="DOM",
        payload_data=stub_txt,
        sha256_hash=hashlib.sha256(stub_txt.encode()).hexdigest(),
        is_metadata_stub=True,
    )
    # Row 4: Redaction required (unredacted bearer JWT)
    sec_txt = "GET /api Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c " + ("X" * 120)
    ev_sec = FindingEvidence(
        target_id=tgt.id,
        evidence_type="HTTP_RESPONSE",
        payload_data=sec_txt,
        sha256_hash=hashlib.sha256(sec_txt.encode()).hexdigest(),
    )
    db.add_all([ev_rec, ev_miss, ev_stub, ev_sec])
    db.commit()

    audit = EvidenceRecoveryService.run_forensic_audit(db, persist_classifications=True, project_root=proj_root)
    bd = audit["classification_breakdown"]
    assert bd[EvidenceClassification.RECOVERY_POSSIBLE.value] == 1
    assert bd[EvidenceClassification.MISSING_FILE.value] == 1
    assert bd[EvidenceClassification.METADATA_ONLY.value] == 1
    assert bd[EvidenceClassification.REDACTION_REQUIRED.value] == 1

    # Recover only genuine matching artifact; refuse fabricating ev_miss
    rec_ok = EvidenceRecoveryService.recover_evidence_item(db, ev_rec.id, project_root=proj_root)
    assert rec_ok["recovered"] is True
    assert Path(rec_ok["restored_path"]).exists()

    rec_fail = EvidenceRecoveryService.recover_evidence_item(db, ev_miss.id, project_root=proj_root)
    assert rec_fail["recovered"] is False

    # Pre-export secret scan API
    scan_res = client.post("/api/v1/evidence/scan-secrets", json={"content": sec_txt}).json()["data"]
    assert scan_res["has_sensitive_data"] is True
    assert "[REDACTED_JWT_TOKEN]" in scan_res["redacted_preview"]


# ---------------------------------------------------------------------------
# Workstream C: Engine Reliability (Zero FP regression on Phase Y fixes)
# ---------------------------------------------------------------------------
def test_03_detector_evaluation_eliminates_phase_x_false_positives(ephemeral_lab: str, tmp_path: Path):
    lab_db_file = (tmp_path / "phase_y_eval_lab.db").as_posix()
    eng, LabSess = create_lab_session_factory(f"sqlite:///{lab_db_file}")
    lab_db = LabSess()
    try:
        res = asyncio.run(
            DetectorEvaluationService.evaluate_controlled_lab(
                lab_db=lab_db,
                base_url=ephemeral_lab,
                engines=["PERFORMANCE", "PRIVACY_TRANSPARENCY", "SECURITY"],
            )
        )
        assert res["overall_fp"] == 0, f"Expected 0 FPs across calibrated engines, got {res}"
        assert res["overall_fn"] == 0
    finally:
        lab_db.close()
        eng.dispose()


# ---------------------------------------------------------------------------
# Workstream E, F, G, H, I: Org Eligibility, Delivery Draft, Lifecycle, Rewards & Portfolio
# ---------------------------------------------------------------------------
def test_04_engagement_delivery_lifecycle_rewards_and_portfolio(isolated_api):
    client, db, tmp_path = isolated_api

    tgt = Target(
        name="Pilot VDP",
        domain="pilot-vdp.example.org",
        url="https://pilot-vdp.example.org",
        authorization_status=AuthorizationStatus.AUTHORIZED_VDP_POLICY.value,
        authorization_classification=AuthorizationClassification.VDP_RESEARCH_AUTHORIZED.value,
        human_approved_by="tejas_operator",
        written_authorization_ref="https://pilot-vdp.example.org/security",
        authorization_checklist_json='{"scope_verified":true,"vdp_safe_harbor_checked":true,"rate_limit_confirmed":true,"excluded_paths_reviewed":true,"non_destructive_pledge":true,"reporting_channel_verified":true,"emergency_stop_defined":true}',
    )
    db.add(tgt)
    db.commit()
    db.refresh(tgt)

    # Workstream E: 6-tier eligibility separation
    assert OrganizationIntelligenceService.classify_program_eligibility(bounty_offered=False, has_vdp_policy=True) == ProgramEligibilityClass.VDP_NO_MONETARY_BOUNTY.value
    assert OrganizationIntelligenceService.classify_program_eligibility(assessment_domain="WEBSITE_QUALITY") == ProgramEligibilityClass.WEBSITE_QUALITY_PROSPECT.value

    opp_res = client.post(
        f"/api/v1/intelligence/targets/{tgt.id}/classify-engagement",
        json={
            "program_name": "Pilot Official VDP",
            "policy_url": "https://pilot-vdp.example.org/vdp",
            "has_vdp_policy": True,
            "bounty_offered": False,
            "hall_of_fame": True,
            "permitted_vuln_categories": ["XSS", "IDOR"],
            "excluded_vuln_categories": ["DoS"],
            "safe_harbor_summary": "Authorized safe harbor.",
            "contact_channel": "security@pilot-vdp.example.org",
        },
    )
    assert opp_res.status_code == 200
    assert opp_res.json()["data"]["program_eligibility_class"] == ProgramEligibilityClass.VDP_NO_MONETARY_BOUNTY.value

    finding = Finding(
        target_id=tgt.id,
        title="Missing Strict-Transport-Security Header",
        audit_type=AuditType.SECURITY.value,
        category="SECURITY_HEADERS",
        severity=FindingSeverity.MEDIUM,
        affected_url="https://pilot-vdp.example.org/",
        assessment_domain="SECURITY_RESEARCH",
        description="HSTS header absent.",
        status=FindingStatus.CONFIRMED,
        verification_status="VERIFIED",
        verification_stage="HUMAN_VERIFIED",
        human_verified_by="tejas_operator",
        verification_rationale="Verified HTTPS headers cleanly.",
        expected_behavior="Strict-Transport-Security present.",
        actual_behavior="Header missing.",
        reproduction_steps='["Inspect HTTPS response headers"]',
    )
    db.add(finding)
    db.commit()
    db.refresh(finding)

    ev_pay = (
        '{"source_url": "https://pilot-vdp.example.org", "status_code": 200, '
        '"headers": {"Server": "nginx", "X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "nosniff"}, '
        '"note": "Substantive HTTP response transaction capture verifying Strict-Transport-Security omission"}'
    )
    ev = FindingEvidence(
        finding_id=finding.id,
        target_id=tgt.id,
        evidence_type="HTTP_RESPONSE",
        payload_data=ev_pay,
        sha256_hash=hashlib.sha256(ev_pay.encode()).hexdigest(),
    )
    db.add(ev)
    rep_file = Path(settings.REPORTS_DIR) / "pilot_report.md"
    rep_file.parent.mkdir(parents=True, exist_ok=True)
    rep_file.write_text("# Pilot VDP Report\nVerified HSTS header omission.", encoding="utf-8")
    rep = Report(
        target_id=tgt.id,
        title="Pilot VDP Security Report",
        format="MARKDOWN",
        template_type="SECURITY_DISCLOSURE",
        report_category="SECURITY_DISCLOSURE",
        file_path=str(rep_file),
    )
    db.add(rep)
    db.commit()
    db.refresh(rep)

    # Workstream F: Create submission + 12-step checklist + .eml / mailto draft (no auto send)
    sub_res = client.post(
        "/api/v1/submissions",
        json={
            "target_id": tgt.id,
            "finding_id": finding.id,
            "report_id": rep.id,
            "destination": "security@pilot-vdp.example.org",
            "submission_method": "EMAIL",
            "delivery_channel": "EMAIL",
            "proposal_type": "SECURITY_DISCLOSURE",
            "status": "PREPARED",
            "manual_approval_by": "tejas_operator",
        },
    )
    assert sub_res.status_code == 201
    sub_id = sub_res.json()["data"]["id"]

    draft_res = client.post(f"/api/v1/submissions/{sub_id}/delivery-draft?delivery_channel=EMAIL").json()["data"]
    assert draft_res["auto_sent"] is False
    assert draft_res["credentials_stored"] is False
    assert Path(draft_res["eml_draft_path"]).exists()
    assert draft_res["mailto_uri"].startswith("mailto:security%40pilot-vdp.example.org")

    chk = client.get(f"/api/v1/submissions/{sub_id}/delivery-checklist").json()["data"]
    assert chk["ready_steps_count"] >= 11
    assert chk["ready_for_manual_delivery"] is True

    # Workstream G: Transition through extended Phase Y states & log correspondence
    stage_res = client.patch(
        f"/api/v1/intelligence/disclosures/{sub_id}/stage",
        json={"target_stage": "UNDER_REMEDIATION", "manual_operator_approval": True, "notes": "Vendor accepted & remediating"},
    )
    assert stage_res.status_code == 200

    # Workstream H: Ethical check + strict EXPECTED vs CONFIRMED vs RECEIVED + INR vs USD separation
    bad_rew = client.post(
        f"/api/v1/submissions/{sub_id}/rewards",
        json={
            "reward_type": "BOUNTY_CASH",
            "monetary_amount": 1000,
            "currency": "USD",
            "reward_stage": "EXPECTED",
            "recognition_details": "Pay or we publish immediately",
        },
    )
    assert bad_rew.status_code == 400

    # Expected/Offered MUST NOT count in confirmed or received totals
    r_exp = client.post(
        f"/api/v1/submissions/{sub_id}/rewards",
        json={"reward_type": "BOUNTY_CASH", "monetary_amount": 500, "currency": "USD", "reward_stage": "OFFERED"},
    )
    assert r_exp.status_code == 200
    assert r_exp.json()["data"]["is_confirmed"] is False

    # Confirmed INR vs Received USD remain strictly separated
    r_inr = client.post(
        f"/api/v1/submissions/{sub_id}/rewards",
        json={"reward_type": "BOUNTY_CASH", "monetary_amount": 15000, "currency": "INR", "reward_stage": "CONFIRMED"},
    )
    r_usd = client.post(
        f"/api/v1/submissions/{sub_id}/rewards",
        json={
            "reward_type": "BOUNTY_CASH",
            "monetary_amount": 250,
            "currency": "USD",
            "reward_stage": "RECEIVED",
            "payment_status": "RECEIVED",
            "transaction_reference": "TXN-2026-991",
        },
    )
    assert r_inr.status_code == 200 and r_usd.status_code == 200

    metrics = client.get("/api/v1/submissions/dashboard").json()["data"]
    assert metrics["confirmed_inr_total"] == 15000.0
    assert metrics["received_inr_total"] == 0.0
    assert metrics["confirmed_usd_total"] == 250.0  # 500 USD OFFERED excluded!
    assert metrics["received_usd_total"] == 250.0

    # Workstream I: Researcher Portfolio privacy redaction + export
    anon = client.get("/api/v1/portfolio?privacy_mode=anonymous").json()["data"]
    assert anon["totals"]["confirmed_usd_total"] == 250.0
    assert anon["activity_records"][0]["destination"] == "[REDACTED_PRIVATE_CONTACT]"
    assert anon["activity_records"][0]["target"].startswith("Program-")

    md_exp = client.get("/api/v1/portfolio/export?format=md&privacy_mode=pseudonymous")
    assert md_exp.status_code == 200
    assert "Verified Researcher Portfolio" in md_exp.text


# ---------------------------------------------------------------------------
# Workstream L: Authentic DB Non-Pollution & Backup/Restore Verification
# ---------------------------------------------------------------------------
def test_05_authentic_database_preserved_and_backup_restore_verified(tmp_path: Path):
    """Confirms data/proofhuntx.db preserves exact Phase X/Y invariants & passes backup/restore integrity."""
    con = sqlite3.connect("data/proofhuntx.db")
    try:
        assert con.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert con.execute("PRAGMA foreign_key_check").fetchall() == []
        assert con.execute("SELECT COUNT(*) FROM targets").fetchone()[0] == 96
        assert con.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1009
        assert con.execute("SELECT COUNT(*) FROM canonical_defects").fetchone()[0] == 165
        assert con.execute("SELECT COUNT(*) FROM finding_evidence").fetchone()[0] == 444
        assert con.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 10
        assert con.execute("SELECT COUNT(*) FROM submissions").fetchone()[0] == 2
        assert con.execute(
            "SELECT COUNT(*) FROM targets WHERE authorization_status != 'UNAUTHORIZED_PASSIVE_ONLY'"
        ).fetchone()[0] == 0
        assert con.execute("SELECT version_num FROM alembic_version").fetchone()[0] in ("f7a8b9c0d1e2", "a1b2c3d4e5f6", "b2c3d4e5f6a7", "e8f9a0b1c2d3", "f9a0b1c2d3e4", "a0b1c2d3e4f5", "b1c2d3e4f5a6", "c2d3e4f5a6b7", "d3e4f5a6b7c8")
    finally:
        con.close()

    # Backup / Restore round-trip test in isolated tmp_path using SQLite online backup API
    bkp_db = tmp_path / "restore_test.db"
    src_con = sqlite3.connect("data/proofhuntx.db")
    dst_con = sqlite3.connect(str(bkp_db))
    src_con.backup(dst_con)
    src_con.close()
    assert dst_con.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert dst_con.execute("SELECT COUNT(*) FROM targets").fetchone()[0] == 96
    assert dst_con.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1009
    dst_con.close()

