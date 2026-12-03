"""
ProofHunt X — Phase X Operational Validation & Real-World Safety Suite (`v2.2.0`).

Validates Phase X Workstreams A-J with strict isolation (using in-memory `db_session`,
`tmp_path` directories/lab DB, `app.dependency_overrides[get_db]`, and read-only
invariant checks on `data/proofhuntx.db`):

1. Authorization Governance: 7-item human approval checklist, external active probe
   fail-closed block vs `127.0.0.1` local lab allowance, and read-only VDP candidates API.
2. Finding Human Verification Discipline: mandatory `human_verified_by` and rationale
   enforcement before transitioning findings to `VERIFIED` / `ACCEPTED` / `disclosure_eligible`.
3. Evidence Forensics & Redaction: PNG IHDR validation (1x1 stub rejection vs valid
   Playwright capture), metadata-stub vs readable payload reconciliation, secret redaction,
   and Evidence Package ZIP export with `CHECKSUMS.sha256`.
4. False-Positive Reduction & Benchmark Integrity: `PHASE_X_ENGINE_BENCHMARK_RESULTS.csv`
   Run `BMK-20261111190731-D6CDA8` validation (50 TP, 4 FP, 0 FN, 92.6% precision, 100% recall),
   canonical key collapse consistency, and HTTP 403/429 WAF classification.
5. Domain Separation & Safe Outreach Guards: strict Category A (`SECURITY_DISCLOSURE`) vs
   Category B (`WEBSITE_QUALITY`) API enforcement returning HTTP 400 on domain mixing,
   generic email / missing `manual_approval_by` submission blocks, and unique report filenames.
6. Controlled Lab Case Study Roundtrip: `/vulnerable` vs `/compliant` execution with
   Playwright PNG capture validation.
7. Authentic Baseline Non-Pollution & All 14 Phase X Deliverables Verification.
"""
import asyncio
import csv
import io
import sqlite3
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, SessionLocal, get_db
from app.lab.lab_database import create_lab_session_factory
from app.lab.lab_service import LabService
from app.main import app
from app.models import Finding, FindingEvidence, Target
from app.models.enums import (
    AuditType,
    AuthorizationStatus,
    FindingSeverity,
    FindingStatus,
    ReportFormat,
    ReportTemplate,
)
from app.services.assessment_category_service import (
    AssessmentCategoryService,
    DomainSeparationError,
)
from app.services.authorization_governance_service import (
    AuthorizationGovernanceService,
    AuthorizationScopeViolation,
)
from app.services.canonical_finding_service import CanonicalFindingService
from app.services.evidence_intelligence_service import (
    EvidenceIntelligenceService,
    SensitiveDataRedactor,
)
from app.services.evidence_vault import EvidenceVaultService
from app.services.false_positive_controller import (
    FalsePositiveController,
    IssueClassification,
)
from app.services.finding_verification_service import FindingVerificationService
from app.services.report_generator import ReportGeneratorService
from scripts.controlled_lab_server import ControlledLabHandler, ReusableTCPServer


VALID_CHECKLIST = {
    "scope_verified": True,
    "vdp_safe_harbor_checked": True,
    "rate_limit_confirmed": True,
    "excluded_paths_reviewed": True,
    "non_destructive_pledge": True,
    "reporting_channel_verified": True,
    "emergency_stop_defined": True,
}


@pytest.fixture(scope="function")
def isolated_api_client():
    """FastAPI TestClient backed by an isolated in-memory SQLite DB."""
    engine = create_engine(
        "sqlite:///:memory:",
        echo=False,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestingSessionLocal = sessionmaker(bind=engine)
    session = TestingSessionLocal()

    def override_get_db():
        try:
            yield session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app), session
    finally:
        app.dependency_overrides.clear()
        session.close()
        Base.metadata.drop_all(engine)


@pytest.fixture(scope="module")
def ephemeral_lab_url():
    """Isolated local Controlled Lab HTTP server bound to 127.0.0.1:0."""
    server = ReusableTCPServer(("127.0.0.1", 0), ControlledLabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 1. Authorization Governance & Human Engagement Checklist
# ---------------------------------------------------------------------------
def test_01_authorization_checklist_external_gate_and_vdp_candidates(isolated_api_client):
    """External active probing must fail closed without a complete 7-item checklist."""
    client, db = isolated_api_client

    ext_target = Target(
        name="External Example Org",
        domain="example.org",
        url="https://example.org",
        authorization_status=AuthorizationStatus.UNAUTHORIZED_PASSIVE_ONLY.value,
    )
    lab_target = Target(
        name="Local Controlled Lab",
        domain="127.0.0.1",
        url="http://127.0.0.1:8765",
        authorization_status=AuthorizationStatus.AUTHORIZED_OWNED.value,
        written_authorization_ref="LOCAL-LAB-FIXTURE",
    )
    db.add_all([ext_target, lab_target])
    db.commit()
    db.refresh(ext_target)
    db.refresh(lab_target)

    # Even if authorization_status is edited to VDP_POLICY, incomplete checklist must still block external probes
    ext_target.authorization_status = AuthorizationStatus.AUTHORIZED_VDP_POLICY.value
    db.commit()
    with pytest.raises(AuthorizationScopeViolation):
        AuthorizationGovernanceService.enforce_external_active_engagement_gate(ext_target)

    # Incomplete API checklist submission returns 400
    bad_res = client.post(
        f"/api/v1/targets/{ext_target.id}/authorization/checklist",
        json={
            "approved_by": "tejas_operator",
            "written_authorization_ref": "https://example.org/security",
            **VALID_CHECKLIST,
            "non_destructive_pledge": False,
        },
    )
    assert bad_res.status_code == 400

    # Complete 7-item API checklist submission unlocks external active gate
    ok_res = client.post(
        f"/api/v1/targets/{ext_target.id}/authorization/checklist",
        json={
            "approved_by": "tejas_operator",
            "written_authorization_ref": "https://example.org/.well-known/security.txt",
            "emergency_stop_contact": "security@example.org",
            "engagement_class": "SECURITY_RESEARCH",
            "authorization_status": AuthorizationStatus.AUTHORIZED_VDP_POLICY.value,
            **VALID_CHECKLIST,
        },
    )
    assert ok_res.status_code == 200
    db.refresh(ext_target)
    assert AuthorizationGovernanceService.enforce_external_active_engagement_gate(ext_target) is True

    # Read-only VDP research candidates endpoint returns 8 curated public VDPs
    cand_res = client.get("/api/v1/targets/authorized-research/candidates")
    assert cand_res.status_code == 200
    candidates = cand_res.json()["data"]
    assert len(candidates) == 8
    assert any(c.get("target_domain") == "mozilla.org" for c in candidates)


# ---------------------------------------------------------------------------
# 2. Human Finding Verification & Rationale Discipline
# ---------------------------------------------------------------------------
def test_02_finding_human_verification_requires_rationale_and_attribution(isolated_api_client):
    """Transitioning to VERIFIED requires human attribution and substantive verification rationale."""
    client, db = isolated_api_client

    target = Target(
        name="Verification Lab",
        domain="127.0.0.1",
        url="http://127.0.0.1:8765",
        authorization_status=AuthorizationStatus.AUTHORIZED_OWNED.value,
    )
    db.add(target)
    db.commit()
    db.refresh(target)

    finding = Finding(
        target_id=target.id,
        title="Missing Content-Security-Policy (CSP) Header",
        audit_type=AuditType.SECURITY.value,
        category="SECURITY_HEADERS",
        severity=FindingSeverity.MEDIUM,
        affected_url="http://127.0.0.1:8765/vulnerable",
        assessment_domain="SECURITY_RESEARCH",
        description="CSP header missing.",
        status=FindingStatus.DRAFT,
    )
    db.add(finding)
    db.commit()
    db.refresh(finding)

    # Missing rationale / verifier blocks promotion
    with pytest.raises(ValueError):
        FindingVerificationService.confirm_human_verification(
            db=db,
            finding=finding,
            verification_status="VERIFIED",
            human_verified_by="",
            verification_rationale="",
        )

    # API verification fails cleanly without rationale
    fail_api = client.post(
        f"/api/v1/findings/{finding.id}/human-verify",
        json={"verification_status": "VERIFIED", "reviewer_decision": "ACCEPTED"},
    )
    assert fail_api.status_code in (400, 422)

    # Complete verification succeeds cleanly and persists fields
    ok_api = client.post(
        f"/api/v1/findings/{finding.id}/human-verify",
        json={
            "verification_status": "VERIFIED",
            "reviewer_decision": "ACCEPTED",
            "human_verified_by": "tejas_operator",
            "verification_rationale": "Confirmed via direct curl header inspection on isolated lab endpoint.",
            "expected_behavior": "Strict default-src CSP policy present.",
            "actual_behavior": "Content-Security-Policy header absent in response.",
            "limitations_notes": "Local controlled fixture validation.",
            "disclosure_eligible": True,
        },
    )
    assert ok_api.status_code == 200
    db.refresh(finding)
    assert finding.verification_status == "VERIFIED"
    assert finding.human_verified_by == "tejas_operator"
    assert finding.disclosure_eligible is True


# ---------------------------------------------------------------------------
# 3. Evidence Forensics, Stub Separation, Redaction & ZIP Manifest
# ---------------------------------------------------------------------------
def test_03_evidence_forensics_redaction_and_zip_checksums(db_session: Session, tmp_path: Path):
    """Validates PNG IHDR checks, secret redaction, and ZIP package SHA-256 checksums."""
    # Rejects synthetic 1x1 tiny PNG stub
    tiny_png = tmp_path / "stub.png"
    tiny_png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 10)
    stub_eval = EvidenceVaultService.validate_png_artifact(str(tiny_png))
    assert stub_eval["valid"] is False
    assert stub_eval["is_stub"] is True

    # Accepts valid 1280x800 PNG header >= min_bytes
    real_png = tmp_path / "real.png"
    real_header = (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\rIHDR"
        + (1280).to_bytes(4, "big")
        + (800).to_bytes(4, "big")
        + b"\x08\x06\x00\x00\x00"
        + b"\x00" * 300
    )
    real_png.write_bytes(real_header)
    real_eval = EvidenceVaultService.validate_png_artifact(str(real_png))
    assert real_eval["valid"] is True
    assert real_eval["is_stub"] is False
    assert real_eval["width"] == 1280 and real_eval["height"] == 800

    # Secret redaction + ZIP export with CHECKSUMS.sha256
    target = Target(
        name="Forensics Target",
        domain="127.0.0.1",
        url="http://127.0.0.1:8765",
    )
    db_session.add(target)
    db_session.commit()
    db_session.refresh(target)

    finding = Finding(
        target_id=target.id,
        title="Sensitive Token Redaction Check",
        audit_type=AuditType.SECURITY.value,
        category="SENSITIVE_DATA",
        severity=FindingSeverity.LOW,
        affected_url="http://127.0.0.1:8765/api",
        description="Test secret redaction.",
        status=FindingStatus.DRAFT,
    )
    db_session.add(finding)
    db_session.commit()
    db_session.refresh(finding)

    redacted = SensitiveDataRedactor.redact("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.sig")
    assert "secretpayload" not in redacted

    ev = EvidenceIntelligenceService.store_http_evidence(
        db=db_session,
        finding_id=finding.id,
        target_id=target.id,
        url="http://127.0.0.1:8765/api",
        status_code=200,
        headers={"Authorization": "Bearer super_secret_token_value_12345"},
        body="ok",
        latency_ms=12,
    )
    assert "super_secret_token_value_12345" not in (ev.payload_data or "")

    zip_buf = EvidenceIntelligenceService.export_target_evidence_package(db_session, target.id)
    with zipfile.ZipFile(io.BytesIO(zip_buf.getvalue()), "r") as zf:
        names = zf.namelist()
        assert "CHECKSUMS.sha256" in names
        assert ev.sha256_hash in zf.read("CHECKSUMS.sha256").decode("utf-8")


# ---------------------------------------------------------------------------
# 4. FP Reduction & Phase X Benchmark Integrity
# ---------------------------------------------------------------------------
def test_04_fp_reductions_canonical_keys_and_benchmark_csv():
    """Verifies Phase X benchmark CSV Run BMK-20261111190731-D6CDA8 and FP reduction rules."""
    csv_path = Path("PHASE_X_ENGINE_BENCHMARK_RESULTS.csv")
    assert csv_path.exists()
    with csv_path.open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    assert len(rows) == 47
    assert all(r["Benchmark Run ID"] == "BMK-20261111190731-D6CDA8" for r in rows)

    agg_rows = [r for r in rows if r["Scope Level"] == "ENGINE_AGGREGATE"]
    assert len(agg_rows) == 12
    total_tp = sum(int(r["TP"]) for r in agg_rows)
    total_fp = sum(int(r["FP"]) for r in agg_rows)
    total_fn = sum(int(r["FN"]) for r in agg_rows)
    total_tn = sum(int(r["TN"]) for r in agg_rows)
    assert total_tp == 50
    assert total_fp <= 4
    assert total_fn == 0
    assert total_tn >= 13

    # Canonical variable-count & query slide collapsing
    k1 = CanonicalFindingService.build_canonical_key("Excessive DOM Size (2410 nodes)")
    k2 = CanonicalFindingService.build_canonical_key("Excessive DOM Size (1890 nodes)")
    assert k1 == k2
    assert CanonicalFindingService.build_canonical_key("Broken Link (?slide=1)") == CanonicalFindingService.build_canonical_key("Broken Link (?slide=9)")

    # WAF 403 challenge classified as False Positive rather than real vulnerability
    waf_finding = Finding(
        target_id="t1",
        title="HTTP 403 Forbidden during probe",
        audit_type=AuditType.FUNCTIONAL.value,
        category="BROKEN_LINK",
        severity=FindingSeverity.LOW,
        affected_url="https://example.org",
        description="Blocked by Cloudflare WAF bot challenge.",
    )
    cls_res, _reason = FalsePositiveController.classify(waf_finding)
    assert cls_res == IssueClassification.FALSE_POSITIVE


# ---------------------------------------------------------------------------
# 5. Category A/B Domain Separation & Outreach Guard Enforcement
# ---------------------------------------------------------------------------
def test_05_category_separation_and_outreach_guards_via_api(isolated_api_client):
    """Validates fail-closed HTTP 400 domain mixing blocks and submission approval checks."""
    client, db = isolated_api_client

    target = Target(
        name="Domain Separation Org",
        domain="127.0.0.1",
        url="http://127.0.0.1:8765",
        authorization_status=AuthorizationStatus.AUTHORIZED_OWNED.value,
        written_authorization_ref="LOCAL-LAB-FIXTURE",
    )
    db.add(target)
    db.commit()
    db.refresh(target)

    sec_finding = Finding(
        target_id=target.id,
        title="Missing Content-Security-Policy (CSP) Header",
        audit_type=AuditType.SECURITY.value,
        category="SECURITY_HEADERS",
        severity=FindingSeverity.MEDIUM,
        affected_url="http://127.0.0.1:8765/vulnerable",
        assessment_domain="SECURITY_RESEARCH",
        description="CSP absent.",
        status=FindingStatus.DRAFT,
    )
    qual_finding = Finding(
        target_id=target.id,
        title="Missing Alternative Text on 1 Image(s)",
        audit_type=AuditType.ACCESSIBILITY.value,
        category="NON_TEXT_CONTENT",
        severity=FindingSeverity.HIGH,
        affected_url="http://127.0.0.1:8765/vulnerable",
        assessment_domain="WEBSITE_QUALITY",
        description="Missing alt text.",
        status=FindingStatus.DRAFT,
    )
    db.add_all([sec_finding, qual_finding])
    db.commit()
    db.refresh(sec_finding)
    db.refresh(qual_finding)

    # Category A report attaching commercial proposal -> HTTP 400
    r_comm = client.post(
        "/api/v1/reports/generate",
        json={
            "target_id": target.id,
            "template_type": "SECURITY_DISCLOSURE",
            "report_category": "SECURITY_DISCLOSURE",
            "output_format": "MARKDOWN",
            "finding_ids": [sec_finding.id],
            "includes_commercial_proposal": True,
        },
    )
    assert r_comm.status_code == 400

    # Category A report mixing Category B quality findings -> HTTP 400
    r_mix = client.post(
        "/api/v1/reports/generate",
        json={
            "target_id": target.id,
            "template_type": "SECURITY_DISCLOSURE",
            "report_category": "SECURITY_DISCLOSURE",
            "output_format": "MARKDOWN",
            "finding_ids": [sec_finding.id, qual_finding.id],
        },
    )
    assert r_mix.status_code == 400

    # Clean Category A + Clean Category B generate distinct non-colliding files
    r_cat_a = client.post(
        "/api/v1/reports/generate",
        json={
            "target_id": target.id,
            "template_type": "SECURITY_DISCLOSURE",
            "report_category": "SECURITY_DISCLOSURE",
            "output_format": "MARKDOWN",
            "finding_ids": [sec_finding.id],
        },
    )
    r_cat_b = client.post(
        "/api/v1/reports/generate",
        json={
            "target_id": target.id,
            "template_type": "WEBSITE_QUALITY",
            "report_category": "WEBSITE_QUALITY",
            "output_format": "MARKDOWN",
            "finding_ids": [qual_finding.id],
        },
    )
    assert r_cat_a.status_code == 201
    assert r_cat_b.status_code == 201
    assert r_cat_a.json()["data"]["file_path"] != r_cat_b.json()["data"]["file_path"]

    # Submission to generic email or SUBMITTED without manual_approval_by -> HTTP 400
    s_bad_email = client.post(
        "/api/v1/submissions",
        json={
            "target_id": target.id,
            "proposal_type": "SECURITY_DISCLOSURE",
            "platform_name": "Direct Email",
            "destination": "management@www.example.com",
            "status": "SUBMITTED",
            "manual_approval_by": "tejas_operator",
        },
    )
    assert s_bad_email.status_code == 400

    s_missing_approver = client.post(
        "/api/v1/submissions",
        json={
            "target_id": target.id,
            "proposal_type": "SECURITY_DISCLOSURE",
            "platform_name": "Direct Email",
            "destination": "security@example.com",
            "status": "SUBMITTED",
        },
    )
    assert s_missing_approver.status_code == 400

    # Safe DRAFT creation succeeds and sets outreach_guard_passed cleanly
    s_draft = client.post(
        "/api/v1/submissions",
        json={
            "target_id": target.id,
            "proposal_type": "SECURITY_DISCLOSURE",
            "platform_name": "Direct Email",
            "destination": "security@example.com",
            "status": "DRAFT",
        },
    )
    assert s_draft.status_code == 201


# ---------------------------------------------------------------------------
# 6. Controlled Lab Case Study Roundtrip (Isolated Storage)
# ---------------------------------------------------------------------------
def test_06_controlled_lab_case_study_roundtrip_with_png_evidence(ephemeral_lab_url: str, tmp_path: Path):
    """Runs /vulnerable vs /compliant in isolated lab storage and validates Playwright PNG."""
    lab_db_url = f"sqlite:///{(tmp_path / 'case_study_lab.db').as_posix()}"
    lab_engine, LabSession = create_lab_session_factory(lab_db_url)
    lab_db = LabSession()
    try:
        vuln_res = asyncio.run(
            LabService.run_experiment(
                lab_db=lab_db,
                fixture_path="/vulnerable",
                engines=["SECURITY", "ACCESSIBILITY", "SEO", "FUNCTIONAL"],
                enable_active_security=True,
                base_url=ephemeral_lab_url,
                capture_screenshot=True,
            )
        )
        assert vuln_res["raw_findings_count"] >= 14
        art = vuln_res["screenshot_artifact"]
        assert art is not None
        assert art["png_validation"]["valid"] is True
        assert art["png_validation"]["is_stub"] is False
        assert art["png_validation"]["width"] == 1280

        comp_res = asyncio.run(
            LabService.run_experiment(
                lab_db=lab_db,
                fixture_path="/compliant",
                engines=["SECURITY", "ACCESSIBILITY", "SEO", "FUNCTIONAL"],
                enable_active_security=True,
                base_url=ephemeral_lab_url,
                capture_screenshot=False,
            )
        )
        assert comp_res["raw_findings_count"] == 0
    finally:
        lab_db.close()
        lab_engine.dispose()


# ---------------------------------------------------------------------------
# 7. Authentic DB Preservation & All 14 Phase X Deliverables
# ---------------------------------------------------------------------------
def test_07_authentic_database_preserved_and_all_14_deliverables_present():
    """Verifies authentic production SQLite counts stayed exact and all Phase X docs exist."""
    db = SessionLocal()
    try:
        assert db.query(Target).count() == 96
        assert db.query(Finding).count() == 1009
        assert db.query(FindingEvidence).count() == 444
        summary = CanonicalFindingService.get_canonical_summary(db)
        assert summary["raw_observations_count"] == 1009
        assert summary["canonical_defects_count"] == 165
    finally:
        db.close()

    conn = sqlite3.connect("data/proofhuntx.db")
    try:
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 10
        assert conn.execute("SELECT COUNT(*) FROM submissions").fetchone()[0] == 2
        assert conn.execute(
            "SELECT COUNT(*) FROM targets WHERE authorization_status != 'UNAUTHORIZED_PASSIVE_ONLY'"
        ).fetchone()[0] == 0
    finally:
        conn.close()

    deliverables = [
        "PHASE_X_IMPLEMENTATION_PLAN.md",
        "PHASE_X_BASELINE_AUDIT.md",
        "PHASE_X_AUTHORIZED_ENGAGEMENT_RESEARCH.csv",
        "PHASE_X_AUTHORIZATION_GOVERNANCE_REPORT.md",
        "PHASE_X_REAL_WORLD_ASSESSMENT_METHODOLOGY.md",
        "PHASE_X_FINDING_VERIFICATION_REPORT.md",
        "PHASE_X_EVIDENCE_FORENSICS_REPORT.md",
        "PHASE_X_FALSE_POSITIVE_REDUCTION_REPORT.md",
        "PHASE_X_ENGINE_BENCHMARK_RESULTS.csv",
        "PHASE_X_REPORT_AND_OUTREACH_REPORT.md",
        "PHASE_X_OPERATOR_PRODUCTIVITY_REPORT.md",
        "PHASE_X_CASE_STUDY.md",
        "PHASE_X_TEST_RESULTS.md",
        "PHASE_X_LIMITATIONS_AND_REMAINING_WORK.md",
    ]
    for d in deliverables:
        p = Path(d)
        assert p.exists(), f"Missing Phase X deliverable: {d}"
        assert p.stat().st_size >= 500, f"Phase X deliverable too small: {d} ({p.stat().st_size} bytes)"
