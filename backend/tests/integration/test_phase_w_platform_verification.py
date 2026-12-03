"""
ProofHunt X — Phase W Integration & Platform Verification Suite (`v2.1.0`).

Covers all Phase W Workstreams A-I cleanly using isolated temp storage (`tmp_path`),
in-memory `db_session`, an ephemeral local `ReusableTCPServer`, and strictly read-only
invariants against `data/proofhuntx.db`, `data/proofhuntx_lab.db`, and `data/evidence/`:

1. Controlled Laboratory server routes & isolated `EXP-...` execution (`proofhuntx_lab.db` model)
2. Ground-truth benchmark math, Wilson 95% CI, deduplication, and `PHASE_W_ENGINE_BENCHMARK_RESULTS.csv`
3. Canonical defect clustering (`1009 -> 165`), four-tier scope taxonomy, merge/split/reassign & audit log
4. Evidence reconciliation (inline DB SHA-256 vs physical disk coverage), PNG IHDR validation, quarantine
5. Playwright browser reliability: SSRF block, `/spa` hydration diff, `/responsive-defects` overflow, 404 assets
6. Sequential 10-step Operator Workflow with manual sign-off gates and `ActivityHistory` auditing
7. Stratified professional reports (MD 14 sections, offline HTML zero CDN, CSV prefix, Section 2.5)
8. External Engagement Readiness 7-point gating (`0/96` production blocked vs `7/7` lab ready)
9. API endpoints (`TestClient`), production baseline non-pollution, and all 13 Phase W deliverables
"""
import asyncio
import csv
import json
import sqlite3
import threading
from datetime import datetime, timezone, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.main import app
from app.lab.benchmark_service import LabBenchmarkService
from app.lab.ground_truth import LAB_FIXTURES, ALL_12_ENGINES
from app.lab.lab_database import create_lab_session_factory
from app.lab.lab_service import LabService
from app.models import (
    Target,
    Finding,
    Submission,
    ContactChannel,
    DisclosurePolicy,
    ActivityHistory,
    CanonicalDefect,
    CanonicalDefectAuditLog,
)
from app.models.enums import (
    AuditType,
    FindingSeverity,
    FindingStatus,
    ReportTemplate,
    ReportFormat,
    AuthorizationStatus,
    OperatorApprovalStatus,
    ContactType,
)
from app.services.browser_rendering_service import (
    BrowserRenderingService,
    BrowserSecurityViolation,
)
from app.services.canonical_finding_service import CanonicalFindingService
from app.services.engagement_readiness_service import EngagementReadinessService
from app.services.evidence_vault import EvidenceVaultService
from app.services.operator_workflow_service import OperatorWorkflowService
from app.services.professional_report_generator import ProfessionalReportGenerator
from app.services.report_generator import ReportGeneratorService

from scripts.controlled_lab_server import ReusableTCPServer, ControlledLabHandler


@pytest.fixture(scope="module")
def ephemeral_lab_url():
    """Starts an isolated ephemeral thread-safe Controlled Lab HTTP server on 127.0.0.1:0."""
    server = ReusableTCPServer(("127.0.0.1", 0), ControlledLabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture(scope="module")
def prod_read_db():
    """Read-only SQLAlchemy session against authentic data/proofhuntx.db."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


# ---------------------------------------------------------------------------
# 1. Workstream A: Controlled Laboratory Integration & Storage Isolation
# ---------------------------------------------------------------------------
def test_01_controlled_lab_routes_and_isolated_experiment(ephemeral_lab_url: str, tmp_path: Path):
    """Verifies all 8 lab fixtures + supporting routes and isolated EXP-... tracking."""
    routes_200 = [
        "/compliant",
        "/compliant/privacy",
        "/compliant/terms",
        "/compliant/policy",
        "/compliant/security.txt",
        "/vulnerable",
        "/spa",
        "/a11y-defects",
        "/broken-links",
        "/seo-defects",
        "/responsive-defects",
        "/exposed-files",
        "/exposed-files/.env",
        "/exposed-files/.git/HEAD",
        "/exposed-files/.git/config",
        "/exposed-files/phpinfo.php",
        "/exposed-files/backup.sql.bak",
        "/exposed-files/admin/",
        "/slow-perf",
        "/.well-known/security.txt",
        "/robots.txt",
    ]
    with httpx.Client(timeout=5.0, follow_redirects=False) as client:
        for route in routes_200:
            r = client.get(f"{ephemeral_lab_url}{route}")
            assert r.status_code == 200, f"Expected 200 on {route}, got {r.status_code}"
        r500 = client.get(f"{ephemeral_lab_url}/error-500")
        assert r500.status_code == 500
        r_comp = client.get(f"{ephemeral_lab_url}/compliant")
        assert "Strict-Transport-Security" in r_comp.headers
        assert "ProofHuntX-Lab" in r_comp.headers.get("Server", "")
        r_env = client.get(f"{ephemeral_lab_url}/exposed-files/.env")
        assert "SYNTHETIC_LAB_PLACEHOLDER_NOT_A_REAL_CREDENTIAL" in r_env.text

    # Isolated temp lab DB execution
    temp_lab_db = str(tmp_path / "isolated_lab.db").replace("\\", "/")
    eng, LabSess = create_lab_session_factory(f"sqlite:///{temp_lab_db}")
    lab_db = LabSess()
    try:
        health = asyncio.run(LabService.check_server_status(base_url=ephemeral_lab_url))
        assert health["online"] is True
        assert health["fixture_count"] == 9

        exp = asyncio.run(
            LabService.run_experiment(
                lab_db=lab_db,
                fixture_path="/exposed-files",
                engines=["SECURITY"],
                enable_active_security=True,
                base_url=ephemeral_lab_url,
                notes="Phase W automated isolation test",
            )
        )
        assert exp["tracking_id"].startswith("EXP-")
        assert exp["raw_findings_count"] >= 9
        titles_joined = " | ".join(f["title"].lower() for f in exp["findings"])
        assert ".env" in titles_joined
        assert ".git" in titles_joined
    finally:
        lab_db.close()
        eng.dispose()


# ---------------------------------------------------------------------------
# 2. Workstream B: Benchmark Statistical Integrity & CSV Artifacts
# ---------------------------------------------------------------------------
def test_02_benchmark_statistics_dedup_and_csv_integrity():
    """Verifies Wilson 95% CI, N/A zero-denominator handling, deduplication, and BMK CSV."""
    assert LabBenchmarkService.wilson_ci_95(47, 73) == "[52.9%, 74.4%]"
    assert LabBenchmarkService.wilson_ci_95(0, 0) == "N/A (denominator=0)"
    assert LabBenchmarkService._format_rate(0, 0, "TP+FP=0") == "N/A (TP+FP=0)"
    assert LabBenchmarkService._format_f1(0, 2, 0) == "N/A (requires TP+FP>0 and TP+FN>0)"

    # Verify duplicate findings within the same fixture collapse before scoring
    dup_findings = [
        Finding(
            target_id="t1",
            audit_type="SEO",
            category="META",
            title="Missing Canonical URL Tag",
            description="Missing canonical link element",
            severity="LOW",
            affected_url="http://127.0.0.1:8765/seo-defects",
            verification_status="VERIFIED",
        ),
        Finding(
            target_id="t1",
            audit_type="SEO",
            category="META",
            title="Missing Canonical URL Tag",
            description="Repeated crawl instance",
            severity="LOW",
            affected_url="http://127.0.0.1:8765/seo-defects?p=2",
            verification_status="VERIFIED",
        ),
    ]
    seo_fixture = next(fx for fx in LAB_FIXTURES if fx["path"] == "/seo-defects")
    scored = LabBenchmarkService._score_engine_on_fixture("SEO", seo_fixture, dup_findings)
    assert scored["raw_count"] == 2
    assert scored["dedup_count"] == 1
    assert scored["tp"] == 1
    assert scored["fp"] == 0

    # Verify live Phase W benchmark CSV
    csv_path = Path("PHASE_W_ENGINE_BENCHMARK_RESULTS.csv")
    assert csv_path.exists()
    with open(csv_path, mode="r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    assert len(rows) == 47, f"Expected 47 benchmark metric rows, found {len(rows)}"
    agg_rows = [r for r in rows if r["Scope Level"] == "ENGINE_AGGREGATE"]
    fix_rows = [r for r in rows if r["Scope Level"] == "FIXTURE"]
    assert len(agg_rows) == 12
    assert len(fix_rows) == 35
    assert {r["Engine"] for r in agg_rows} == set(ALL_12_ENGINES)
    assert sum(int(r["TP"]) for r in agg_rows) == 47
    assert sum(int(r["FP"]) for r in agg_rows) == 26
    assert sum(int(r["FN"]) for r in agg_rows) == 3
    assert sum(int(r["TN"]) for r in agg_rows) == 9


# ---------------------------------------------------------------------------
# 3. Workstream C: Canonical Defect Clustering & Operator Audit Log
# ---------------------------------------------------------------------------
def test_03_canonical_defects_production_and_curation(prod_read_db: Session, db_session: Session):
    """Verifies non-destructive production 1009->165 collapse plus merge/split/reassign in memory."""
    summary = CanonicalFindingService.get_canonical_summary(prod_read_db)
    assert summary["raw_observations_count"] == 1009
    assert summary["canonical_defects_count"] == 165
    assert summary["duplicate_observations_collapsed"] == 844
    assert abs(summary["deduplication_ratio_pct"] - 83.65) < 0.1
    assert prod_read_db.query(Finding).filter(Finding.canonical_defect_id.is_(None)).count() == 0

    # Isolated in-memory clustering, merge, split, reassign & audit log verification
    t = Target(name="Canon Test", domain="canon.example.local", url="https://canon.example.local")
    db_session.add(t)
    db_session.flush()

    f1 = Finding(
        target_id=t.id, audit_type="FUNCTIONAL", category="BROKEN_LINK",
        title="Broken Link Returning HTTP 404", description="404 link on page 1",
        severity="MEDIUM", affected_url="https://canon.example.local/a",
        verification_status="VERIFIED", confidence_score=0.95,
    )
    f2 = Finding(
        target_id=t.id, audit_type="FUNCTIONAL", category="BROKEN_LINK",
        title="Broken Link Returning HTTP 404", description="404 link on page 2",
        severity="MEDIUM", affected_url="https://canon.example.local/b",
        verification_status="UNTESTED", confidence_score=0.70,
    )
    f3 = Finding(
        target_id=t.id, audit_type="SECURITY", category="HEADERS",
        title="Missing Referrer-Policy Header", description="Missing header",
        severity="LOW", affected_url="https://canon.example.local/",
        verification_status="REPRODUCED", confidence_score=0.90,
    )
    db_session.add_all([f1, f2, f3])
    db_session.commit()

    res = CanonicalFindingService.cluster_findings(db_session, target_id=t.id, operator_name="pytest")
    assert res["raw_observations_count"] == 3
    assert res["canonical_defects_count"] == 2

    canon_404 = db_session.query(CanonicalDefect).filter(
        CanonicalDefect.target_id == t.id,
        CanonicalDefect.title == "Broken Link Returning HTTP 404",
    ).first()
    canon_ref = db_session.query(CanonicalDefect).filter(
        CanonicalDefect.target_id == t.id,
        CanonicalDefect.title == "Missing Referrer-Policy Header",
    ).first()
    assert canon_404 is not None and canon_404.defect_scope == "TEMPLATE_SHARED"
    assert canon_404.raw_observation_count == 2
    assert canon_404.representative_finding_id == f1.id
    assert canon_ref is not None and canon_ref.defect_scope == "SITE_WIDE_CONFIG"

    split_def = CanonicalFindingService.split_canonical_defect(
        db_session, source_defect_id=canon_404.id, finding_ids=[f2.id],
        new_title="Secondary Page Broken Link", reason="Separate component owner",
    )
    assert split_def.raw_observation_count == 1
    db_session.refresh(canon_404)
    assert canon_404.raw_observation_count == 1

    merged = CanonicalFindingService.merge_canonical_defects(
        db_session, source_defect_ids=[split_def.id], target_defect_id=canon_404.id,
        reason="Re-confirmed same template footer root cause",
    )
    assert merged.raw_observation_count == 2

    reassigned = CanonicalFindingService.reassign_finding(
        db_session, finding_id=f2.id, target_defect_id=canon_ref.id,
        reason="Test reassignment",
    )
    assert reassigned.raw_observation_count == 2
    assert len({canonical.audit_type for canonical in reassigned.findings}) == 2
    assert reassigned.defect_scope == "MULTI_ENGINE_SYMPTOM"
    # Raw findings never deleted
    assert db_session.query(Finding).filter(Finding.target_id == t.id).count() == 3
    assert db_session.query(CanonicalDefectAuditLog).count() >= 4


# ---------------------------------------------------------------------------
# 4. Workstream D: Evidence Reconciliation, PNG IHDR Validation & Quarantine
# ---------------------------------------------------------------------------
def test_04_evidence_reconciliation_png_validation_and_quarantine(prod_read_db: Session, tmp_path: Path):
    """Validates PNG IHDR signature verification, stub rejection, and honest DB-vs-disk telemetry."""
    # Reject 20-byte & 43-byte synthetic stubs
    assert EvidenceVaultService.validate_png_artifact(b"\x89PNG\r\n\x1a\n" + b"0" * 12)["is_stub"] is True
    assert EvidenceVaultService.validate_png_artifact(b"fake_png_stub_43_bytes_____________________")["valid"] is False

    # Validate live laboratory screenshots
    lab_shots = sorted(Path("data/lab_evidence/screenshots").glob("*.png"))
    assert len(lab_shots) >= 1
    for shot in lab_shots:
        chk = EvidenceVaultService.validate_png_artifact(shot)
        assert chk["valid"] is True and chk["width"] > 0 and chk["height"] > 0

    # Honest reconciliation against real production DB & data/evidence
    recon = EvidenceVaultService.reconcile_database_and_disk(
        prod_read_db,
        vault_root=Path("data/evidence"),
        quarantine_root=Path("data/evidence_quarantine/test_leaks"),
    )
    dbm = recon["database_metrics"]
    dsm = recon["disk_metrics"]
    assert dbm["total_evidence_records"] == 444
    assert dbm["inline_payload_records"] == 444
    assert dbm["inline_valid_sha256"] == 444
    assert dbm["db_payload_integrity_pct"] == 100.0
    assert dbm["file_backed_records"] == 0
    assert dbm["physical_disk_coverage_pct"] == 0.0
    assert dbm["disk_artifact_integrity_pct"] is None
    assert dsm["historical_validation_exports_count"] == 6
    assert dsm["quarantined_test_leaks_count"] == 126
    assert dsm["unreferenced_orphan_files_count"] == 0

    manifest = json.loads(Path("data/evidence_quarantine/test_leaks/quarantine_manifest.json").read_text(encoding="utf-8"))
    assert manifest["total_quarantined_files"] == 126


# ---------------------------------------------------------------------------
# 5. Workstream E: Browser Automation Reliability & SSRF Guardrail
# ---------------------------------------------------------------------------
def test_05_browser_rendering_ssrf_spa_overflow_and_assets(ephemeral_lab_url: str, tmp_path: Path):
    """Tests SSRF private blocking, SPA DOM hydration, 375x812 overflow, and broken 404 resources."""
    with pytest.raises(BrowserSecurityViolation):
        BrowserRenderingService.render_page(
            f"{ephemeral_lab_url}/compliant",
            allow_private_lab=False,
        )

    shots_dir = tmp_path / "pw_shots"

    # /spa deterministic hydration wait + DOM delta check
    static_spa_html = httpx.get(f"{ephemeral_lab_url}/spa", timeout=5.0).text
    spa_render = BrowserRenderingService.render_page(
        f"{ephemeral_lab_url}/spa",
        allow_private_lab=True,
        wait_for_selector="h2",
        screenshot_dir=shots_dir,
    )
    assert spa_render["wait_telemetry"]["dom_stable"] is True
    assert spa_render["png_validation"]["valid"] is True
    spa_diff = BrowserRenderingService.compare_static_vs_rendered(static_spa_html, spa_render["rendered_html"])
    assert spa_diff["is_client_side_rendered"] is True
    assert spa_diff["injected_links_count"] >= 2
    assert spa_diff["rendered_element_count"] > spa_diff["static_element_count"]

    # /responsive-defects desktop vs mobile 375x812 horizontal overflow proof
    resp_pair = BrowserRenderingService.render_responsive_pair(
        f"{ephemeral_lab_url}/responsive-defects",
        allow_private_lab=True,
        screenshot_dir=shots_dir,
    )
    assert resp_pair["desktop_overflow_detected"] is False
    assert resp_pair["mobile_overflow_detected"] is True
    assert resp_pair["mobile_overflow_px"] > 500
    assert resp_pair["mobile"]["png_validation"]["width"] > 375

    # /broken-links HTTP 404 subresource interception (/assets/missing-style.css)
    bl_render = BrowserRenderingService.render_page(
        f"{ephemeral_lab_url}/broken-links",
        allow_private_lab=True,
        capture_screenshot=False,
    )
    failed_urls = [r.get("url", "") for r in bl_render["failed_resources"] if r.get("status") == 404]
    assert any("missing-style.css" in u for u in failed_urls)


# ---------------------------------------------------------------------------
# 6. Workstream F: Sequential 10-Step Operator Workflow & Manual Sign-Offs
# ---------------------------------------------------------------------------
def test_06_operator_workflow_sequential_and_manual_signoff(db_session: Session):
    """Validates sequential enforcement, manual sign-off gates (Steps 2,7,9,10), and ActivityHistory."""
    t = Target(name="Workflow Target", domain="workflow.example.local", url="https://workflow.example.local")
    db_session.add(t)
    db_session.commit()

    wf = OperatorWorkflowService.get_or_init_workflow(db_session, t.id)
    assert wf["current_step"] == 1
    assert wf["is_completed"] is False
    assert len(wf["steps"]) == 10

    # Skipping step 1 must raise ValueError
    with pytest.raises(ValueError, match="Sequential progression enforced"):
        OperatorWorkflowService.complete_step(db_session, t.id, step_number=3)

    # Step 1 succeeds without sign-off
    wf = OperatorWorkflowService.complete_step(db_session, t.id, step_number=1, notes="Target confirmed")
    assert wf["current_step"] == 2

    # Step 2 requires manual_signoff=True
    with pytest.raises(ValueError, match="manual_signoff=True"):
        OperatorWorkflowService.complete_step(db_session, t.id, step_number=2, manual_signoff=False)

    # Complete all 10 steps sequentially respecting manual sign-off steps (2, 7, 9, 10)
    signoff_steps = {2, 7, 9, 10}
    for s in range(2, 11):
        wf = OperatorWorkflowService.complete_step(
            db_session,
            t.id,
            step_number=s,
            operator_name="Lead Researcher",
            notes=f"Step {s} completed",
            manual_signoff=(s in signoff_steps),
        )

    assert wf["is_completed"] is True
    assert wf["signed_off_by"] == "Lead Researcher"
    assert wf["signed_off_at"] is not None
    logs = db_session.query(ActivityHistory).filter(
        ActivityHistory.target_id == t.id,
        ActivityHistory.entity_type == "OperatorWorkflow",
    ).all()
    assert len(logs) == 10
    assert {l.action for l in logs} == {"APPROVE", "UPDATE"}
    assert sum(1 for l in logs if l.action == "APPROVE") == 4

    # Reset restores Step 1 and records reset audit event
    wf_reset = OperatorWorkflowService.reset_workflow(db_session, t.id)
    assert wf_reset["current_step"] == 1
    assert wf_reset["is_completed"] is False


# ---------------------------------------------------------------------------
# 7. Workstream G: Epistemically Stratified Professional Report Generation
# ---------------------------------------------------------------------------
def test_07_stratified_professional_reporting(db_session: Session):
    """Validates MD 14 sections, offline HTML (zero CDN), CSV prefix, and ReportGeneratorService Section 2.5."""
    t = Target(
        name="Reporting Target",
        domain="report.example.local",
        url="https://report.example.local/",
        authorization_status=AuthorizationStatus.UNAUTHORIZED_PASSIVE_ONLY.value,
        operator_approval_status=OperatorApprovalStatus.APPROVED.value,
    )
    db_session.add(t)
    db_session.flush()

    f_ver = Finding(
        target_id=t.id, audit_type="SECURITY", category="HEADERS",
        title="Missing CSP Header", description="No Content-Security-Policy returned.",
        severity="MEDIUM", verification_status="VERIFIED", confidence_score=0.95,
        affected_url="https://report.example.local/",
    )
    f_unv = Finding(
        target_id=t.id, audit_type="SEO", category="META",
        title="Missing Meta Description", description="Empty meta description.",
        severity="LOW", verification_status="UNTESTED", confidence_score=0.70,
        affected_url="https://report.example.local/",
    )
    f_inc = Finding(
        target_id=t.id, audit_type="FUNCTIONAL", category="AVAILABILITY",
        title="HTTP 403 WAF Interstitial", description="Blocked by challenge.",
        severity="INFO", verification_status="INCONCLUSIVE", confidence_score=0.50,
        affected_url="https://report.example.local/login",
    )
    f_fp = Finding(
        target_id=t.id, audit_type="BUSINESS_QUALITY", category="UX",
        title="False Positive Banner Flag", description="Suppressed.",
        severity="LOW", verification_status="FALSE_POSITIVE", confidence_score=0.20,
        affected_url="https://report.example.local/",
    )
    db_session.add_all([f_ver, f_unv, f_inc, f_fp])
    db_session.commit()
    CanonicalFindingService.cluster_findings(db_session, target_id=t.id)

    md_out = ProfessionalReportGenerator.generate_markdown_report(db_session, t.id)
    for i, heading in enumerate([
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
    ], 1):
        assert heading in md_out, f"Missing Section {i}: {heading}"

    assert "INDEPENDENTLY_VERIFIED" in md_out
    assert "UNVERIFIED_AUTOMATED_OBSERVATION" in md_out
    assert "INCONCLUSIVE" in md_out
    assert "FALSE_POSITIVE" in md_out

    html_out = ProfessionalReportGenerator.generate_html_report(db_session, t.id)
    assert "cdn.tailwindcss.com" not in html_out
    assert "@media print" in html_out

    csv_out = ProfessionalReportGenerator.generate_csv_report(db_session, t.id)
    assert csv_out.startswith("Finding ID,Target Domain,Audit Domain,Category,Title,Severity")
    assert "Canonical Defect ID" in csv_out.splitlines()[0]
    assert "Epistemic Stratum" in csv_out.splitlines()[0]

    compiled = ReportGeneratorService.compile_report(
        db_session,
        target=t,
        findings=[f_ver, f_unv, f_inc, f_fp],
        template_type=ReportTemplate.STANDARD_DISCLOSURE,
        output_format=ReportFormat.MARKDOWN,
    )
    assert "## 2.5 Epistemic Classification & Canonical Summary" in compiled.content
    assert Path(compiled.file_path).exists()


# ---------------------------------------------------------------------------
# 8. Workstream H: External Engagement Readiness 7-Point Gate
# ---------------------------------------------------------------------------
def test_08_engagement_readiness_production_blocked_vs_lab_ready(prod_read_db: Session, db_session: Session):
    """Confirms 0/96 authentic targets pass active engagement vs 7/7 pass on authorized lab profile."""
    summary = EngagementReadinessService.evaluate_portfolio_summary(prod_read_db)
    assert summary["total_targets"] == 96
    assert summary["ready_for_active_engagement_count"] == 0
    assert summary["passive_only_blocked_count"] == 96

    # Authorized lab target passes 7/7 criteria
    lab_target = LabService.get_or_create_lab_target(db_session, base_url="http://127.0.0.1:8765")
    assessment = EngagementReadinessService.evaluate_target(db_session, lab_target.id)
    assert assessment["ready_for_active_engagement"] is True
    assert assessment["passed_criteria_count"] == 7
    assert assessment["total_criteria_count"] == 7

    # Expiring the authorization window must immediately block active engagement
    lab_target.authorized_until = datetime.now(timezone.utc) - timedelta(days=1)
    db_session.commit()
    expired_eval = EngagementReadinessService.evaluate_target(db_session, lab_target.id)
    assert expired_eval["ready_for_active_engagement"] is False
    assert expired_eval["allowed_posture"] == "PASSIVE_PUBLIC_INSPECTION_ONLY"


# ---------------------------------------------------------------------------
# 9. API Endpoints, Baseline DB Non-Pollution & All 13 Phase W Deliverables
# ---------------------------------------------------------------------------
def test_09_api_endpoints_baseline_preservation_and_deliverables(prod_read_db: Session):
    """Verifies FastAPI endpoints, untouched authentic baseline counts, and all 13 Phase W files."""
    client = TestClient(app)

    r_fx = client.get("/api/v1/lab/fixtures")
    assert r_fx.status_code == 200
    assert len(r_fx.json()["data"]) == 9

    r_bmk = client.get("/api/v1/lab/benchmarks")
    assert r_bmk.status_code == 200
    assert len(r_bmk.json()["data"]["supported_engines"]) == 12

    r_rec = client.get("/api/v1/evidence/reconciliation")
    assert r_rec.status_code == 200
    rec_data = r_rec.json()["data"]["database_metrics"]
    assert rec_data["db_payload_integrity_pct"] == 100.0
    assert rec_data["physical_disk_coverage_pct"] == 0.0

    r_can = client.get("/api/v1/findings/canonical?page=1&page_size=5")
    assert r_can.status_code == 200
    can_sum = r_can.json()["data"]["summary"]
    assert can_sum["raw_observations_count"] == 1009
    assert can_sum["canonical_defects_count"] == 165

    r_ready = client.get("/api/v1/targets/engagement-readiness/summary")
    assert r_ready.status_code == 200
    assert r_ready.json()["data"]["ready_for_active_engagement_count"] == 0
    assert r_ready.json()["data"]["passive_only_blocked_count"] == 96

    # Verify authentic SQLite invariants remain untouched
    assert prod_read_db.query(Target).count() == 96
    assert prod_read_db.query(Finding).count() == 1009
    subs = prod_read_db.query(Submission).all()
    assert len(subs) == 2 and all(s.status == "DRAFT" for s in subs)

    conn = sqlite3.connect("data/proofhuntx.db")
    try:
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()

    # Verify all 13 required Phase W root deliverables exist and are non-trivial
    deliverables = [
        "PHASE_W_IMPLEMENTATION_PLAN.md",
        "PHASE_W_ENGINE_BENCHMARK_RESULTS.csv",
        "PHASE_W_LABORATORY_INTEGRATION_REPORT.md",
        "PHASE_W_BENCHMARK_METHODOLOGY.md",
        "PHASE_W_CANONICAL_FINDING_REPORT.md",
        "PHASE_W_EVIDENCE_RECONCILIATION_REPORT.md",
        "PHASE_W_BROWSER_RELIABILITY_REPORT.md",
        "PHASE_W_OPERATOR_WORKFLOW_REPORT.md",
        "PHASE_W_REPORT_QUALITY_REPORT.md",
        "PHASE_W_EXTERNAL_ENGAGEMENT_READINESS.md",
        "PHASE_W_PORTFOLIO_DEMONSTRATION_PLAN.md",
        "PHASE_W_TEST_RESULTS.md",
        "PHASE_W_LIMITATIONS_AND_REMAINING_WORK.md",
    ]
    for d in deliverables:
        p = Path(d)
        assert p.exists(), f"Missing Phase W deliverable: {d}"
        assert p.stat().st_size >= 500, f"Phase W deliverable too small: {d} ({p.stat().st_size} bytes)"
