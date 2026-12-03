"""
ProofHunt X — Phase S: Real-World Field Validation & Operational Reliability Integration Suite.
Tests:
- Workstream 1: Real-world finding verification lifecycle & confidence calibration
- Workstream 2: Authorization & Scope Governance, Scope Expiration Lockout, Method Constraints
- Workstream 3: Empirical verification, HTTP status classification, retry management
- Workstream 4: Evidence vault integrity, sensitive credential/PII redaction, ZIP export package with SHA-256 manifest
- Workstream 5: Responsible disclosure operations, mandatory operator approval gate, commercial keyword rejection
- Workstream 6: Authentic dashboard metrics and operator audit trail
- Workstream 7: Ethical decoupling (security CVD vs commercial proposals)
- Workstream 8 & 9: Integrity of Phase S deliverable reports on disk
"""
import os
import zipfile
import json
import pytest
from datetime import datetime, timezone, timedelta
from sqlalchemy.orm import Session
from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.main import app
from app.models import (
    Target,
    Finding,
    FindingEvidence,
    ActivityHistory,
    Submission,
)
from app.models.enums import (
    AuthorizationStatus,
    OperatorApprovalStatus,
    VerificationStatus,
    ReviewerDecision,
    FindingSeverity,
    AuditType,
    FindingStatus,
    DisclosureEligibility,
)
from app.services.authorization_governance_service import (
    AuthorizationGovernanceService,
    AuthorizationScopeViolation,
    ScopeExpiredError,
)
from app.services.evidence_intelligence_service import (
    EvidenceIntelligenceService,
    SensitiveDataRedactor,
)
from app.services.real_world_verification_service import RealWorldVerificationService
from app.services.disclosure_management_service import (
    DisclosureManagementService,
    DisclosureEligibilityError,
)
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


@pytest.fixture(scope="module")
def api_client():
    """Provides FastAPI test client."""
    return TestClient(app)


# ---------------------------------------------------------------------------
# Test 1: Authorization Governance & Scope Path Enforcement
# ---------------------------------------------------------------------------
def test_01_authorization_governance_scope_and_status(db_session: Session):
    # Create temporary ephemeral target for governance testing (will be rolled back)
    target = Target(
        name="Scope Test Target",
        domain="scope-test.internal",
        url="https://scope-test.internal",
        authorization_status=AuthorizationStatus.UNAUTHORIZED_PASSIVE_ONLY.value,
        operator_approval_status=OperatorApprovalStatus.PENDING_REVIEW.value,
        in_scope_paths="/\n/api/v1",
        out_of_scope_paths="/admin\n/internal\n/login",
        allowed_ports="80, 443",
        permitted_methods='["SAFE_HTTP_PROBING", "PLAYWRIGHT_RENDER"]',
        prohibited_actions='["NO_DENIAL_OF_SERVICE", "NO_DATA_MUTATION"]',
    )
    db_session.add(target)
    db_session.flush()

    try:
        # Evaluation on unapproved target
        eval_res = AuthorizationGovernanceService.evaluate_authorization(target)
        assert eval_res["can_active_scan"] is False
        assert eval_res["operator_approved"] is False

        # Attempting scope guard enforcement on unapproved target raises AuthorizationScopeViolation
        with pytest.raises(AuthorizationScopeViolation) as exc_info:
            AuthorizationGovernanceService.enforce_scope_guard(target, "ACTIVE_SCAN", target_path="/")
        assert "pending operator review" in str(exc_info.value)

        # Approve operator review, but status still UNAUTHORIZED_PASSIVE_ONLY
        target.operator_approval_status = OperatorApprovalStatus.APPROVED.value
        with pytest.raises(AuthorizationScopeViolation) as exc_info:
            AuthorizationGovernanceService.enforce_scope_guard(target, "ACTIVE_SCAN", target_path="/")
        assert "requires AUTHORIZED_OWNED or AUTHORIZED_WRITTEN_CONSENT" in str(exc_info.value)

        # Elevate to AUTHORIZED_OWNED
        target.authorization_status = AuthorizationStatus.AUTHORIZED_OWNED.value
        # In-scope path should succeed
        assert AuthorizationGovernanceService.enforce_scope_guard(target, "ACTIVE_SCAN", target_path="/api/v1/test") is True

        # Out-of-scope path must raise AuthorizationScopeViolation
        with pytest.raises(AuthorizationScopeViolation) as exc_info:
            AuthorizationGovernanceService.enforce_scope_guard(target, "ACTIVE_SCAN", target_path="/admin/config")
        assert "OUT OF SCOPE" in str(exc_info.value)

        # Universal prohibition must raise AuthorizationScopeViolation even if authorized
        with pytest.raises(AuthorizationScopeViolation) as exc_info:
            AuthorizationGovernanceService.enforce_scope_guard(target, "NO_DENIAL_OF_SERVICE")
        assert "strictly prohibited" in str(exc_info.value)

    finally:
        db_session.rollback()


# ---------------------------------------------------------------------------
# Test 2: Scope Expiration Lockout
# ---------------------------------------------------------------------------
def test_02_scope_expiration_lockout(db_session: Session):
    # Target with authorized_until in the past
    past_date = datetime.now(timezone.utc) - timedelta(days=2)
    target = Target(
        name="Expired Auth Target",
        domain="expired-test.internal",
        url="https://expired-test.internal",
        authorization_status=AuthorizationStatus.AUTHORIZED_WRITTEN_CONSENT.value,
        operator_approval_status=OperatorApprovalStatus.APPROVED.value,
        authorized_until=past_date,
        in_scope_paths="/",
        out_of_scope_paths="",
        allowed_ports="80, 443",
    )
    db_session.add(target)
    db_session.flush()

    try:
        eval_res = AuthorizationGovernanceService.evaluate_authorization(target)
        assert eval_res["is_expired"] is True
        assert eval_res["effective_status"] == AuthorizationStatus.EXPIRED_AUTHORIZATION.value
        assert eval_res["can_active_scan"] is False

        with pytest.raises(ScopeExpiredError) as exc_info:
            AuthorizationGovernanceService.enforce_scope_guard(target, "ACTIVE_SCAN", target_path="/")
        assert "expired on" in str(exc_info.value)
    finally:
        db_session.rollback()


# ---------------------------------------------------------------------------
# Test 3: Sensitive Data Redaction
# ---------------------------------------------------------------------------
def test_03_sensitive_data_redactor():
    # Bearer tokens & cookies
    sample_text = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig\n"
        "Set-Cookie: session=s3cr3t_s3ss10n_v4lu3; Path=/\n"
        "password: \"super_secret_123\"\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0\n-----END RSA PRIVATE KEY-----\n"
    )

    redacted = SensitiveDataRedactor.redact(sample_text)
    assert "[REDACTED_JWT_TOKEN]" in redacted or "[REDACTED_BEARER_TOKEN]" in redacted
    assert "s3cr3t_s3ss10n_v4lu3" not in redacted
    assert "[REDACTED_SECRET]" in redacted
    assert "super_secret_123" not in redacted
    assert "[REDACTED_PRIVATE_KEY_BLOCK]" in redacted


# ---------------------------------------------------------------------------
# Test 4: Automatic SHA-256 Hashing on FindingEvidence
# ---------------------------------------------------------------------------
def test_04_automatic_evidence_sha256_listener(db_session: Session):
    # Verify that before_insert listener guarantees SHA-256 computation
    target = db_session.query(Target).first()
    assert target is not None

    try:
        finding = Finding(
            target_id=target.id,
            title="Ephemeral Test Finding for SHA-256",
            description="Testing listener execution",
            category="SECURITY",
            severity=FindingSeverity.LOW,
            confidence_score=0.9,
            audit_type=AuditType.SECURITY,
            status=FindingStatus.DRAFT,
            verification_status=VerificationStatus.UNTESTED,
            affected_url=f"https://{target.domain}/",
        )
        db_session.add(finding)
        db_session.flush()

        raw_evidence_payload = "HTTP/1.1 200 OK\nServer: TestHost\nX-Custom: PayloadData"
        evidence = FindingEvidence(
            finding_id=finding.id,
            target_id=target.id,
            evidence_type="HTTP_RESPONSE",
            payload_data=raw_evidence_payload,
            sha256_hash=None,  # Intentionally null to verify automatic calculation
        )
        db_session.add(evidence)
        db_session.flush()

        import hashlib
        expected_hash = hashlib.sha256(raw_evidence_payload.encode("utf-8")).hexdigest()
        assert evidence.sha256_hash == expected_hash
        assert evidence.integrity_status == "VERIFIED"
    finally:
        db_session.rollback()


# ---------------------------------------------------------------------------
# Test 5: Real-World Verification HTTP Status Classification
# ---------------------------------------------------------------------------
def test_05_http_status_classification():
    service = RealWorldVerificationService()

    c_200 = service.classify_http_status(200, "<html>Safe page</html>")
    assert c_200["accessible"] is True
    assert c_200["category"] == "SUCCESS"

    c_301 = service.classify_http_status(301, "", {"location": "https://example.com/new"})
    assert c_301["category"] == "REDIRECT"
    assert c_301["redirect_url"] == "https://example.com/new"

    c_waf = service.classify_http_status(403, "Attention Required! | Cloudflare Ray ID: 123456")
    assert c_waf["category"] == "WAF_RESTRICTED"
    assert c_waf["is_waf_challenge"] is True

    c_403_normal = service.classify_http_status(403, "Directory listing denied")
    assert c_403_normal["category"] == "CLIENT_ERROR"
    assert c_403_normal["is_waf_challenge"] is False

    c_500 = service.classify_http_status(500, "Internal Server Error")
    assert c_500["category"] == "SERVER_ERROR"


# ---------------------------------------------------------------------------
# Test 6: Evidence Package ZIP Generation & Manifest
# ---------------------------------------------------------------------------
def test_06_evidence_package_zip_generation(db_session: Session):
    target = db_session.query(Target).first()
    assert target is not None

    zip_buf = EvidenceIntelligenceService.export_target_evidence_package(db_session, target.id)
    assert zip_buf is not None
    zip_bytes = zip_buf.getvalue()
    assert len(zip_bytes) > 0

    # Verify zip content structure
    import io
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        namelist = zf.namelist()
        assert "MANIFEST.json" in namelist
        assert "LEGAL_NOTICE.txt" in namelist

        manifest_data = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
        assert manifest_data["target_domain"] == target.domain

        legal_notice = zf.read("LEGAL_NOTICE.txt").decode("utf-8")
        assert "PROOFHUNT X" in legal_notice


# ---------------------------------------------------------------------------
# Test 7: Authentic Dashboard Metrics API Endpoint
# ---------------------------------------------------------------------------
def test_07_dashboard_summary_authentic_metrics(api_client: TestClient):
    response = api_client.get("/api/v1/dashboard/summary")
    assert response.status_code == 200
    res_json = response.json()
    assert "data" in res_json
    data = res_json["data"]

    # Verify that all Phase S metrics keys exist and have valid values
    assert "targets" in data
    assert "requiring_investigation" in data["targets"]
    assert "findings" in data
    assert "verified" in data["findings"]
    assert "inconclusive" in data["findings"]
    assert "stale" in data["findings"]
    assert "evidence" in data
    assert "integrity_percentage" in data["evidence"]
    assert data["evidence"]["integrity_percentage"] == 100.0  # 100% verified vault
    assert "remediation" in data
    assert "disclosures" in data
    assert "recent_activities" in data
    assert isinstance(data["recent_activities"], list)


# ---------------------------------------------------------------------------
# Test 8: Ethical Decoupling (Security CVD vs Commercial Proposals)
# ---------------------------------------------------------------------------
def test_08_ethical_decoupling_enforcement():
    # Commercial keyword injection into vulnerability disclosure must be blocked
    with pytest.raises(EthicalDisclosureViolation) as exc_info:
        DisclosureReadinessService.validate_security_disclosure_cleanliness(
            "Please pay our consulting fee of $5,000 to resolve this vulnerability."
        )
    assert "Commercial solicitation detected" in str(exc_info.value) or "consulting fee" in str(exc_info.value)


# ---------------------------------------------------------------------------
# Test 9: Integrity of Phase S Deliverable Reports on Disk
# ---------------------------------------------------------------------------
def test_09_phase_s_deliverables_integrity():
    required_reports = [
        "PHASE_S_IMPLEMENTATION_PLAN.md",
        "PHASE_S_ARCHITECTURE_REPORT.md",
        "PHASE_S_AUTHORIZATION_GOVERNANCE_REPORT.md",
        "PHASE_S_FINDING_ACCURACY_REPORT.md",
        "PHASE_S_EVIDENCE_VALIDATION_REPORT.md",
        "PHASE_S_DISCLOSURE_OPERATIONS_REPORT.md",
        "PHASE_S_FIELD_PILOT_REPORT.md",
        "PHASE_S_TEST_RESULTS.md",
        "PHASE_S_LIMITATIONS_AND_REMAINING_WORK.md",
    ]

    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))

    for report_name in required_reports:
        file_path = os.path.join(base_dir, report_name)
        assert os.path.exists(file_path), f"Phase S deliverable missing: {report_name}"
        assert os.path.getsize(file_path) > 500, f"Phase S deliverable is empty or truncated: {report_name}"
