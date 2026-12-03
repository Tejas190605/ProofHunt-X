"""Comprehensive REST API Integration & CRUD Test Suite for ProofHunt X."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.main import app
from app.database import Base, get_db
from app.models.enums import AuditType, FindingSeverity, FindingStatus, OpportunityStatus


@pytest.fixture(scope="function")
def client_and_db():
    """Create a TestClient with an isolated in-memory SQLite database using StaticPool."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, TestingSessionLocal

    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)


# -------------------------------------------------------------
# 1. Health Checks & Middleware
# -------------------------------------------------------------

def test_liveness_and_readiness_probes(client_and_db):
    """Verify /health and /health/ready probes and correlation headers."""
    client, _ = client_and_db

    # Liveness
    live_res = client.get("/api/v1/health")
    assert live_res.status_code == 200
    assert live_res.json()["status"] == "healthy"
    assert "X-Request-ID" in live_res.headers
    assert "X-Response-Time-MS" in live_res.headers

    # Readiness
    ready_res = client.get("/api/v1/health/ready")
    assert ready_res.status_code == 200
    assert ready_res.json()["status"] in ["ready", "degraded"]


# -------------------------------------------------------------
# 2. Centralized Error Handling & Validation
# -------------------------------------------------------------

def test_centralized_error_handling(client_and_db):
    """Verify EntityNotFoundException, DuplicateEntityException, and validation formats."""
    client, _ = client_and_db

    # 404 Not Found
    res_404 = client.get("/api/v1/targets/non-existent-uuid")
    assert res_404.status_code == 404
    body_404 = res_404.json()
    assert body_404["success"] is False
    assert "not found" in body_404["message"].lower()

    # Create target
    client.post("/api/v1/targets", json={"name": "Org 1", "domain": "conflict.test"})

    # 409 Duplicate
    res_409 = client.post("/api/v1/targets", json={"name": "Org 2", "domain": "conflict.test"})
    assert res_409.status_code == 409
    body_409 = res_409.json()
    assert body_409["success"] is False
    assert "already exists" in body_409["message"].lower()

    # 422 Validation Error
    res_422 = client.post("/api/v1/targets", json={"name": "O"})  # name min_length is 2
    assert res_422.status_code == 422
    body_422 = res_422.json()
    assert body_422["success"] is False
    assert len(body_422["errors"]) > 0


# -------------------------------------------------------------
# 3. Targets CRUD, Search, Filter, Sort, Pagination
# -------------------------------------------------------------

def test_targets_crud_and_query_features(client_and_db):
    """Test full Target CRUD with search, filter, and sorting."""
    client, _ = client_and_db

    # Create multiple targets
    client.post("/api/v1/targets", json={"name": "Alpha Defense", "domain": "alpha.test", "status": "ACTIVE"})
    client.post("/api/v1/targets", json={"name": "Beta Systems", "domain": "beta.test", "status": "PAUSED"})
    create_res = client.post("/api/v1/targets", json={"name": "Gamma Security", "domain": "gamma.test", "status": "ACTIVE"})
    gamma_id = create_res.json()["data"]["id"]

    # Filter by status
    res_active = client.get("/api/v1/targets?status=ACTIVE")
    assert res_active.status_code == 200
    assert res_active.json()["data"]["total"] == 2

    # Search
    res_search = client.get("/api/v1/targets?search=Gamma")
    assert res_search.status_code == 200
    assert res_search.json()["data"]["total"] == 1
    assert res_search.json()["data"]["items"][0]["domain"] == "gamma.test"

    # Sorting
    res_sort = client.get("/api/v1/targets?sort_by=name&sort_order=asc")
    assert res_sort.status_code == 200
    names = [t["name"] for t in res_sort.json()["data"]["items"]]
    assert names == sorted(names)

    # Update
    update_res = client.put(f"/api/v1/targets/{gamma_id}", json={"name": "Gamma Labs Updated"})
    assert update_res.status_code == 200
    assert update_res.json()["data"]["name"] == "Gamma Labs Updated"

    # Delete
    del_res = client.delete(f"/api/v1/targets/{gamma_id}")
    assert del_res.status_code == 200
    assert client.get(f"/api/v1/targets/{gamma_id}").status_code == 404

    # Test SSRF rejection on analyze endpoint
    res_ssrf = client.post("/api/v1/targets/analyze", json={"url": "http://127.0.0.1:8000"})
    assert res_ssrf.status_code == 422
    assert "ssrf" in res_ssrf.json()["message"].lower()

    # Test Bulk Import endpoint
    import_payload = {
        "content": "URL,Category,Priority\nhttps://import-test-1.org,FinTech,HIGH\nhttps://import-test-2.org,SaaS,MEDIUM\n",
        "format_type": "CSV",
        "default_priority": "MEDIUM",
        "probe_metadata": False,
    }
    res_import = client.post("/api/v1/targets/import", json=import_payload)
    assert res_import.status_code == 200
    import_data = res_import.json()["data"]
    assert import_data["created_count"] == 2
    assert import_data["skipped_duplicate_count"] == 0


# -------------------------------------------------------------
# 4. Investigations CRUD & Auto-provisioned Audit Jobs
# -------------------------------------------------------------

def test_investigations_crud(client_and_db):
    """Test creating, reading, updating, and deleting an investigation."""
    client, _ = client_and_db
    t_res = client.post("/api/v1/targets", json={"name": "Invest Target", "domain": "invest.test"})
    target_id = t_res.json()["data"]["id"]

    # Create with Security & Accessibility jobs
    payload = {
        "target_id": target_id,
        "name": "Q4 Comprehensive Assessment",
        "audit_types": ["SECURITY", "ACCESSIBILITY"],
        "scope_urls": ["https://invest.test/login"],
    }
    inv_res = client.post("/api/v1/investigations", json=payload)
    assert inv_res.status_code == 201
    inv_id = inv_res.json()["data"]["id"]
    assert len(inv_res.json()["data"]["audit_jobs"]) == 2

    # Update status to RUNNING
    up_res = client.put(f"/api/v1/investigations/{inv_id}", json={"status": "RUNNING", "summary": "Active scan"})
    assert up_res.status_code == 200
    assert up_res.json()["data"]["status"] == "RUNNING"
    assert up_res.json()["data"]["started_at"] is not None

    # Get single
    get_res = client.get(f"/api/v1/investigations/{inv_id}")
    assert get_res.status_code == 200
    assert get_res.json()["data"]["id"] == inv_id

    # Delete
    assert client.delete(f"/api/v1/investigations/{inv_id}").status_code == 200


# -------------------------------------------------------------
# 5. Standardized Findings CRUD & Filters
# -------------------------------------------------------------

def test_findings_crud_and_standardized_contract(client_and_db):
    """Test standardized finding across all audit types with CRUD."""
    client, _ = client_and_db
    t_res = client.post("/api/v1/targets", json={"name": "Findings Target", "domain": "findings.test"})
    target_id = t_res.json()["data"]["id"]

    # Create Security finding
    sec_payload = {
        "target_id": target_id,
        "audit_type": "SECURITY",
        "category": "IDOR",
        "title": "Direct object reference in user profile endpoint",
        "description": "User ID in parameter allows cross-account access.",
        "severity": "HIGH",
        "status": "CONFIRMED",
        "affected_url": "https://findings.test/api/user/102",
        "cvss_score": 8.1,
    }
    sec_res = client.post("/api/v1/findings", json=sec_payload)
    assert sec_res.status_code == 201
    finding_id = sec_res.json()["data"]["id"]

    # Create Performance finding
    perf_payload = {
        "target_id": target_id,
        "audit_type": "PERFORMANCE",
        "category": "LCP",
        "title": "Largest Contentful Paint exceeds 4000ms",
        "description": "Unoptimized hero image delays render.",
        "severity": "LOW",
        "status": "DRAFT",
        "affected_url": "https://findings.test/",
    }
    assert client.post("/api/v1/findings", json=perf_payload).status_code == 201

    # Filter by audit_type
    filter_res = client.get(f"/api/v1/findings?audit_type=SECURITY")
    assert filter_res.status_code == 200
    assert filter_res.json()["data"]["total"] == 1
    assert filter_res.json()["data"]["items"][0]["category"] == "IDOR"

    # Update finding
    up_res = client.put(f"/api/v1/findings/{finding_id}", json={"severity": "CRITICAL", "cvss_score": 9.2})
    assert up_res.status_code == 200
    assert up_res.json()["data"]["severity"] == "CRITICAL"
    assert up_res.json()["data"]["cvss_score"] == 9.2

    # Get details
    detail_res = client.get(f"/api/v1/findings/{finding_id}")
    assert detail_res.status_code == 200
    assert detail_res.json()["data"]["id"] == finding_id

    # Delete finding
    assert client.delete(f"/api/v1/findings/{finding_id}").status_code == 200


# -------------------------------------------------------------
# 6. Evidence Vault & Sensitive Path Sanitization
# -------------------------------------------------------------

def test_evidence_vault_and_path_sanitization(client_and_db):
    """Verify evidence attachment, listing, deletion, and path sanitization."""
    client, _ = client_and_db
    t_res = client.post("/api/v1/targets", json={"name": "Vault Target", "domain": "vault.test"})
    target_id = t_res.json()["data"]["id"]

    f_res = client.post("/api/v1/findings", json={
        "target_id": target_id,
        "audit_type": "SECURITY",
        "category": "XSS",
        "title": "Stored XSS in comments",
        "description": "Payload executes in administrator view",
        "severity": "HIGH",
        "affected_url": "https://vault.test/comments",
    })
    finding_id = f_res.json()["data"]["id"]

    # Attach evidence with absolute Windows path
    evidence_payload = {
        "evidence_type": "SCREENSHOT",
        "file_path": r"C:\Users\tejas\ProofHunt X\data\evidence\xss_proof.png",
        "content_type": "image/png",
        "caption": "Executed XSS modal box",
    }
    ev_res = client.post(f"/api/v1/findings/{finding_id}/evidence", json=evidence_payload)
    assert ev_res.status_code == 201
    ev_data = ev_res.json()["data"]
    evidence_id = ev_data["id"]

    # CRITICAL: Path must be sanitized to prevent leaking host user directory!
    assert "C:" not in ev_data["file_path"]
    assert "Users" not in ev_data["file_path"]
    assert "vault://" in ev_data["file_path"]

    # Read single evidence
    get_ev = client.get(f"/api/v1/evidence/{evidence_id}")
    assert get_ev.status_code == 200
    assert "vault://" in get_ev.json()["data"]["file_path"]

    # List evidence
    list_ev = client.get(f"/api/v1/evidence?finding_id={finding_id}")
    assert list_ev.status_code == 200
    assert list_ev.json()["data"]["total"] == 1

    # Delete evidence
    assert client.delete(f"/api/v1/evidence/{evidence_id}").status_code == 200


# -------------------------------------------------------------
# 7. Opportunity Intelligence CRUD
# -------------------------------------------------------------

def test_opportunities_crud(client_and_db):
    """Test opportunity creation, prioritization score sorting, update, and delete."""
    client, _ = client_and_db
    t_res = client.post("/api/v1/targets", json={"name": "Opp Target", "domain": "opp.test"})
    target_id = t_res.json()["data"]["id"]

    # Create high score opportunity
    opp1 = client.post("/api/v1/opportunities", json={
        "target_id": target_id,
        "title": "High Bounty Program Surface",
        "score": 92.5,
        "estimated_reward_min": 1000.0,
        "estimated_reward_max": 5000.0,
        "recommended_audits": ["SECURITY"],
    })
    assert opp1.status_code == 201
    opp1_id = opp1.json()["data"]["id"]

    # Create lower score opportunity
    client.post("/api/v1/opportunities", json={
        "target_id": target_id,
        "title": "A11y Remediation Contract",
        "score": 45.0,
        "estimated_reward_min": 200.0,
        "estimated_reward_max": 500.0,
    })

    # List sorted by score desc
    list_opp = client.get("/api/v1/opportunities?sort_by=score&sort_order=desc")
    assert list_opp.status_code == 200
    scores = [o["score"] for o in list_opp.json()["data"]["items"]]
    assert scores[0] >= scores[1]

    # Update
    up_res = client.put(f"/api/v1/opportunities/{opp1_id}", json={"status": "IN_PROGRESS", "score": 95.0})
    assert up_res.status_code == 200
    assert up_res.json()["data"]["score"] == 95.0

    # Delete
    assert client.delete(f"/api/v1/opportunities/{opp1_id}").status_code == 200


# -------------------------------------------------------------
# 8. Report Generator CRUD & Path Sanitization
# -------------------------------------------------------------

def test_reports_crud_and_sanitization(client_and_db):
    """Test report compilation, path sanitization, update, and delete."""
    client, _ = client_and_db
    t_res = client.post("/api/v1/targets", json={"name": "Report Target", "domain": "report.test"})
    target_id = t_res.json()["data"]["id"]

    rep_payload = {
        "target_id": target_id,
        "title": "Responsible Security Dossier 2026",
        "format": "MARKDOWN",
        "executive_summary": "Summary of critical vulnerabilities identified.",
    }
    create_rep = client.post("/api/v1/reports", json=rep_payload)
    assert create_rep.status_code == 201
    rep_id = create_rep.json()["data"]["id"]

    # Update
    up_rep = client.put(f"/api/v1/reports/{rep_id}", json={"status": "FINALIZED"})
    assert up_rep.status_code == 200
    assert up_rep.json()["data"]["status"] == "FINALIZED"

    # Search reports
    search_rep = client.get("/api/v1/reports?search=Dossier")
    assert search_rep.status_code == 200
    assert search_rep.json()["data"]["total"] == 1

    # Delete
    assert client.delete(f"/api/v1/reports/{rep_id}").status_code == 200


# -------------------------------------------------------------
# 9. Submission Tracker CRUD, Responses & Rewards
# -------------------------------------------------------------

def test_submissions_crud_and_correspondence(client_and_db):
    """Test submission tracking, responses logging, and reward capture."""
    client, _ = client_and_db
    t_res = client.post("/api/v1/targets", json={"name": "Submit Target", "domain": "submit.test"})
    target_id = t_res.json()["data"]["id"]

    sub_res = client.post("/api/v1/submissions", json={
        "target_id": target_id,
        "reference_code": "VDP-2026-001",
        "status": "SUBMITTED",
        "manual_approval_by": "test_researcher",
        "notes": "Sent via PGP encrypted email.",
    })
    assert sub_res.status_code == 201
    sub_id = sub_res.json()["data"]["id"]

    # Log response
    resp_payload = {
        "submission_id": sub_id,
        "responder_name": "Triage Analyst",
        "response_date": "2026-11-02T00:00:00Z",
        "message": "Report confirmed. Triaging fix.",
        "status_update": "TRIAGED",
    }
    resp_res = client.post(f"/api/v1/submissions/{sub_id}/responses", json=resp_payload)
    assert resp_res.status_code == 200

    # Log reward
    rew_payload = {
        "submission_id": sub_id,
        "reward_type": "BOUNTY_CASH",
        "monetary_amount": 2500.0,
        "currency": "USD",
        "hall_of_fame_url": "https://submit.test/hof",
    }
    rew_res = client.post(f"/api/v1/submissions/{sub_id}/rewards", json=rew_payload)
    assert rew_res.status_code == 200

    # Read updated submission
    get_sub = client.get(f"/api/v1/submissions/{sub_id}")
    assert get_sub.status_code == 200
    assert len(get_sub.json()["data"]["responses"]) == 1
    assert len(get_sub.json()["data"]["rewards"]) == 1
    assert get_sub.json()["data"]["rewards"][0]["monetary_amount"] == 2500.0

    # Delete
    assert client.delete(f"/api/v1/submissions/{sub_id}").status_code == 200


# -------------------------------------------------------------
# 10. Application Settings CRUD & Secrets Masking
# -------------------------------------------------------------

def test_settings_crud_and_secrets_masking(client_and_db):
    """Test setting management, category filtering, and secret masking."""
    client, _ = client_and_db

    # Create normal setting
    client.post("/api/v1/settings", json={
        "key": "playwright.timeout",
        "value": "45000",
        "category": "automation",
        "description": "Timeout in milliseconds",
        "is_secret": False,
    })

    # Create secret setting
    client.post("/api/v1/settings", json={
        "key": "security.api_token",
        "value": "secret_api_key_123456789",
        "category": "security",
        "description": "Integration token",
        "is_secret": True,
    })

    # Read secret setting - MUST BE MASKED!
    secret_res = client.get("/api/v1/settings/security.api_token")
    assert secret_res.status_code == 200
    assert secret_res.json()["data"]["value"] == "********"
    assert "secret_api_key" not in secret_res.json()["data"]["value"]

    # Filter by category
    cat_res = client.get("/api/v1/settings?category=automation")
    assert cat_res.status_code == 200
    assert cat_res.json()["data"]["total"] == 1
    assert cat_res.json()["data"]["items"][0]["key"] == "playwright.timeout"

    # Update setting
    up_res = client.put("/api/v1/settings/playwright.timeout", json={"value": "60000"})
    assert up_res.status_code == 200
    assert up_res.json()["data"]["value"] == "60000"

    # Delete setting
    assert client.delete("/api/v1/settings/playwright.timeout").status_code == 200
