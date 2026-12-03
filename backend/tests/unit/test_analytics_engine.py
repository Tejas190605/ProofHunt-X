"""
Unit and Integration Tests for ProofHunt X:
Advanced Analytics Engine and Longitudinal Security Intelligence.
"""
from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.main import app
from app.database import get_db
from app.models import (
    Target,
    Investigation,
    Finding,
    DuplicateRelationship,
    Opportunity,
    Submission,
    SubmissionResponse,
    RewardRecognition,
    AuditType,
    FindingSeverity,
    FindingStatus,
    OpportunityCategory,
    OpportunityRewardType,
    SubmissionStatus,
    SubmissionMethod,
    PaymentStatus,
    RewardType,
)
from app.services.analytics_service import AnalyticsService


@pytest.fixture
def test_client(db_session: Session):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    yield client
    app.dependency_overrides.clear()


def test_empty_database_analytics_graceful_zero_division(db_session: Session):
    """
    Verifies that on an empty database, all analytics functions execute smoothly
    without ZeroDivisionError, returning valid empty data structures and 0.0 rates.
    """
    overview = AnalyticsService.compute_full_analytics(db_session)
    assert overview is not None
    assert overview.target_analytics.total_targets_count == 0
    assert overview.target_analytics.websites_investigated_count == 0
    assert len(overview.target_analytics.most_investigated_domains) == 0
    assert len(overview.target_analytics.investigation_frequency) == 0

    assert overview.finding_analytics.total_findings == 0
    assert overview.finding_analytics.validation_rate_pct == 0.0
    assert overview.finding_analytics.duplicate_rate_pct == 0.0

    assert overview.opportunity_analytics.total_opportunities == 0
    assert overview.opportunity_analytics.websites_with_bounties == 0
    assert overview.opportunity_analytics.verification_rate_pct == 0.0

    assert overview.submission_analytics.total_submissions == 0
    assert overview.submission_analytics.reports_submitted == 0
    assert overview.submission_analytics.acceptance_rate_pct == 0.0
    assert overview.submission_analytics.rejection_rate_pct == 0.0
    assert overview.submission_analytics.response_rate_pct == 0.0
    assert overview.submission_analytics.average_response_time_hours is None

    assert overview.reward_analytics.confirmed_rewards_total_usd == 0.0
    assert overview.reward_analytics.confirmed_rewards_count == 0
    assert overview.reward_analytics.pending_rewards_total_usd == 0.0
    assert overview.reward_analytics.recognition_received_count == 0


def test_target_analytics_and_frequency(db_session: Session):
    """
    Tests target metrics, investigated domains counting, severity breakdowns,
    and investigation frequency period aggregation.
    """
    t1 = Target(name="Target Alpha", domain="alpha.example.com", status="ACTIVE")
    t2 = Target(name="Target Beta", domain="beta.example.com", status="ACTIVE")
    db_session.add_all([t1, t2])
    db_session.commit()

    # Add investigations with timestamps
    now = datetime.now(timezone.utc)
    inv1 = Investigation(target_id=t1.id, name="Security Audit Q4", status="COMPLETED", created_at=now)
    inv2 = Investigation(target_id=t1.id, name="Functional Audit Q4", status="COMPLETED", created_at=now)
    db_session.add_all([inv1, inv2])

    # Add findings to t1
    f1 = Finding(
        target_id=t1.id,
        investigation_id=inv1.id,
        title="SQL Injection in Login",
        description="Unsanitized query in login form.",
        severity=FindingSeverity.CRITICAL.value,
        audit_type=AuditType.SECURITY.value,
        status=FindingStatus.CONFIRMED.value,
        category="INJECTION",
        affected_url="https://alpha.example.com/login",
    )
    f2 = Finding(
        target_id=t1.id,
        investigation_id=inv2.id,
        title="Broken Navigation Bar",
        description="Navigation links returning 404.",
        severity=FindingSeverity.LOW.value,
        audit_type=AuditType.FUNCTIONAL.value,
        status=FindingStatus.DRAFT.value,
        category="NAVIGATION",
        affected_url="https://alpha.example.com/nav",
    )
    db_session.add_all([f1, f2])
    db_session.commit()

    res = AnalyticsService.compute_full_analytics(db_session)
    t_analytics = res.target_analytics

    assert t_analytics.total_targets_count == 2
    assert t_analytics.websites_investigated_count == 1  # only t1 has investigations/findings
    assert len(t_analytics.most_investigated_domains) == 2
    assert t_analytics.most_investigated_domains[0]["domain"] == "alpha.example.com"
    assert t_analytics.most_investigated_domains[0]["findings_count"] == 2

    # Findings per website breakdown
    breakdown_alpha = next(b for b in t_analytics.findings_per_website if b.target_id == t1.id)
    assert breakdown_alpha.critical_count == 1
    assert breakdown_alpha.low_count == 1
    assert breakdown_alpha.high_count == 0

    # Investigation frequency timeline
    assert len(t_analytics.investigation_frequency) >= 1
    current_period = now.strftime("%Y-%m")
    assert any(item["period"] == current_period for item in t_analytics.investigation_frequency)


def test_finding_analytics_categorization_and_confidence(db_session: Session):
    """
    Tests finding categorization, severity distribution, validation rate,
    duplicate relationship rates, and CVSS confidence buckets.
    """
    t = Target(name="Acme Security", domain="acme.local", status="ACTIVE")
    db_session.add(t)
    db_session.commit()

    # Create findings with diverse attributes
    f1 = Finding(
        target_id=t.id,
        title="High Severity XSS",
        description="Reflected XSS on search parameter.",
        severity=FindingSeverity.HIGH.value,
        audit_type=AuditType.SECURITY.value,
        status=FindingStatus.CONFIRMED.value,
        category="CROSS_SITE_SCRIPTING",
        cvss_score=8.2,  # HIGH confidence
        affected_url="https://acme.local/search",
    )
    f2 = Finding(
        target_id=t.id,
        title="Medium Security Header Missing",
        description="Strict-Transport-Security header omitted.",
        severity=FindingSeverity.MEDIUM.value,
        audit_type=AuditType.SECURITY.value,
        status=FindingStatus.CONFIRMED.value,
        category="SECURITY_HEADERS",
        cvss_score=5.0,  # MEDIUM confidence
        affected_url="https://acme.local/",
    )
    f3 = Finding(
        target_id=t.id,
        title="False Positive Header Issue",
        description="Reported as missing but present on subpath.",
        severity=FindingSeverity.INFO.value,
        audit_type=AuditType.SECURITY.value,
        status=FindingStatus.FALSE_POSITIVE.value,
        category="SECURITY_HEADERS",
        cvss_score=2.0,  # LOW confidence
        affected_url="https://acme.local/test",
    )
    f4 = Finding(
        target_id=t.id,
        title="Duplicate Finding",
        description="Another variation of reflected XSS.",
        severity=FindingSeverity.HIGH.value,
        audit_type=AuditType.SECURITY.value,
        status=FindingStatus.DRAFT.value,
        category="CROSS_SITE_SCRIPTING",
        cvss_score=7.5,
        affected_url="https://acme.local/search2",
    )
    db_session.add_all([f1, f2, f3, f4])
    db_session.commit()

    # Create duplicate relationship
    dup = DuplicateRelationship(
        source_finding_id=f1.id,
        duplicate_finding_id=f4.id,
        similarity_score=0.95,
        notes="Exact same payload reflection",
    )
    db_session.add(dup)
    db_session.commit()

    analytics = AnalyticsService.compute_full_analytics(db_session)
    fa = analytics.finding_analytics

    assert fa.total_findings == 4
    assert fa.findings_by_severity["HIGH"] == 2
    assert fa.findings_by_severity["MEDIUM"] == 1
    assert fa.findings_by_severity["INFO"] == 1
    assert fa.findings_by_category["CROSS_SITE_SCRIPTING"] == 2
    assert fa.findings_by_category["SECURITY_HEADERS"] == 2

    # Validated: f1, f2 (2 out of 4 = 50.0%)
    assert fa.validated_count == 2
    assert fa.false_positive_count == 1
    assert fa.validation_rate_pct == 50.0

    # Duplicates: 1 out of 4 = 25.0%
    assert fa.duplicate_count == 1
    assert fa.duplicate_rate_pct == 25.0

    # Confidence distribution:
    # High (score >= 7.0): f1 (8.2), f4 (7.5) -> 2
    # Medium (score 4.0 - 6.9): f2 (5.0) -> 1
    # Low (score < 4.0): f3 (2.0) -> 1
    assert fa.confidence_distribution["HIGH"] == 2
    assert fa.confidence_distribution["MEDIUM"] == 1
    assert fa.confidence_distribution["LOW"] == 1


def test_opportunity_analytics(db_session: Session):
    """
    Verifies detection of bug bounties, recognition programs, general reporting channels,
    and verified vs unverified ratios.
    """
    t1 = Target(name="Bounty Target", domain="bounty.org", status="ACTIVE")
    t2 = Target(name="VDP Target", domain="vdp.org", status="ACTIVE")
    t3 = Target(name="Unverified Target", domain="unverified.org", status="ACTIVE")
    db_session.add_all([t1, t2, t3])
    db_session.commit()

    opp1 = Opportunity(
        target_id=t1.id,
        title="HackerOne Bounty",
        program_name="HackerOne Bounty",
        official_url="https://hackerone.com/bounty",
        category=OpportunityCategory.BUG_BOUNTY.value,
        program_operator="HackerOne",
        reward_type=OpportunityRewardType.MONETARY.value,
        reward_availability=True,
        is_verified=True,
    )
    opp2 = Opportunity(
        target_id=t2.id,
        title="Official VDP & Hall of Fame",
        program_name="Official VDP & Hall of Fame",
        official_url="https://vdp.org/security",
        category=OpportunityCategory.HALL_OF_FAME.value,
        program_operator="FIRST_PARTY",
        recognition_availability=True,
        is_verified=True,
    )
    opp3 = Opportunity(
        target_id=t2.id,
        title="Security.txt Policy",
        program_name="Security.txt Policy",
        official_url="https://vdp.org/.well-known/security.txt",
        category=OpportunityCategory.SECURITY_TXT.value,
        program_operator="FIRST_PARTY",
        is_verified=True,
    )
    opp4 = Opportunity(
        target_id=t3.id,
        title="Unverified Contact",
        program_name="Unverified Contact",
        official_url="https://unverified.org/contact",
        category=OpportunityCategory.TECH_SUPPORT.value,
        program_operator="FIRST_PARTY",
        is_verified=False,
    )
    db_session.add_all([opp1, opp2, opp3, opp4])
    db_session.commit()

    analytics = AnalyticsService.compute_full_analytics(db_session)
    oa = analytics.opportunity_analytics

    assert oa.total_opportunities == 4
    assert oa.websites_with_bounties == 1
    assert oa.websites_with_recognition == 1
    assert oa.websites_with_general_reporting == 2  # t2 (security.txt) & t3 (tech support)
    assert oa.verified_opportunities_count == 3
    assert oa.unverified_opportunities_count == 1
    assert oa.verification_rate_pct == 75.0
    assert oa.opportunities_by_operator["HackerOne"] == 1
    assert oa.opportunities_by_operator["FIRST_PARTY"] == 3


def test_submission_analytics_and_response_time(db_session: Session):
    """
    Tests submission rates, acceptance, rejection, response rates,
    and average response time calculation in hours.
    """
    t = Target(name="Submission Test Target", domain="subtest.com", status="ACTIVE")
    db_session.add(t)
    db_session.commit()

    base_time = datetime(2026, 11, 1, 10, 0, 0, tzinfo=timezone.utc)

    # 1. Draft submission (should NOT be counted in reports_submitted)
    sub1 = Submission(
        target_id=t.id,
        status=SubmissionStatus.DRAFT.value,
        submission_method=SubmissionMethod.PLATFORM.value,
    )
    # 2. Accepted report (responded in 24 hours)
    sub2 = Submission(
        target_id=t.id,
        status=SubmissionStatus.ACCEPTED.value,
        submission_method=SubmissionMethod.PLATFORM.value,
        submitted_at=base_time,
        acknowledged_at=base_time + timedelta(hours=24),
    )
    # 3. Rejected duplicate report (responded in 48 hours via vendor response)
    sub3 = Submission(
        target_id=t.id,
        status=SubmissionStatus.DUPLICATE.value,
        submission_method=SubmissionMethod.EMAIL.value,
        submitted_at=base_time,
    )
    db_session.add_all([sub1, sub2, sub3])
    db_session.commit()

    # Add vendor response for sub3
    resp3 = SubmissionResponse(
        submission_id=sub3.id,
        responder_name="Vendor Security Team",
        response_date=base_time + timedelta(hours=48),
        message="Already reported by another researcher.",
    )
    db_session.add(resp3)
    db_session.commit()

    analytics = AnalyticsService.compute_full_analytics(db_session)
    sa = analytics.submission_analytics

    assert sa.total_submissions == 3
    assert sa.reports_submitted == 2  # sub2 and sub3
    assert sa.accepted_count == 1
    assert sa.rejected_count == 1
    assert sa.acknowledged_count == 2
    assert sa.acceptance_rate_pct == 50.0
    assert sa.rejection_rate_pct == 50.0
    assert sa.response_rate_pct == 100.0

    # Average response time: (24 + 48) / 2 = 36.0 hours
    assert sa.average_response_time_hours == 36.0


def test_reward_analytics_strictly_confirmed_vs_pending(db_session: Session):
    """
    Enforces ADR 027 and ADR 028:
    Never count unconfirmed rewards as actual earnings.
    Tests verified sums, pending totals, and program breakdown.
    """
    t = Target(name="Reward Target", domain="rewards.com", status="ACTIVE")
    db_session.add(t)
    db_session.commit()

    sub = Submission(
        target_id=t.id,
        status=SubmissionStatus.REWARD_OFFERED.value,
        submission_method=SubmissionMethod.PLATFORM.value,
        program_reference="Acme Bug Bounty",
    )
    db_session.add(sub)
    db_session.commit()

    # Confirmed reward
    r1 = RewardRecognition(
        submission_id=sub.id,
        reward_type=RewardType.BOUNTY_CASH.value,
        monetary_amount=1500.0,
        currency="USD",
        payment_status=PaymentStatus.CONFIRMED.value,
        is_confirmed=True,
    )
    # Pending reward (unconfirmed)
    r2 = RewardRecognition(
        submission_id=sub.id,
        reward_type=RewardType.BOUNTY_CASH.value,
        monetary_amount=500.0,
        currency="USD",
        payment_status=PaymentStatus.PENDING.value,
        is_confirmed=False,
    )
    # Hall of Fame recognition
    r3 = RewardRecognition(
        submission_id=sub.id,
        reward_type=RewardType.HALL_OF_FAME.value,
        hall_of_fame_url="https://rewards.com/security/hall-of-fame",
        recognition_details="Listed on Q4 2026 HoF",
    )
    db_session.add_all([r1, r2, r3])
    db_session.commit()

    analytics = AnalyticsService.compute_full_analytics(db_session)
    ra = analytics.reward_analytics

    assert ra.confirmed_rewards_total_usd == 1500.0
    assert ra.confirmed_rewards_count == 1
    assert ra.pending_rewards_total_usd == 500.0
    assert ra.pending_rewards_count == 1
    assert ra.recognition_received_count == 1

    # Program distribution
    assert len(ra.reward_distribution_by_program) == 1
    assert ra.reward_distribution_by_program[0]["program"] == "Acme Bug Bounty"
    assert ra.reward_distribution_by_program[0]["total_amount"] == 2000.0
    assert ra.reward_distribution_by_program[0]["count"] == 3


def test_target_comparison_service(db_session: Session):
    """
    Tests side-by-side comparison between Target A and Target B.
    """
    t1 = Target(name="Target A", domain="targeta.com", status="ACTIVE")
    t2 = Target(name="Target B", domain="targetb.com", status="ACTIVE")
    db_session.add_all([t1, t2])
    db_session.commit()

    inv1 = Investigation(target_id=t1.id, name="Security Audit 1", status="COMPLETED")
    inv2 = Investigation(target_id=t1.id, name="Security Audit 2", status="COMPLETED")
    inv3 = Investigation(target_id=t2.id, name="Security Audit 3", status="COMPLETED")
    db_session.add_all([inv1, inv2, inv3])

    # Findings for t1
    f1 = Finding(
        target_id=t1.id,
        title="Critical RCE",
        description="Remote code execution vulnerability.",
        severity=FindingSeverity.CRITICAL.value,
        audit_type=AuditType.SECURITY.value,
        category="RCE",
        affected_url="https://targeta.com/exec",
    )
    # Findings for t2
    f2 = Finding(
        target_id=t2.id,
        title="Medium Issue",
        description="Configuration discrepancy.",
        severity=FindingSeverity.MEDIUM.value,
        audit_type=AuditType.SECURITY.value,
        category="CONFIG",
        affected_url="https://targetb.com/config",
    )
    db_session.add_all([f1, f2])
    db_session.commit()

    comp = AnalyticsService.compare_targets(db_session, t1.id, t2.id)

    assert comp.target_a["name"] == "Target A"
    assert comp.target_a["investigations"] == 2
    assert comp.target_a["critical_findings"] == 1
    assert comp.target_b["name"] == "Target B"
    assert comp.target_b["investigations"] == 1
    assert comp.target_b["critical_findings"] == 0

    assert comp.comparison_summary["higher_criticals"] == "Target A"
    assert comp.comparison_summary["more_findings"] == "Target A"


def test_csv_export_service(db_session: Session):
    """
    Verifies CSV export contains target overview header and finding rows.
    """
    t = Target(name="Export Target", domain="export.org", status="ACTIVE")
    db_session.add(t)
    db_session.commit()

    inv = Investigation(target_id=t.id, name="Export Investigation", status="COMPLETED")
    db_session.add(inv)

    f = Finding(
        target_id=t.id,
        title="Export Finding Test",
        description="Test finding description for CSV export.",
        severity=FindingSeverity.HIGH.value,
        audit_type=AuditType.SECURITY.value,
        category="AUTH",
        status=FindingStatus.DRAFT.value,
        cvss_score=7.8,
        affected_url="https://export.org/admin",
    )
    db_session.add(f)
    db_session.commit()

    csv_text = AnalyticsService.generate_csv_export(db_session, target_id=t.id)

    assert "ProofHunt X — Research Analytics Export" in csv_text
    assert "TARGET BREAKDOWN" in csv_text
    assert "Export Target,export.org,1,1,0,1,0,0,0" in csv_text
    assert "FINDINGS DETAIL" in csv_text
    assert "export.org,Export Finding Test,AUTH,HIGH,DRAFT,7.8,https://export.org/admin" in csv_text


def test_api_analytics_endpoints(test_client: TestClient, db_session: Session):
    """
    Tests FastAPI endpoints:
    - GET /api/v1/analytics/overview
    - GET /api/v1/analytics/comparison
    - GET /api/v1/analytics/export
    """
    t1 = Target(name="API Target 1", domain="t1.example", status="ACTIVE")
    t2 = Target(name="API Target 2", domain="t2.example", status="ACTIVE")
    db_session.add_all([t1, t2])
    db_session.commit()

    # 1. Test Overview endpoint
    resp = test_client.get("/api/v1/analytics/overview")
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert data["target_analytics"]["total_targets_count"] == 2
    assert "generated_at" in data

    # 2. Test Overview with time range filter
    resp_7d = test_client.get("/api/v1/analytics/overview?time_range=7d")
    assert resp_7d.status_code == 200
    assert resp_7d.json()["data"]["filter_applied"]["time_range"] == "7d"

    # 3. Test Comparison endpoint (valid)
    resp_comp = test_client.get(f"/api/v1/analytics/comparison?target_a={t1.id}&target_b={t2.id}")
    assert resp_comp.status_code == 200
    comp_data = resp_comp.json()["data"]
    assert comp_data["target_a"]["domain"] == "t1.example"
    assert comp_data["target_b"]["domain"] == "t2.example"

    # 4. Test Comparison endpoint (identical targets should fail with 400)
    resp_comp_err = test_client.get(f"/api/v1/analytics/comparison?target_a={t1.id}&target_b={t1.id}")
    assert resp_comp_err.status_code == 400
    assert "distinct" in resp_comp_err.json()["message"]

    # 5. Test Export endpoint
    resp_export = test_client.get(f"/api/v1/analytics/export?target_id={t1.id}")
    assert resp_export.status_code == 200
    assert resp_export.headers["content-type"].startswith("text/csv")
    assert "ProofHunt X — Research Analytics Export" in resp_export.text
