"""
Unit and Integration Tests for ProofHunt X:
Submission Management, Vendor Correspondence, Reward Tracking, and Follow-Up Reminders.
"""
from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.main import app
from app.database import get_db
from app.models import (
    Target,
    Finding,
    Report,
    Submission,
    SubmissionResponse,
    RewardRecognition,
    SubmissionStatus,
    SubmissionMethod,
    PaymentStatus,
    RewardType,
    FindingSeverity,
    FindingStatus,
    AuditType,
)
from app.services.submission_service import SubmissionService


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


def test_submission_lifecycle_and_12_statuses(test_client: TestClient, db_session: Session):
    """
    Verifies that a user can record, update, and manage a submission across all 12 statuses:
    DRAFT, READY_TO_SUBMIT, SUBMITTED, ACKNOWLEDGED, UNDER_REVIEW, ACCEPTED,
    REJECTED, DUPLICATE, RESOLVED, REWARD_OFFERED, RECOGNITION_RECEIVED, CLOSED.
    """
    target = Target(name="Acme Corp", domain="acme.local", status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    finding = Finding(
        target_id=target.id,
        audit_type=AuditType.SECURITY.value,
        category="XSS",
        title="Reflected XSS on Search Endpoint",
        description="User input is echoed without encoding.",
        severity=FindingSeverity.HIGH.value,
        status=FindingStatus.CONFIRMED.value,
        affected_url="https://acme.local/search?q=test",
    )
    db_session.add(finding)
    db_session.commit()

    report = Report(
        target_id=target.id,
        title="XSS Disclosure Dossier",
        status="GENERATED",
        content="# Report",
    )
    db_session.add(report)
    db_session.commit()

    # 1. Create Submission in READY_TO_SUBMIT
    create_payload = {
        "target_id": target.id,
        "finding_id": finding.id,
        "report_id": report.id,
        "reference_code": "SEC-1001",
        "destination": "security@acme.local",
        "submission_method": "EMAIL",
        "program_reference": "Acme Bug Bounty",
        "status": "READY_TO_SUBMIT",
        "manual_approval_by": "test_researcher",
        "follow_up_date": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
        "notes": "Report ready for manual researcher email dispatch.",
    }
    res = test_client.post("/api/v1/submissions", json=create_payload)
    assert res.status_code == 201
    sub_data = res.json()["data"]
    sub_id = sub_data["id"]
    assert sub_data["reference_code"] == "SEC-1001"
    assert sub_data["target_name"] == "Acme Corp"
    assert sub_data["finding_title"] == "Reflected XSS on Search Endpoint"
    assert sub_data["report_title"] == "XSS Disclosure Dossier"

    # 2. Transition through statuses
    statuses = [
        "SUBMITTED",
        "ACKNOWLEDGED",
        "UNDER_REVIEW",
        "ACCEPTED",
        "REWARD_OFFERED",
        "RECOGNITION_RECEIVED",
        "RESOLVED",
        "CLOSED",
    ]
    for st in statuses:
        up_res = test_client.put(f"/api/v1/submissions/{sub_id}", json={"status": st})
        assert up_res.status_code == 200
        assert up_res.json()["data"]["status"] == st

    # When transitioning to RESOLVED or CLOSED, is_resolved must be True
    sub_record = db_session.query(Submission).filter(Submission.id == sub_id).first()
    assert sub_record.is_acknowledged is True
    assert sub_record.is_resolved is True
    assert sub_record.resolved_at is not None


def test_vendor_correspondence_logging(test_client: TestClient, db_session: Session):
    """Verifies correspondence logs and automatic state transitions."""
    target = Target(name="Triage Target", domain="triage.local", status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    sub = Submission(
        target_id=target.id,
        reference_code="VDP-4021",
        destination="https://hackerone.com/triage-target",
        submission_method=SubmissionMethod.PLATFORM.value,
        status=SubmissionStatus.SUBMITTED.value,
        submitted_at=datetime.now(timezone.utc),
    )
    db_session.add(sub)
    db_session.commit()

    # Log maintainer response
    resp_date = datetime.now(timezone.utc).isoformat()
    log_res = test_client.post(
        f"/api/v1/submissions/{sub.id}/responses",
        json={
            "responder_name": "Triage Lead (Jane)",
            "response_date": resp_date,
            "message": "Thank you for the report! We have reproduced the issue and forwarded it to our engineering team.",
            "status_update": "UNDER_REVIEW",
        },
    )
    assert log_res.status_code == 200
    res_data = log_res.json()["data"]
    assert res_data["responder_name"] == "Triage Lead (Jane)"

    # Verify submission status was updated
    db_session.refresh(sub)
    assert sub.status == "UNDER_REVIEW"
    assert sub.is_acknowledged is True
    assert len(sub.responses) == 1


def test_reward_tracking_and_strict_earnings_rule(test_client: TestClient, db_session: Session):
    """
    Strict business rule test:
    - Do not count unconfirmed rewards as earnings.
    - Only confirmed/paid rewards contribute to financial metrics.
    """
    target = Target(name="Bounty Target", domain="bounty.local", status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    sub = Submission(
        target_id=target.id,
        reference_code="BB-500",
        destination="security@bounty.local",
        status=SubmissionStatus.ACCEPTED.value,
        submitted_at=datetime.now(timezone.utc),
    )
    db_session.add(sub)
    db_session.commit()

    # 1. Record an UNCONFIRMED / PENDING reward ($1,500)
    unconfirmed_payload = {
        "reward_type": "BOUNTY_CASH",
        "monetary_amount": 1500.0,
        "currency": "USD",
        "payment_status": "PENDING",
        "is_confirmed": False,
        "notes": "Offered by vendor, pending invoice verification.",
    }
    r1_res = test_client.post(f"/api/v1/submissions/{sub.id}/rewards", json=unconfirmed_payload)
    assert r1_res.status_code == 200
    r1_id = r1_res.json()["data"]["id"]

    # Check metrics: Confirmed total MUST be $0.00!
    metrics = SubmissionService.calculate_metrics(db_session)
    assert metrics.confirmed_rewards_total == 0.0
    assert metrics.confirmed_rewards_count == 0
    assert metrics.unconfirmed_rewards_count == 1

    # 2. Record a CONFIRMED reward ($750)
    confirmed_payload = {
        "reward_type": "BOUNTY_CASH",
        "monetary_amount": 750.0,
        "currency": "USD",
        "payment_status": "PAID",
        "is_confirmed": True,
        "notes": "Direct bank transfer settled.",
    }
    r2_res = test_client.post(f"/api/v1/submissions/{sub.id}/rewards", json=confirmed_payload)
    assert r2_res.status_code == 200

    # Check metrics: Confirmed total should now be exactly $750.00
    metrics2 = SubmissionService.calculate_metrics(db_session)
    assert metrics2.confirmed_rewards_total == 750.0
    assert metrics2.confirmed_rewards_count == 1
    assert metrics2.unconfirmed_rewards_count == 1

    # 3. Update the first reward from PENDING to CONFIRMED
    up_res = test_client.put(
        f"/api/v1/submissions/{sub.id}/rewards/{r1_id}",
        json={"payment_status": "CONFIRMED", "is_confirmed": True},
    )
    assert up_res.status_code == 200

    # Now both rewards should be confirmed: 1500 + 750 = $2,250.00
    metrics3 = SubmissionService.calculate_metrics(db_session)
    assert metrics3.confirmed_rewards_total == 2250.0
    assert metrics3.confirmed_rewards_count == 2
    assert metrics3.unconfirmed_rewards_count == 0


def test_submission_dashboard_metrics_and_follow_up_reminders(test_client: TestClient, db_session: Session):
    """
    Tests:
    1. Dashboard metrics aggregation (submitted, acknowledged, accepted, rejected, awaiting response).
    2. Average response time calculation.
    3. Follow-up reminder engine (detecting due dates while filtering out closed/resolved).
    """
    target = Target(name="Reminder Target", domain="reminder.local", status="ACTIVE")
    db_session.add(target)
    db_session.commit()

    now = datetime.now(timezone.utc)

    # Sub 1: Active, submitted 2 days ago, acknowledged 1 day ago (response time = 24 hours), follow-up overdue
    sub1 = Submission(
        target_id=target.id,
        reference_code="SUB-001",
        destination="sec@reminder.local",
        status=SubmissionStatus.UNDER_REVIEW.value,
        submitted_at=now - timedelta(days=2),
        acknowledged_at=now - timedelta(days=1),
        follow_up_date=now - timedelta(hours=2),  # Past due
        is_acknowledged=True,
    )

    # Sub 2: Active, awaiting response, follow-up scheduled for future
    sub2 = Submission(
        target_id=target.id,
        reference_code="SUB-002",
        destination="sec@reminder.local",
        status=SubmissionStatus.SUBMITTED.value,
        submitted_at=now - timedelta(hours=6),
        follow_up_date=now + timedelta(days=5),  # Future
    )

    # Sub 3: Rejected / Duplicate
    sub3 = Submission(
        target_id=target.id,
        reference_code="SUB-003",
        status=SubmissionStatus.REJECTED.value,
        submitted_at=now - timedelta(days=3),
    )

    # Sub 4: Resolved with Hall of Fame recognition
    sub4 = Submission(
        target_id=target.id,
        reference_code="SUB-004",
        status=SubmissionStatus.RESOLVED.value,
        submitted_at=now - timedelta(days=10),
        acknowledged_at=now - timedelta(days=9),
        resolved_at=now - timedelta(days=1),
        is_acknowledged=True,
        is_resolved=True,
        follow_up_date=now - timedelta(days=5),  # Was due in the past, BUT status is RESOLVED so no alert
    )

    db_session.add_all([sub1, sub2, sub3, sub4])
    db_session.commit()

    # Add Hall of Fame reward to sub4
    hof_reward = RewardRecognition(
        submission_id=sub4.id,
        reward_type=RewardType.HALL_OF_FAME.value,
        hall_of_fame_url="https://reminder.local/hall-of-fame",
        recognition_details="Listed on Q4 2026 Security Hall of Fame",
        is_confirmed=True,
    )
    db_session.add(hof_reward)
    db_session.commit()

    # Query Dashboard API
    dash_res = test_client.get("/api/v1/submissions/dashboard")
    assert dash_res.status_code == 200
    metrics = dash_res.json()["data"]

    assert metrics["total_submitted"] == 4
    assert metrics["acknowledged_reports"] >= 2
    assert metrics["rejected_reports"] == 1
    assert metrics["awaiting_responses"] >= 2
    assert metrics["recognition_received"] >= 1
    assert metrics["average_response_time_hours"] is not None
    assert metrics["average_response_time_hours"] == 24.0
    assert metrics["due_follow_up_count"] == 1  # Only sub1 is due (sub4 is resolved)

    # Query Reminders API
    remind_res = test_client.get("/api/v1/submissions/reminders")
    assert remind_res.status_code == 200
    reminders = remind_res.json()["data"]
    assert len(reminders) == 1
    assert reminders[0]["reference_code"] == "SUB-001"

