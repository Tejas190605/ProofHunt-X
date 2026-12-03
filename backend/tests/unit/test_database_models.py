"""Comprehensive Database & ORM Model Relationship Tests."""
import pytest
from datetime import datetime, timezone
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker
from app.models import (
    Base,
    Target,
    TargetTechnology,
    DisclosurePolicy,
    ContactChannel,
    Investigation,
    AuditJob,
    Finding,
    FindingEvidence,
    ValidationResult,
    DuplicateRelationship,
    SeverityAssessment,
    Opportunity,
    Report,
    Submission,
    SubmissionResponse,
    RewardRecognition,
    ActivityHistory,
    ApplicationSetting,
    AuditType,
    FindingSeverity,
    FindingStatus,
    ValidationStatus,
    TargetStatus,
    DuplicateRelationType,
    RewardType,
)


@pytest.fixture(scope="function")
def db_session():
    """Create an isolated in-memory SQLite database session for unit testing."""
    engine = create_engine("sqlite:///:memory:", echo=False)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)


def test_all_18_tables_created(db_session):
    """Verify that all required tables exist in the database schema."""
    engine = db_session.get_bind()
    inspector = inspect(engine)
    table_names = set(inspector.get_table_names())

    expected_tables = {
        "targets",
        "target_technologies",
        "investigations",
        "audit_jobs",
        "findings",
        "finding_evidence",
        "validation_results",
        "duplicate_relationships",
        "severity_assessments",
        "disclosure_policies",
        "opportunities",
        "contact_channels",
        "reports",
        "submissions",
        "submission_responses",
        "rewards_recognition",
        "activity_history",
        "application_settings",
    }

    assert expected_tables.issubset(table_names), f"Missing tables: {expected_tables - table_names}"


def test_target_creation_and_technologies(db_session):
    """Verify target model and technology relationship."""
    target = Target(
        name="Target Corp",
        domain="target.local",
        organization="Target Security Labs",
        status=TargetStatus.ACTIVE.value,
        rate_limit_per_min=120,
    )
    tech1 = TargetTechnology(name="React", category="Frontend", confidence_score=0.95)
    tech2 = TargetTechnology(name="FastAPI", category="Backend", confidence_score=0.99)
    target.technologies.extend([tech1, tech2])

    db_session.add(target)
    db_session.commit()

    retrieved = db_session.query(Target).filter_by(domain="target.local").first()
    assert retrieved is not None
    assert retrieved.id is not None
    assert len(retrieved.technologies) == 2
    assert retrieved.technologies[0].name in ["React", "FastAPI"]


def test_standardized_finding_shared_across_all_5_audit_types(db_session):
    """Verify that one standardized Finding schema works seamlessly across all 5 audit types."""
    target = Target(name="Audit Target", domain="audit.test")
    db_session.add(target)
    db_session.flush()

    audit_specs = [
        (AuditType.SECURITY, "XSS", "Reflected XSS in search parameter", FindingSeverity.HIGH),
        (AuditType.FUNCTIONAL, "FORM_FAILURE", "Checkout form throws unhandled 500 error", FindingSeverity.MEDIUM),
        (AuditType.ACCESSIBILITY, "WCAG_1.4.3", "Insufficient color contrast on navigation links", FindingSeverity.LOW),
        (AuditType.SEO, "CANONICAL_MISSING", "Product page missing canonical link tag", FindingSeverity.INFO),
        (AuditType.PERFORMANCE, "LCP_SLOW", "Largest Contentful Paint exceeds 4.5 seconds", FindingSeverity.MEDIUM),
    ]

    for a_type, category, title, severity in audit_specs:
        finding = Finding(
            target_id=target.id,
            audit_type=a_type.value,
            category=category,
            title=title,
            description=f"Detailed description for {title}",
            severity=severity.value,
            status=FindingStatus.CONFIRMED.value,
            affected_url=f"https://audit.test/{category.lower()}",
            remediation_guidance="Apply standard best practices.",
        )
        db_session.add(finding)

    db_session.commit()

    findings = db_session.query(Finding).filter_by(target_id=target.id).all()
    assert len(findings) == 5
    found_types = {f.audit_type for f in findings}
    assert found_types == {
        AuditType.SECURITY.value,
        AuditType.FUNCTIONAL.value,
        AuditType.ACCESSIBILITY.value,
        AuditType.SEO.value,
        AuditType.PERFORMANCE.value,
    }


def test_evidence_vault_and_validation_relationships(db_session):
    """Verify attaching evidence artifacts and validation outcomes to findings."""
    target = Target(name="Evidence Test", domain="evidence.test")
    db_session.add(target)
    db_session.flush()

    finding = Finding(
        target_id=target.id,
        audit_type=AuditType.SECURITY.value,
        category="SQLI",
        title="Time-based Blind SQL Injection",
        description="Vulnerable parameter detected in /api/items",
        severity=FindingSeverity.CRITICAL.value,
        affected_url="https://evidence.test/api/items?id=1",
    )
    db_session.add(finding)
    db_session.flush()

    # Add evidence artifacts
    evidence1 = FindingEvidence(
        finding_id=finding.id,
        evidence_type="SCREENSHOT",
        file_path="/vault/screenshots/poc_1.png",
        content_type="image/png",
        caption="DOM alert box proof",
    )
    evidence2 = FindingEvidence(
        finding_id=finding.id,
        evidence_type="HTTP_REQUEST",
        payload_data="GET /api/items?id=1' AND (SELECT 1 FROM (SELECT(SLEEP(5)))a)-- HTTP/1.1",
        caption="HTTP Request PoC",
    )
    db_session.add_all([evidence1, evidence2])

    # Add validation result
    validation = ValidationResult(
        finding_id=finding.id,
        status=ValidationStatus.REPRODUCED.value,
        automated_reproduction=True,
        reproduction_output="Server responded in 5.2 seconds, confirming sleep injection.",
        tested_at=datetime.now(timezone.utc),
        duration_ms=5200,
    )
    db_session.add(validation)

    # Add severity assessment
    assessment = SeverityAssessment(
        finding_id=finding.id,
        assessed_severity=FindingSeverity.CRITICAL.value,
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        business_impact="Complete unauthorized data exfiltration possible.",
    )
    db_session.add(assessment)

    db_session.commit()

    refreshed = db_session.query(Finding).filter_by(id=finding.id).first()
    assert len(refreshed.evidence) == 2
    assert len(refreshed.validation_results) == 1
    assert refreshed.validation_results[0].status == ValidationStatus.REPRODUCED.value
    assert len(refreshed.severity_assessments) == 1
    assert refreshed.severity_assessments[0].cvss_score == 9.8


def test_duplicate_relationships_graph(db_session):
    """Verify deduplication and clustering links between findings."""
    target = Target(name="Duplicate Target", domain="dupe.test")
    db_session.add(target)
    db_session.flush()

    source = Finding(
        target_id=target.id,
        audit_type=AuditType.SECURITY.value,
        category="CORS",
        title="Insecure CORS Wildcard on API",
        description="Origin reflected with credentials enabled",
        severity=FindingSeverity.MEDIUM.value,
        affected_url="https://dupe.test/api/v1/profile",
    )
    duplicate = Finding(
        target_id=target.id,
        audit_type=AuditType.SECURITY.value,
        category="CORS",
        title="CORS misconfiguration on /api/v2/profile",
        description="Same CORS handler on v2 endpoint",
        severity=FindingSeverity.MEDIUM.value,
        affected_url="https://dupe.test/api/v2/profile",
    )
    db_session.add_all([source, duplicate])
    db_session.flush()

    relation = DuplicateRelationship(
        source_finding_id=source.id,
        duplicate_finding_id=duplicate.id,
        relation_type=DuplicateRelationType.DUPLICATE_OF.value,
        similarity_score=0.92,
        notes="Identical backend CORS handler",
    )
    db_session.add(relation)
    db_session.commit()

    assert len(source.source_for_duplicates) == 1
    assert len(duplicate.duplicate_of_relations) == 1
    assert source.source_for_duplicates[0].similarity_score == 0.92


def test_submission_responses_and_rewards_lifecycle(db_session):
    """Verify full disclosure submission, response log, and reward capture."""
    target = Target(name="Disclosure Target", domain="disclosure.test")
    db_session.add(target)
    db_session.flush()

    report = Report(
        target_id=target.id,
        title="Disclosure Dossier #01",
        executive_summary="Critical findings reported responsibly.",
    )
    db_session.add(report)
    db_session.flush()

    submission = Submission(
        target_id=target.id,
        report_id=report.id,
        reference_code="BUG-2026-9901",
        notes="Submitted via verified security email.",
    )
    db_session.add(submission)
    db_session.flush()

    # Add responses
    response = SubmissionResponse(
        submission_id=submission.id,
        responder_name="Security Team Lead",
        response_date=datetime.now(timezone.utc),
        message="Thank you for the detailed PoC. Fix has been deployed.",
        status_update="RESOLVED",
    )
    # Add reward
    reward = RewardRecognition(
        submission_id=submission.id,
        reward_type=RewardType.BOUNTY_CASH.value,
        monetary_amount=1500.0,
        currency="USD",
        hall_of_fame_url="https://disclosure.test/hall-of-fame",
    )
    db_session.add_all([response, reward])
    db_session.commit()

    sub = db_session.query(Submission).filter_by(reference_code="BUG-2026-9901").first()
    assert len(sub.responses) == 1
    assert len(sub.rewards) == 1
    assert sub.rewards[0].monetary_amount == 1500.0


def test_application_settings_and_activity_history(db_session):
    """Verify key-value settings storage and immutable activity history."""
    setting = ApplicationSetting(
        key="playwright.headless",
        value="true",
        category="automation",
        description="Run browser automation headlessly",
    )
    db_session.add(setting)

    activity = ActivityHistory(
        action="CREATE",
        entity_type="Setting",
        entity_id="playwright.headless",
        details='{"key": "playwright.headless", "value": "true"}',
    )
    db_session.add(activity)
    db_session.commit()

    assert db_session.query(ApplicationSetting).filter_by(key="playwright.headless").first() is not None
    assert db_session.query(ActivityHistory).count() == 1

