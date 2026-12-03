"""Module 1: Dashboard API Router."""
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.database import get_db
from app.models import (
    Target,
    Finding,
    FindingEvidence,
    Investigation,
    Submission,
    SubmissionResponse,
    RewardRecognition,
    ActivityHistory,
    FindingSeverity,
    TargetStatus,
    VerificationStatus,
)
from app.schemas.common import ResponseEnvelope

router = APIRouter()


@router.get("/dashboard/summary", response_model=ResponseEnvelope[dict], summary="Executive Dashboard Metrics")
def get_dashboard_summary(db: Session = Depends(get_db)):
    """Fetch aggregated real-world system metrics for the local single-user command center."""
    now = datetime.now(timezone.utc)
    stale_investigation_threshold = now - timedelta(days=30)

    # 1. Target Metrics
    total_targets = db.query(Target).count()
    active_targets = db.query(Target).filter(Target.status == TargetStatus.ACTIVE.value).count()
    targets_requiring_investigation = (
        db.query(Target)
        .filter(
            (Target.last_investigated_at == None)
            | (Target.last_investigated_at < stale_investigation_threshold)
            | (Target.authorization_status == "EXPIRED_AUTHORIZATION")
        )
        .count()
    )

    # 2. Finding Lifecycle Metrics
    total_findings = db.query(Finding).count()
    new_findings = db.query(Finding).filter(Finding.verification_status.in_(["UNTESTED", "DRAFT"])).count()
    verified_findings = db.query(Finding).filter(Finding.verification_status.in_(["VERIFIED", "REPRODUCED"])).count()
    manual_review_findings = db.query(Finding).filter(Finding.verification_status == "NEEDS_MANUAL_REVIEW").count()
    false_positives = db.query(Finding).filter(Finding.verification_status == "FALSE_POSITIVE").count()
    stale_findings = db.query(Finding).filter(Finding.verification_status == "STALE").count()
    inconclusive_findings = db.query(Finding).filter(Finding.verification_status == "INCONCLUSIVE").count()

    # Severity distribution
    severity_counts = {}
    for sev in FindingSeverity:
        count = db.query(Finding).filter(Finding.severity == sev.value).count()
        severity_counts[sev.value] = count

    # 3. Evidence Integrity Metrics (Separated DB Inline vs Physical Disk Coverage)
    from app.services.evidence_vault import EvidenceVaultService
    from app.services.canonical_finding_service import CanonicalFindingService

    total_evidence = db.query(FindingEvidence).count()
    verified_evidence = db.query(FindingEvidence).filter(FindingEvidence.integrity_status.in_(["VERIFIED", "INTACT"])).count()
    evidence_integrity_pct = round((verified_evidence / total_evidence * 100.0) if total_evidence > 0 else 100.0, 1)

    recon = EvidenceVaultService.reconcile_database_and_disk(db)
    canon_summary = CanonicalFindingService.get_canonical_summary(db)

    # 4. Responsible Disclosure Operations
    total_submissions = db.query(Submission).count()
    pending_disclosures = db.query(Submission).filter(Submission.status.in_(["DRAFT", "READY_TO_SUBMIT", "PENDING_APPROVAL"])).count()
    submitted_disclosures = db.query(Submission).filter(Submission.status == "SUBMITTED").count()
    acknowledged_disclosures = db.query(Submission).filter(Submission.is_acknowledged == True).count()
    total_org_responses = db.query(SubmissionResponse).count()

    # 5. Remediation Tracking
    remediation_open = db.query(Finding).filter(Finding.remediation_status.in_(["OPEN", "UNREMEDIATED"])).count()
    remediation_in_progress = db.query(Finding).filter(Finding.remediation_status.in_(["IN_REMEDIATION", "IN_PROGRESS", "ACKNOWLEDGED"])).count()
    remediation_verified_fixed = db.query(Finding).filter(Finding.remediation_status.in_(["FIX_VERIFIED", "VERIFIED_FIXED", "CLOSED"])).count()

    # 6. Active Investigations & Financials
    active_investigations = db.query(Investigation).filter(Investigation.status == "RUNNING").count()
    total_reward = (
        db.query(func.coalesce(func.sum(RewardRecognition.monetary_amount), 0.0))
        .filter(RewardRecognition.is_confirmed == True)
        .scalar()
    )

    # 7. Recent History
    recent_activity_logs = (
        db.query(ActivityHistory)
        .order_by(ActivityHistory.created_at.desc())
        .limit(6)
        .all()
    )
    recent_activities = [
        {
            "id": a.id,
            "action": a.action,
            "entity_type": a.entity_type,
            "details": a.details,
            "created_at": a.created_at.isoformat() if a.created_at else None,
        }
        for a in recent_activity_logs
    ]

    summary_data = {
        "targets": {
            "total": total_targets,
            "active": active_targets,
            "requiring_investigation": targets_requiring_investigation,
        },
        "findings": {
            "total": total_findings,
            "raw_observations_count": canon_summary["raw_observations_count"],
            "canonical_defects_count": canon_summary["canonical_defects_count"],
            "duplicate_observations_collapsed": canon_summary["duplicate_observations_collapsed"],
            "deduplication_ratio_pct": canon_summary["deduplication_ratio_pct"],
            "by_canonical_scope": canon_summary["by_scope"],
            "new": new_findings,
            "verified": verified_findings,
            "needs_manual_review": manual_review_findings,
            "false_positives": false_positives,
            "stale": stale_findings,
            "inconclusive": inconclusive_findings,
            "by_severity": severity_counts,
        },
        "evidence": {
            "total_records": total_evidence,
            "verified_records": verified_evidence,
            "integrity_percentage": evidence_integrity_pct,
            "db_payload_integrity_pct": recon["database_metrics"]["db_payload_integrity_pct"],
            "inline_payload_records": recon["database_metrics"]["inline_payload_records"],
            "file_backed_records": recon["database_metrics"]["file_backed_records"],
            "physical_disk_coverage_pct": recon["database_metrics"]["physical_disk_coverage_pct"],
            "valid_physical_artifacts": recon["database_metrics"]["valid_physical_artifacts"],
            "historical_validation_exports_count": recon["disk_metrics"]["historical_validation_exports_count"],
            "quarantined_test_leaks_count": recon["disk_metrics"]["quarantined_test_leaks_count"],
            "unreferenced_orphan_files_count": recon["disk_metrics"]["unreferenced_orphan_files_count"],
        },
        "remediation": {
            "open": remediation_open,
            "in_progress": remediation_in_progress,
            "verified_fixed": remediation_verified_fixed,
        },
        "disclosures": {
            "total": total_submissions,
            "pending_approval": pending_disclosures,
            "submitted": submitted_disclosures,
            "acknowledged": acknowledged_disclosures,
            "organization_responses": total_org_responses,
        },
        "investigations": {
            "active_runs": active_investigations,
        },
        "financials": {
            "confirmed_rewards_usd": float(total_reward or 0.0),
        },
        "recent_activities": recent_activities,
    }

    return ResponseEnvelope(data=summary_data)
