"""
ProofHunt X — Phase T: Disclosure Tracking & Outcomes Subsystem.
Tracks the 12-state Coordinated Vulnerability Disclosure (CVD) lifecycle per ISO/IEC 29147.
Enforces strict human-in-the-loop approval, SLA reminders, and ethical non-commercial operation.
"""
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models import Submission, Target, Finding, ActivityHistory
from app.models.enums import SubmissionStatus, RemediationStatus, VerificationStatus
from app.services.disclosure_readiness_service import (
    DisclosureReadinessService,
    EthicalDisclosureViolation,
)

logger = logging.getLogger("proofhuntx.disclosure_tracking")


class DisclosureTrackingService:
    """
    Manages the full lifecycle of vulnerability disclosure submissions,
    response SLA monitoring, and remediation tracking.
    """

    ALLOWED_TRANSITIONS = {
        "DRAFT": ["AWAITING_APPROVAL", "REJECTED"],
        "AWAITING_APPROVAL": ["APPROVED", "DRAFT", "REJECTED"],
        "APPROVED": ["SUBMITTED_MANUAL", "REJECTED"],
        "SUBMITTED_MANUAL": ["ACKNOWLEDGED", "UNDER_INVESTIGATION", "REJECTED"],
        "ACKNOWLEDGED": ["UNDER_INVESTIGATION", "ACCEPTED", "REJECTED", "IN_REMEDIATION"],
        "UNDER_INVESTIGATION": ["ACCEPTED", "REJECTED", "IN_REMEDIATION"],
        "ACCEPTED": ["IN_REMEDIATION", "FIXED"],
        "IN_REMEDIATION": ["FIXED", "RETESTED"],
        "FIXED": ["RETESTED", "CLOSED"],
        "RETESTED": ["CLOSED", "IN_REMEDIATION"],
        "REJECTED": ["DRAFT", "CLOSED"],
        "CLOSED": [],
    }

    @classmethod
    def get_disclosure_dashboard(cls, db: Session) -> Dict[str, Any]:
        """
        Retrieves all disclosures grouped by stage, identifying overdue responses and SLA milestones.
        """
        now = datetime.now(timezone.utc)
        submissions = db.query(Submission).order_by(Submission.created_at.desc()).all()

        total = len(submissions)
        overdue_count = 0
        acknowledged_count = 0
        resolved_count = 0

        submission_items = []
        for s in submissions:
            target = s.target
            t_domain = target.domain if target else "Unknown Target"

            # Check if overdue
            is_overdue = False
            days_overdue = 0
            if s.follow_up_date:
                f_date = s.follow_up_date
                if f_date.tzinfo is None:
                    f_date = f_date.replace(tzinfo=timezone.utc)
                if now > f_date and s.status in ("SUBMITTED_MANUAL", "SUBMITTED", "UNDER_INVESTIGATION"):
                    is_overdue = True
                    days_overdue = (now - f_date).days
                    overdue_count += 1

            if s.is_acknowledged:
                acknowledged_count += 1
            if s.is_resolved:
                resolved_count += 1

            submission_items.append({
                "id": s.id,
                "target_id": s.target_id,
                "target_domain": t_domain,
                "status": s.status,
                "destination": s.destination,
                "reference_code": s.reference_code or f"PHX-CVD-{s.id[:8].upper()}",
                "submitted_at": s.submitted_at,
                "follow_up_date": s.follow_up_date,
                "is_acknowledged": s.is_acknowledged,
                "is_resolved": s.is_resolved,
                "is_overdue": is_overdue,
                "days_overdue": days_overdue,
                "notes": s.notes,
            })

        ack_rate = round((acknowledged_count / total * 100.0) if total > 0 else 0.0, 1)
        res_rate = round((resolved_count / total * 100.0) if total > 0 else 0.0, 1)

        return {
            "total_submissions": total,
            "overdue_reminders": overdue_count,
            "acknowledgement_rate_pct": ack_rate,
            "resolution_rate_pct": res_rate,
            "submissions": submission_items,
        }

    @classmethod
    def update_disclosure_status(
        cls,
        db: Session,
        submission_id: str,
        new_status: str,
        operator_notes: Optional[str] = None,
        manual_approval_confirmed: bool = False,
    ) -> Submission:
        """
        Transitions disclosure submission status with human operator gating and audit logging.
        """
        sub = db.query(Submission).filter(Submission.id == submission_id).first()
        if not sub:
            raise ValueError(f"Submission {submission_id} not found.")

        # If advancing to APPROVED, SUBMITTED, or SUBMITTED_MANUAL, require explicit manual confirmation
        if new_status in ("APPROVED", "SUBMITTED", "SUBMITTED_MANUAL", "DELIVERY_CONFIRMED"):
            if not manual_approval_confirmed:
                raise ValueError("Manual human operator approval is mandatory before dispatching or approving disclosures.")
            # Verify no commercial keywords
            DisclosureReadinessService.validate_security_disclosure_cleanliness(sub.notes or "")

        now = datetime.now(timezone.utc)
        old_status = sub.status
        sub.status = new_status
        sub.updated_at = now

        if new_status in ("SUBMITTED", "SUBMITTED_MANUAL", "DELIVERY_CONFIRMED") and not sub.submitted_at:
            sub.submitted_at = now
            sub.follow_up_date = now + timedelta(days=7)

        if new_status in ("ACKNOWLEDGED", "UNDER_REVIEW", "UNDER_INVESTIGATION", "ADDITIONAL_INFO_REQUESTED"):
            sub.is_acknowledged = True
            if not sub.acknowledged_at:
                sub.acknowledged_at = now

        if new_status in ("FIXED", "FIX_PUBLISHED", "RETEST_COMPLETED", "RESOLVED", "CLOSED"):
            sub.is_resolved = True
            if not sub.resolved_at:
                sub.resolved_at = now
            # Synchronize target finding remediation status cleanly on retest/closure
            if new_status in ("RETEST_COMPLETED", "RESOLVED", "CLOSED") and sub.finding_id:
                finding = db.query(Finding).filter(Finding.id == sub.finding_id).first()
                if finding:
                    finding.remediation_status = RemediationStatus.FIX_VERIFIED.value
                    finding.verification_status = VerificationStatus.VERIFIED.value

        # Log ActivityHistory
        log_entry = ActivityHistory(
            target_id=sub.target_id,
            entity_type="SUBMISSION",
            entity_id=sub.id,
            action="DISCLOSURE_STATUS_UPDATED",
            details=f"CVD stage transitioned: {old_status} -> {new_status}. Notes: {operator_notes or 'None'}",
        )
        db.add(log_entry)
        db.commit()
        db.refresh(sub)

        logger.info("Updated disclosure %s to stage %s", sub.id, new_status)
        return sub
