"""
ProofHunt X — Phase AD Workstream G: Intelligent Communication & Follow-Up Management.

Tracks:
- Submission dates and vendor SLA deadlines.
- Response timeline events and triage stages.
- Polite, policy-aware follow-up drafting.
- Anti-spam safeguard: enforces minimum interval between follow-ups to prevent vendor fatigue.
"""
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models.submission import Submission, SubmissionResponse
from app.models.enums import SubmissionStatus, OrganizationResponseEvent


class CommunicationManagementService:
    """Manages vendor post-disclosure correspondence and courtesy follow-ups."""

    MIN_FOLLOW_UP_INTERVAL_DAYS = 7  # Anti-spam guardrail

    @classmethod
    def evaluate_follow_up_eligibility(
        cls,
        db: Session,
        submission_id: str,
    ) -> Dict[str, Any]:
        """Evaluates whether a courtesy follow-up is appropriate and legally polite."""
        sub = db.query(Submission).filter(Submission.id == submission_id).first()
        if not sub:
            raise ValueError(f"Submission not found: {submission_id}")

        now_utc = datetime.now(timezone.utc)
        sub_date = sub.submitted_at or sub.created_at

        # If submission date is timezone-naive, make it UTC
        if sub_date.tzinfo is None:
            sub_date = sub_date.replace(tzinfo=timezone.utc)

        days_since_submission = (now_utc - sub_date).days

        # Check latest response or contact date
        latest_response = (
            db.query(SubmissionResponse)
            .filter(SubmissionResponse.submission_id == submission_id)
            .order_by(SubmissionResponse.response_date.desc())
            .first()
        )

        days_since_last_contact = days_since_submission
        if latest_response and latest_response.response_date:
            resp_date = latest_response.response_date
            if resp_date.tzinfo is None:
                resp_date = resp_date.replace(tzinfo=timezone.utc)
            days_since_last_contact = (now_utc - resp_date).days

        # Anti-spam check
        if days_since_last_contact < cls.MIN_FOLLOW_UP_INTERVAL_DAYS:
            return {
                "eligible": False,
                "reason": f"Recent correspondence occurred {days_since_last_contact} days ago. Minimum cooldown is {cls.MIN_FOLLOW_UP_INTERVAL_DAYS} days.",
                "days_since_submission": days_since_submission,
                "days_since_last_contact": days_since_last_contact,
                "cooldown_remaining_days": cls.MIN_FOLLOW_UP_INTERVAL_DAYS - days_since_last_contact,
            }

        # Terminal statuses don't need follow-up
        if sub.status in (SubmissionStatus.RESOLVED.value, SubmissionStatus.CLOSED.value, "NOT_REPRODUCED", "OUT_OF_SCOPE"):
            return {
                "eligible": False,
                "reason": f"Submission is in terminal status: {sub.status}. Follow-up unnecessary.",
                "days_since_submission": days_since_submission,
            }

        # Determine appropriate stage
        if not sub.is_acknowledged and days_since_submission >= 14:
            recommended_template = "ACKNOWLEDGEMENT_INQUIRY"
        elif sub.is_acknowledged and not sub.is_resolved and days_since_last_contact >= 30:
            recommended_template = "STATUS_UPDATE_REQUEST"
        elif days_since_submission >= 60:
            recommended_template = "COORDINATED_DISCLOSURE_TIMELINE_CHECK"
        else:
            return {
                "eligible": False,
                "reason": f"Submission timeline ({days_since_submission} days elapsed) has not yet reached standard follow-up milestones.",
                "days_since_submission": days_since_submission,
            }

        return {
            "eligible": True,
            "recommended_template": recommended_template,
            "days_since_submission": days_since_submission,
            "days_since_last_contact": days_since_last_contact,
            "current_status": sub.status,
            "destination": sub.destination,
            "reference_code": sub.reference_code,
        }

    @classmethod
    def generate_follow_up_draft(
        cls,
        db: Session,
        submission_id: str,
        author_name: str = "Lead Security Researcher",
    ) -> Dict[str, Any]:
        """Generates a professional, polite follow-up inquiry tailored to current stage."""
        eligibility = cls.evaluate_follow_up_eligibility(db, submission_id)
        if not eligibility["eligible"]:
            return {
                "success": False,
                "reason": eligibility["reason"],
            }

        sub = db.query(Submission).filter(Submission.id == submission_id).first()
        target = sub.target
        ref = sub.reference_code or sub.id[:8]

        template = eligibility["recommended_template"]
        if template == "ACKNOWLEDGEMENT_INQUIRY":
            subject = f"Courtesy Follow-Up: Vulnerability Report for {target.domain} [Ref: {ref}]"
            body = (
                f"Dear {target.name} Security Team,\n\n"
                f"I am following up regarding the vulnerability report submitted on "
                f"{sub.submitted_at.strftime('%Y-%m-%d') if sub.submitted_at else 'recently'} regarding {target.domain} (Reference: {ref}).\n\n"
                f"I wanted to confirm whether your triage team successfully received the report and if any additional "
                f"reproduction steps or technical clarifications are required.\n\n"
                f"I remain at your service to assist in verifying the remediation.\n\n"
                f"Best regards,\n{author_name}\n"
            )
        elif template == "STATUS_UPDATE_REQUEST":
            subject = f"Status Inquiry: Coordinated Vulnerability Report - {target.domain} [Ref: {ref}]"
            body = (
                f"Dear {target.name} Security Team,\n\n"
                f"Thank you for your initial acknowledgement of report {ref}.\n\n"
                f"I am writing to politely inquire regarding the triage status and remediation progress for this finding. "
                f"Please let me know if you would like me to conduct an empirical retest once an engineering fix has been staged.\n\n"
                f"Thank you for your commitment to security.\n\n"
                f"Best regards,\n{author_name}\n"
            )
        else:
            # COORDINATED_DISCLOSURE_TIMELINE_CHECK
            subject = f"Timeline Alignment: Responsible Disclosure for {target.domain} [Ref: {ref}]"
            body = (
                f"Dear {target.name} Security Team,\n\n"
                f"It has been approximately {eligibility['days_since_submission']} days since the initial responsible disclosure of report {ref}.\n\n"
                f"Under standard coordinated vulnerability disclosure best practices (ISO/IEC 29147), I would like to align on "
                f"your expected release timeline for the patch, and ensure our records match your current remediation schedule.\n\n"
                f"I appreciate your continued collaboration on this issue.\n\n"
                f"Best regards,\n{author_name}\n"
            )

        return {
            "success": True,
            "submission_id": sub.id,
            "target_domain": target.domain,
            "destination": sub.destination,
            "template_used": template,
            "subject": subject,
            "body": body,
            "days_since_submission": eligibility["days_since_submission"],
        }
