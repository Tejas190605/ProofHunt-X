"""Outreach Submission, Response & Recognition Tracking Service.

Manages vendor correspondence, 15-stage status progression, SLA follow-up reminders,
public acknowledgments (Hall of Fame), and strict monetary reward verification.
"""
import json
import logging
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from app.models.outreach import (
    OutreachCampaign,
    CommunicationEvent,
    FollowUpReminder,
    OutreachRecognitionRecord,
    OutreachRewardRecord,
    CompanyProfile,
)
from app.models.submission import Submission, SubmissionResponse

logger = logging.getLogger("proofhuntx.outreach_tracking")


class OutreachTrackingService:
    """Manages vendor responses, reminders, and recognition records."""

    STATUSES = [
        "DRAFT",
        "READY_FOR_REVIEW",
        "APPROVED",
        "SUBMITTED",
        "DELIVERY_UNKNOWN",
        "DELIVERED",
        "ACKNOWLEDGED",
        "UNDER_REVIEW",
        "MORE_INFO_REQUESTED",
        "ACCEPTED",
        "PARTIALLY_ACCEPTED",
        "REJECTED",
        "DUPLICATE",
        "RESOLVED",
        "CLOSED",
    ]

    @classmethod
    def record_company_response(
        cls,
        db: Session,
        campaign_id: str,
        event_type: str,
        summary: str,
        reference_code: Optional[str] = None,
        responder_name: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> CommunicationEvent:
        """Records correspondence from the company and updates campaign/submission status."""
        campaign = db.query(OutreachCampaign).filter(OutreachCampaign.id == campaign_id).first()
        if not campaign:
            raise ValueError(f"Campaign {campaign_id} not found.")

        now = datetime.now(timezone.utc)

        # Map event_type to campaign status
        status_map = {
            "ACKNOWLEDGMENT_RECEIVED": "ACKNOWLEDGED",
            "UNDER_REVIEW": "UNDER_REVIEW",
            "INFO_REQUESTED": "MORE_INFO_REQUESTED",
            "FINDING_ACCEPTED": "ACCEPTED",
            "PARTIALLY_ACCEPTED": "PARTIALLY_ACCEPTED",
            "REJECTED": "REJECTED",
            "DUPLICATE": "DUPLICATE",
            "FIX_CONFIRMED": "RESOLVED",
            "CLOSED": "CLOSED",
        }
        new_status = status_map.get(event_type, campaign.status)
        campaign.status = new_status

        # If resolved or acknowledged, update company profile status
        if campaign.company:
            if new_status in ("RESOLVED", "CLOSED"):
                campaign.company.research_status = "RESOLVED"
            elif new_status == "ACKNOWLEDGED":
                campaign.company.research_status = "ACKNOWLEDGED"

        event = CommunicationEvent(
            campaign_id=campaign.id,
            event_type=event_type,
            channel="VENDOR_RESPONSE",
            summary=summary,
            event_date=now,
            reference_code=reference_code,
            details_json=json.dumps(details or {}),
        )
        db.add(event)

        # If new status is ACKNOWLEDGED, schedule 14-day follow-up
        if new_status == "ACKNOWLEDGED":
            r14 = FollowUpReminder(
                campaign_id=campaign.id,
                reminder_tier="14D",
                due_date=now + timedelta(days=14),
                notes=f"Second 14-day SLA reminder for {campaign.name}: check resolution status.",
            )
            db.add(r14)

        db.commit()
        db.refresh(event)
        logger.info(f"Recorded vendor response {event.id} ({event_type}) for campaign {campaign_id}")
        return event

    @classmethod
    def list_follow_up_reminders(
        cls,
        db: Session,
        include_dismissed: bool = False,
        active_only: Optional[bool] = None,
    ) -> List[Dict[str, Any]]:
        """Returns pending follow-up reminders with campaign context."""
        if active_only is not None:
            include_dismissed = not active_only

        query = db.query(FollowUpReminder)
        if not include_dismissed:
            query = query.filter(FollowUpReminder.is_dismissed.is_(False))

        reminders = query.order_by(FollowUpReminder.due_date.asc()).all()
        now = datetime.now(timezone.utc)

        results = []
        for r in reminders:
            campaign = r.campaign
            due_dt = r.due_date
            if due_dt and due_dt.tzinfo is None:
                due_dt = due_dt.replace(tzinfo=timezone.utc)
            results.append({
                "id": r.id,
                "campaign_id": r.campaign_id,
                "campaign_name": campaign.name if campaign else "Unknown Campaign",
                "company_name": campaign.company.name if campaign and campaign.company else "Unknown",
                "reminder_tier": r.reminder_tier,
                "due_date": r.due_date.isoformat() if r.due_date else None,
                "is_overdue": bool(due_dt and due_dt < now),
                "is_dismissed": r.is_dismissed,
                "notes": r.notes,
            })
        return results

    @classmethod
    def dismiss_reminder(cls, db: Session, reminder_id: str) -> bool:
        """Dismisses an active SLA follow-up reminder."""
        reminder = db.query(FollowUpReminder).filter(FollowUpReminder.id == reminder_id).first()
        if not reminder:
            return False
        reminder.is_dismissed = True
        reminder.dismissed_at = datetime.now(timezone.utc)
        db.commit()
        return True

    @classmethod
    def record_recognition(
        cls,
        db: Session,
        company_id: str,
        title: str,
        recognition_type: str = "HALL_OF_FAME",
        campaign_id: Optional[str] = None,
        public_url: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> OutreachRecognitionRecord:
        """Records public acknowledgment, Hall of Fame, or appreciation note."""
        company = db.query(CompanyProfile).filter(CompanyProfile.id == company_id).first()
        if not company:
            raise ValueError(f"Company {company_id} not found.")

        rec = OutreachRecognitionRecord(
            company_id=company.id,
            campaign_id=campaign_id,
            title=title.strip(),
            recognition_type=recognition_type,
            public_url=public_url.strip() if public_url else None,
            awarded_at=datetime.now(timezone.utc),
            notes=notes,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
        logger.info(f"Recorded recognition '{rec.title}' from {company.name}")
        return rec

    @classmethod
    def record_reward(
        cls,
        db: Session,
        company_id: str,
        program_name: str,
        offered_amount: float = 0.0,
        confirmed_amount_paid: float = 0.0,
        currency: str = "INR",
        reward_status: str = "NOT_REQUESTED",
        payment_date: Optional[datetime] = None,
        documentary_proof_reference: Optional[str] = None,
        is_confirmed: bool = False,
        campaign_id: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> OutreachRewardRecord:
        """
        Records monetary reward. Strict rule:
        confirmed_amount_paid is strictly 0.0 unless is_confirmed=True AND documentary proof exists.
        """
        company = db.query(CompanyProfile).filter(CompanyProfile.id == company_id).first()
        if not company:
            raise ValueError(f"Company {company_id} not found.")

        # Strict validation
        effective_confirmed_amount = 0.0
        if is_confirmed and documentary_proof_reference:
            effective_confirmed_amount = confirmed_amount_paid
            reward_status = "PAYMENT_RECEIVED"
        else:
            is_confirmed = False

        reward = OutreachRewardRecord(
            company_id=company.id,
            campaign_id=campaign_id,
            program_name=program_name,
            reward_status=reward_status,
            offered_amount=offered_amount,
            confirmed_amount_paid=effective_confirmed_amount,
            currency=currency,
            payment_date=payment_date,
            documentary_proof_reference=documentary_proof_reference,
            is_confirmed=is_confirmed,
            notes=notes,
        )
        db.add(reward)
        db.commit()
        db.refresh(reward)
        logger.info(f"Recorded reward for {company.name}: Status={reward.reward_status}, Confirmed={effective_confirmed_amount}")
        return reward
