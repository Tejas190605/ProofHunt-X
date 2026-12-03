"""Outreach Analytics & Intelligence Service.

Computes 100% database-derived operational metrics, response rates,
acceptance rates, and category distributions for the Outreach Cockpit.
Zero hardcoded or synthetic values.
"""
import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.models.outreach import (
    CompanyProfile,
    CompanyContact,
    OutreachCampaign,
    CompanyFindingGroup,
    OutreachReport,
    CommunicationEvent,
    OutreachRecognitionRecord,
    OutreachRewardRecord,
)
from app.models.finding import Finding
from app.models.target import Target

logger = logging.getLogger("proofhuntx.outreach_analytics")


class OutreachAnalyticsService:
    """Computes authentic outreach operations metrics."""

    @classmethod
    def get_dashboard_analytics(cls, db: Session) -> Dict[str, Any]:
        """Returns comprehensive dashboard KPIs and distribution charts."""
        # Ensure any unlinked targets have company profiles
        from app.services.company_directory_service import CompanyDirectoryService
        CompanyDirectoryService.auto_link_targets(db)

        # 1. Main KPI Cards
        total_companies = db.query(func.count(CompanyProfile.id)).scalar() or 0

        # Companies with at least one finding across their targets
        comp_with_findings = (
            db.query(func.count(func.distinct(Target.company_id)))
            .join(Finding, Finding.target_id == Target.id)
            .filter(Target.company_id.isnot(None))
            .scalar() or 0
        )

        # Verified Findings Ready for Reporting
        ready_findings = (
            db.query(func.count(Finding.id))
            .filter(Finding.verification_status.in_(("VERIFIED", "REPRODUCED", "CONFIRMED")))
            .scalar() or 0
        )

        reports_generated = db.query(func.count(OutreachReport.id)).scalar() or 0

        # Reports Submitted
        reports_submitted = (
            db.query(func.count(OutreachCampaign.id))
            .filter(OutreachCampaign.status.in_(("SUBMITTED", "ACKNOWLEDGED", "UNDER_REVIEW", "ACCEPTED", "RESOLVED", "CLOSED")))
            .scalar() or 0
        )

        # Companies Contacted (unique companies with submitted campaigns or communication events)
        companies_contacted = (
            db.query(func.count(func.distinct(OutreachCampaign.company_id)))
            .filter(OutreachCampaign.status.in_(("SUBMITTED", "ACKNOWLEDGED", "UNDER_REVIEW", "ACCEPTED", "RESOLVED", "CLOSED")))
            .scalar() or 0
        )

        # Responses Received
        responses_received = (
            db.query(func.count(CommunicationEvent.id))
            .filter(CommunicationEvent.event_type.in_(("ACKNOWLEDGMENT_RECEIVED", "INFO_REQUESTED", "FINDING_ACCEPTED", "PARTIALLY_ACCEPTED", "FIX_CONFIRMED", "REJECTED")))
            .scalar() or 0
        )

        # Findings Accepted & Resolved
        findings_accepted = (
            db.query(func.count(OutreachCampaign.id))
            .filter(OutreachCampaign.status.in_(("ACCEPTED", "PARTIALLY_ACCEPTED", "RESOLVED", "CLOSED")))
            .scalar() or 0
        )
        findings_resolved = (
            db.query(func.count(OutreachCampaign.id))
            .filter(OutreachCampaign.status == "RESOLVED")
            .scalar() or 0
        )

        # Recognition & Rewards
        recognition_count = db.query(func.count(OutreachRecognitionRecord.id)).scalar() or 0
        confirmed_rewards = (
            db.query(func.coalesce(func.sum(OutreachRewardRecord.confirmed_amount_paid), 0.0))
            .filter(OutreachRewardRecord.is_confirmed.is_(True))
            .scalar() or 0.0
        )

        # 2. Rates
        response_rate = round((responses_received / max(1, reports_submitted)) * 100.0, 1) if reports_submitted > 0 else 0.0
        acceptance_rate = round((findings_accepted / max(1, reports_submitted)) * 100.0, 1) if reports_submitted > 0 else 0.0
        conversion_rate = round((reports_generated / max(1, total_companies)) * 100.0, 1) if total_companies > 0 else 0.0

        # 3. Distributions
        # Reports by Category
        rep_by_type = {}
        for row in db.query(OutreachReport.report_type, func.count(OutreachReport.id)).group_by(OutreachReport.report_type).all():
            rep_by_type[row[0]] = row[1]

        # Companies by Classification
        comp_by_class = {}
        for row in db.query(CompanyProfile.classification, func.count(CompanyProfile.id)).group_by(CompanyProfile.classification).all():
            comp_by_class[row[0]] = row[1]

        # Companies by Research Status
        comp_by_status = {}
        for row in db.query(CompanyProfile.research_status, func.count(CompanyProfile.id)).group_by(CompanyProfile.research_status).all():
            comp_by_status[row[0]] = row[1]

        # Campaign Status Distribution
        camp_by_status = {}
        for row in db.query(OutreachCampaign.status, func.count(OutreachCampaign.id)).group_by(OutreachCampaign.status).all():
            camp_by_status[row[0]] = row[1]

        # 4. Recent Timeline Events
        recent_events = (
            db.query(CommunicationEvent)
            .order_by(CommunicationEvent.event_date.desc())
            .limit(10)
            .all()
        )
        timeline = [
            {
                "id": ev.id,
                "event_type": ev.event_type,
                "summary": ev.summary,
                "channel": ev.channel,
                "date": ev.event_date.isoformat() if ev.event_date else None,
                "reference_code": ev.reference_code,
                "campaign_name": ev.campaign.name if ev.campaign else "General",
            }
            for ev in recent_events
        ]

        return {
            "metrics": {
                "total_companies_researched": total_companies,
                "companies_with_verified_findings": comp_with_findings,
                "verified_findings_ready_for_reporting": ready_findings,
                "reports_generated": reports_generated,
                "reports_submitted": reports_submitted,
                "companies_contacted": companies_contacted,
                "responses_received": responses_received,
                "findings_accepted": findings_accepted,
                "findings_resolved": findings_resolved,
                "recognition_received": recognition_count,
                "confirmed_monetary_rewards": float(confirmed_rewards),
                "response_rate_percent": response_rate,
                "acceptance_rate_percent": acceptance_rate,
                "conversion_rate_percent": conversion_rate,
            },
            "charts": {
                "reports_by_category": rep_by_type,
                "companies_by_classification": comp_by_class,
                "companies_by_research_status": comp_by_status,
                "campaign_status_distribution": camp_by_status,
            },
            "recent_timeline": timeline,
        }

