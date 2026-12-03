"""
ProofHunt X — Phase 6 Workstream 7: Daily Research Workspace Summary Service.

Answers the 6 central daily researcher questions upon opening ProofHunt X:
1. What research is active?
2. What was completed?
3. Which finding requires attention?
4. Which authorization needs rechecking?
5. What should be done next?
6. Which reports are awaiting responses?

Provides a unified chronological research timeline and unambiguous recommended next action.
"""
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.models.research_workspace import ResearchProject
from app.models.investigation import Investigation
from app.models.finding import Finding
from app.models.target import Target
from app.models.governance import ProgramAuthorizationDossier
from app.models.submission import Submission
from app.models.audit_log import ActivityHistory

logger = logging.getLogger("proofhuntx.workspace_summary")


class ResearchWorkspaceSummaryService:
    """Aggregates unified workspace intelligence for the daily researcher cockpit."""

    @classmethod
    def get_daily_summary(cls, db: Session) -> Dict[str, Any]:
        """Compiles the 6 primary operational indicators, timeline, and next recommended action."""
        now = datetime.now(timezone.utc)
        soon_threshold = now + timedelta(days=7)

        # 1. What research is active?
        active_campaigns = (
            db.query(ResearchProject)
            .filter(ResearchProject.status == "ACTIVE")
            .all()
        )
        active_investigations = (
            db.query(Investigation)
            .filter(Investigation.status == "RUNNING")
            .all()
        )

        active_list = []
        for c in active_campaigns:
            active_list.append({
                "type": "CAMPAIGN",
                "id": c.id,
                "title": c.title,
                "domain": c.target.domain if c.target else "Target",
                "started_at": c.started_at.isoformat() if c.started_at else None,
                "active_testing_allowed": c.active_testing_allowed,
            })
        for inv in active_investigations:
            active_list.append({
                "type": "INVESTIGATION",
                "id": inv.id,
                "title": inv.name,
                "domain": inv.target.domain if inv.target else "Target",
                "started_at": inv.started_at.isoformat() if inv.started_at else None,
                "active_testing_allowed": False,
            })

        # 2. What was completed?
        completed_campaigns = (
            db.query(ResearchProject)
            .filter(ResearchProject.status == "COMPLETED")
            .order_by(desc(ResearchProject.completed_at))
            .limit(5)
            .all()
        )
        recent_verified_findings = (
            db.query(Finding)
            .filter(Finding.verification_status.in_(["VERIFIED", "REPRODUCED"]))
            .order_by(desc(Finding.last_verified_at))
            .limit(5)
            .all()
        )

        completed_list = [
            {"type": "CAMPAIGN", "id": c.id, "title": c.title, "completed_at": c.completed_at.isoformat() if c.completed_at else None}
            for c in completed_campaigns
        ] + [
            {"type": "FINDING", "id": f.id, "title": f.title, "verified_at": f.last_verified_at.isoformat() if f.last_verified_at else None}
            for f in recent_verified_findings
        ]

        # 3. Which finding requires attention?
        attention_findings = (
            db.query(Finding)
            .filter(
                (Finding.manual_review_status == "REQUIRED")
                | (Finding.verification_status == "NEEDS_MANUAL_REVIEW")
                | (Finding.severity.in_(["HIGH", "CRITICAL"]) & (Finding.reviewer_decision == "PENDING"))
            )
            .order_by(desc(Finding.created_at))
            .limit(6)
            .all()
        )
        attention_list = [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "target_domain": f.target.domain if f.target else "Unknown",
                "manual_review_status": f.manual_review_status,
                "reason": "High-severity observation awaiting researcher adjudication.",
            }
            for f in attention_findings
        ]

        # 4. Which authorization needs rechecking?
        recheck_dossiers = (
            db.query(ProgramAuthorizationDossier)
            .filter(
                ((ProgramAuthorizationDossier.expires_at != None) & (ProgramAuthorizationDossier.expires_at < now))
                | (ProgramAuthorizationDossier.policy_change_detected == True)
                | (ProgramAuthorizationDossier.authorization_status.in_(["ADDITIONAL_PERMISSION_REQUIRED", "EXPIRED_AUTHORIZATION"]))
            )
            .limit(5)
            .all()
        )
        recheck_list = [
            {
                "id": d.id,
                "organization": d.organization_name,
                "domain": d.official_domain,
                "authorization_status": d.authorization_status,
                "reason": "Policy drift detected or safe harbor authorization requires re-verification.",
            }
            for d in recheck_dossiers
        ]

        # 5. Which reports are awaiting responses?
        awaiting_submissions = (
            db.query(Submission)
            .filter(
                ~Submission.status.in_(["RESOLVED", "CLOSED", "REJECTED", "ACCEPTED"])
            )
            .order_by(Submission.submitted_at.desc())
            .limit(5)
            .all()
        )
        awaiting_list = []
        for s in awaiting_submissions:
            f_date = s.follow_up_date
            is_overdue = False
            if f_date:
                if f_date.tzinfo is None:
                    f_date = f_date.replace(tzinfo=timezone.utc)
                is_overdue = now > f_date

            awaiting_list.append({
                "submission_id": s.id,
                "reference_code": s.reference_code,
                "target_domain": s.target.domain if s.target else "Unknown",
                "destination": s.destination,
                "status": s.status,
                "is_overdue": is_overdue,
                "follow_up_date": f_date.isoformat() if f_date else None,
            })

        # 6. What should be done next? (Unambiguous next recommended action)
        if attention_list:
            top_f = attention_list[0]
            recommended_action = {
                "category": "REVIEW_FINDING",
                "priority": "HIGH",
                "action_title": f"Review [{top_f['severity']}] {top_f['title']}",
                "description": f"Target {top_f['target_domain']} has an unadjudicated high-severity finding that requires human verification sign-off before disclosure.",
                "target_url": f"/findings/{top_f['id']}",
                "cta_label": "Review Finding Now",
            }
        elif recheck_list:
            top_d = recheck_list[0]
            recommended_action = {
                "category": "RECHECK_AUTHORIZATION",
                "priority": "MEDIUM",
                "action_title": f"Re-verify Policy: {top_d['organization']}",
                "description": f"Safe harbor authorization for {top_d['domain']} needs confirmation before active operations.",
                "target_url": "/opportunities",
                "cta_label": "Verify Authorization",
            }
        elif awaiting_list and any(a["is_overdue"] for a in awaiting_list):
            overdue_sub = next(a for a in awaiting_list if a["is_overdue"])
            recommended_action = {
                "category": "FOLLOW_UP_DISCLOSURE",
                "priority": "MEDIUM",
                "action_title": f"SLA Follow-up: {overdue_sub['reference_code']}",
                "description": f"Disclosure submission to {overdue_sub['target_domain']} has exceeded its acknowledgment SLA window.",
                "target_url": "/submissions",
                "cta_label": "View Submission",
            }
        elif active_list:
            top_a = active_list[0]
            recommended_action = {
                "category": "CONTINUE_CAMPAIGN",
                "priority": "NORMAL",
                "action_title": f"Continue Research: {top_a['title']}",
                "description": f"Active research session in progress for {top_a['domain']}.",
                "target_url": "/workspace",
                "cta_label": "Open Workspace",
            }
        else:
            recommended_action = {
                "category": "NEW_CAMPAIGN",
                "priority": "NORMAL",
                "action_title": "Launch New Research Campaign",
                "description": "Select from 20 pre-researched Tier-1 programs with verified safe harbor in Opportunity Intelligence.",
                "target_url": "/opportunities",
                "cta_label": "Browse Opportunities",
            }

        # 7. Unified Research Timeline
        recent_activities = (
            db.query(ActivityHistory)
            .order_by(desc(ActivityHistory.created_at))
            .limit(10)
            .all()
        )
        timeline = [
            {
                "id": a.id,
                "action": a.action,
                "entity_type": a.entity_type,
                "entity_id": a.entity_id,
                "details": a.details,
                "timestamp": a.created_at.isoformat() if a.created_at else None,
            }
            for a in recent_activities
        ]

        # Structured answers to the 6 daily research questions
        answering_daily_questions = {
            "what_research_is_active": {
                "count": len(active_list),
                "items": active_list,
                "message": f"{len(active_list)} active research operations in progress." if active_list else "No active research runs.",
            },
            "what_was_completed": {
                "count": len(completed_list),
                "items": completed_list,
                "message": f"{len(completed_list)} verified findings completed recently.",
            },
            "which_findings_need_attention": {
                "count": len(attention_list),
                "items": attention_list,
                "message": f"{len(attention_list)} candidate findings require reproduction or review.",
            },
            "which_authorizations_need_rechecking": {
                "count": len(recheck_list),
                "items": recheck_list,
                "message": f"{len(recheck_list)} program authorizations require scope or safe harbor confirmation.",
            },
            "what_should_be_done_next": recommended_action,
            "which_reports_awaiting_responses": {
                "count": len(awaiting_list),
                "items": awaiting_list,
                "overdue_count": sum(1 for a in awaiting_list if a.get("is_overdue")),
                "message": f"{len(awaiting_list)} submissions awaiting vendor response.",
            },
        }

        return {
            "active_research": active_list,
            "completed_research": completed_list,
            "findings_requiring_attention": attention_list,
            "authorizations_needing_recheck": recheck_list,
            "reports_awaiting_responses": awaiting_list,
            "recommended_next_action": recommended_action,
            "answering_daily_questions": answering_daily_questions,
            "unified_timeline": timeline,
            "generated_at": now.isoformat(),
        }
