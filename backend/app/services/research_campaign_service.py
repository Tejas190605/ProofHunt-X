"""
ProofHunt X — Phase 6: Real Research Campaign Management Service.

Implements the formal 7-stage Research Campaign lifecycle:
PLANNED
  --> AUTHORIZATION_REVIEW
  --> READY
  --> ACTIVE
  --> PAUSED
  --> COMPLETED
  --> ARCHIVED

Enforces strict legal, scope, and authorization controls:
- Active testing prohibited unless target reaches ACTIVE_TESTING_PERMITTED and safe harbor is verified.
- Automatic fail-closed revalidation on policy expiration or scope revocation.
- Strict isolation: campaigns maintain independent findings, evidence, and report linkages.
"""
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models.research_workspace import ResearchProject, ResearchTimeLog
from app.models.target import Target
from app.models.finding import Finding
from app.models.report import Report
from app.models.governance import ProgramAuthorizationDossier

logger = logging.getLogger("proofhuntx.research_campaign")


class CampaignAuthorizationError(PermissionError):
    """Raised when active security operations are attempted on unauthorized or unready campaigns."""
    pass


class CampaignStateError(ValueError):
    """Raised when an invalid campaign lifecycle transition is attempted."""
    pass


class ResearchCampaignService:
    """Manages the full lifecycle, authorization gates, and forensic isolation of research campaigns."""

    LIFECYCLE_STAGES = [
        "PLANNED",
        "AUTHORIZATION_REVIEW",
        "READY",
        "ACTIVE",
        "PAUSED",
        "COMPLETED",
        "ARCHIVED",
    ]

    ALLOWED_TRANSITIONS = {
        "PLANNED": ["AUTHORIZATION_REVIEW", "ARCHIVED"],
        "AUTHORIZATION_REVIEW": ["READY", "PLANNED", "PAUSED", "ARCHIVED"],
        "READY": ["ACTIVE", "PAUSED", "AUTHORIZATION_REVIEW", "ARCHIVED"],
        "ACTIVE": ["PAUSED", "COMPLETED", "AUTHORIZATION_REVIEW", "ARCHIVED"],
        "PAUSED": ["ACTIVE", "READY", "COMPLETED", "ARCHIVED"],
        "COMPLETED": ["ACTIVE", "ARCHIVED"],
        "ARCHIVED": ["PLANNED"],
    }

    @classmethod
    def create_campaign(
        cls,
        db: Session,
        title: str,
        target_id: str,
        dossier_id: Optional[str] = None,
        objective: Optional[str] = None,
        scope_summary: Optional[str] = None,
        exclusions: Optional[str] = None,
        priority: str = "MEDIUM",
        notes: Optional[str] = None,
    ) -> ResearchProject:
        """Initializes a new research campaign in the PLANNED state."""
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target not found: {target_id}")

        dossier = None
        if dossier_id:
            dossier = db.query(ProgramAuthorizationDossier).filter(ProgramAuthorizationDossier.id == dossier_id).first()
        elif target.domain:
            dossier = (
                db.query(ProgramAuthorizationDossier)
                .filter(ProgramAuthorizationDossier.official_domain == target.domain)
                .first()
            )

        org_name = (dossier.organization_name if dossier else target.organization) or target.name or target.domain
        policy_url = dossier.policy_url if dossier else getattr(target, "policy_url", None)
        scope_text = scope_summary or (dossier.in_scope_assets if dossier else target.in_scope_paths)
        excl_text = exclusions or (dossier.out_of_scope_assets if dossier else target.out_of_scope_paths)
        auth_status = dossier.authorization_status if dossier else target.authorization_status
        safe_harbor = bool(dossier.safe_harbor_verified if dossier else False)
        active_allowed = (auth_status == "ACTIVE_TESTING_PERMITTED")

        campaign = ResearchProject(
            target_id=target.id,
            dossier_id=dossier.id if dossier else None,
            organization=org_name,
            title=title,
            objective=objective or f"Comprehensive ethical vulnerability investigation of {target.domain}",
            scope_summary=scope_text,
            exclusions=excl_text,
            policy_url=policy_url,
            authorization_status_snapshot=auth_status,
            safe_harbor_verified=safe_harbor,
            active_testing_allowed=active_allowed,
            status="PLANNED",
            priority=priority,
            notes=notes,
            started_at=None,
            completed_at=None,
            total_time_spent_minutes=0,
        )

        db.add(campaign)
        db.commit()
        db.refresh(campaign)
        logger.info(f"Initialized research campaign '{title}' (ID: {campaign.id}) for {target.domain}")
        return campaign

    @classmethod
    def revalidate_authorization(cls, db: Session, campaign_id: str) -> Dict[str, Any]:
        """
        Revalidates target and dossier authorization state, safe harbor status,
        and expiration dates. Fails closed if expired or revoked.
        """
        campaign = db.query(ResearchProject).filter(ResearchProject.id == campaign_id).first()
        if not campaign:
            raise ValueError(f"Campaign {campaign_id} not found.")

        target = db.query(Target).filter(Target.id == campaign.target_id).first()
        dossier = None
        if campaign.dossier_id:
            dossier = db.query(ProgramAuthorizationDossier).filter(ProgramAuthorizationDossier.id == campaign.dossier_id).first()
        elif target:
            dossier = db.query(ProgramAuthorizationDossier).filter(ProgramAuthorizationDossier.official_domain == target.domain).first()

        current_auth = dossier.authorization_status if dossier else (target.authorization_status if target else "UNAUTHORIZED")
        safe_harbor = bool(dossier.safe_harbor_verified if dossier else False)
        now_dt = datetime.now(timezone.utc)
        is_expired = bool(dossier.expires_at < now_dt) if (dossier and dossier.expires_at) else False
        active_permitted = (current_auth == "ACTIVE_TESTING_PERMITTED" and safe_harbor and not is_expired)

        # Update snapshot
        campaign.authorization_status_snapshot = current_auth
        campaign.safe_harbor_verified = safe_harbor
        campaign.active_testing_allowed = active_permitted

        # Auto-pause active campaign if permissions have expired or been revoked
        if campaign.status == "ACTIVE" and (is_expired or not safe_harbor or current_auth in ("REVOKED", "EXPIRED_AUTHORIZATION")):
            campaign.status = "PAUSED"
            campaign.notes = (campaign.notes or "") + f"\n[{datetime.now(timezone.utc).isoformat()}] Auto-paused: Authorization state became {current_auth}."
            logger.warning(f"Campaign {campaign_id} automatically paused due to authorization change ({current_auth}).")

        db.commit()
        db.refresh(campaign)

        return {
            "campaign_id": campaign.id,
            "current_status": campaign.status,
            "authorization_status": current_auth,
            "safe_harbor_verified": safe_harbor,
            "is_expired": is_expired,
            "active_testing_allowed": active_permitted,
            "revalidated_at": datetime.now(timezone.utc).isoformat(),
        }

    @classmethod
    def advance_campaign_status(
        cls,
        db: Session,
        campaign_id: str,
        target_status: str,
        operator_notes: Optional[str] = None,
    ) -> ResearchProject:
        """Transitions campaign lifecycle state with strict authorization and readiness verification."""
        target_status = target_status.upper()
        if target_status not in cls.LIFECYCLE_STAGES:
            raise ValueError(f"Invalid campaign status: {target_status}. Allowed: {cls.LIFECYCLE_STAGES}")

        campaign = db.query(ResearchProject).filter(ResearchProject.id == campaign_id).first()
        if not campaign:
            raise ValueError(f"Campaign {campaign_id} not found.")

        current_status = campaign.status or "PLANNED"
        if target_status not in cls.ALLOWED_TRANSITIONS.get(current_status, []):
            raise CampaignStateError(
                f"Illegal transition from '{current_status}' to '{target_status}'. "
                f"Permitted next states: {cls.ALLOWED_TRANSITIONS.get(current_status, [])}"
            )

        # Revalidate authorization state prior to entering READY or ACTIVE
        auth_data = cls.revalidate_authorization(db, campaign_id)

        if target_status == "READY":
            # Must possess documented policy and safe harbor check
            if not campaign.policy_url:
                raise CampaignAuthorizationError("Cannot advance to READY: Missing official security policy URL.")

        if target_status == "ACTIVE":
            # Must not be expired or revoked
            if auth_data["is_expired"] or auth_data["authorization_status"] in ("REVOKED", "EXPIRED_AUTHORIZATION"):
                raise CampaignAuthorizationError(
                    f"Cannot activate campaign: Target authorization is expired or revoked ({auth_data['authorization_status']})."
                )
            if not campaign.started_at:
                campaign.started_at = datetime.now(timezone.utc)

        if target_status == "COMPLETED":
            if not campaign.completed_at:
                campaign.completed_at = datetime.now(timezone.utc)

        campaign.status = target_status
        if operator_notes:
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            campaign.notes = (campaign.notes or "") + f"\n[{stamp}] State change to {target_status}: {operator_notes}"

        db.commit()
        db.refresh(campaign)
        logger.info(f"Campaign {campaign.id} advanced from {current_status} to {target_status}")
        return campaign

    @classmethod
    def validate_execution_safety(cls, db: Session, campaign_id: str, operation_mode: str = "PASSIVE") -> bool:
        """
        Guards all active testing routines. Fails closed unless campaign is ACTIVE
        and active_testing_allowed is explicitly confirmed.
        """
        campaign = db.query(ResearchProject).filter(ResearchProject.id == campaign_id).first()
        if not campaign:
            raise ValueError(f"Campaign {campaign_id} not found.")

        if campaign.status != "ACTIVE":
            raise CampaignAuthorizationError(
                f"Testing blocked: Campaign '{campaign.title}' is in {campaign.status} state. Only ACTIVE campaigns may execute research."
            )

        if operation_mode.upper() == "ACTIVE":
            if not campaign.active_testing_allowed:
                raise CampaignAuthorizationError(
                    f"Active testing blocked on campaign '{campaign.title}': Target authorization status is "
                    f"'{campaign.authorization_status_snapshot}'. Active testing requires 'ACTIVE_TESTING_PERMITTED' with verified safe harbor."
                )

        return True

    @classmethod
    def link_finding(cls, db: Session, campaign_id: str, finding_id: str) -> Finding:
        """Associates a finding with this campaign for strict research isolation."""
        campaign = db.query(ResearchProject).filter(ResearchProject.id == campaign_id).first()
        if not campaign:
            raise ValueError(f"Campaign {campaign_id} not found.")

        finding = db.query(Finding).filter(Finding.id == finding_id).first()
        if not finding:
            raise ValueError(f"Finding {finding_id} not found.")

        finding.project_id = campaign.id
        db.commit()
        db.refresh(finding)
        return finding

    @classmethod
    def get_campaign_summary(cls, db: Session, campaign_id: str) -> Dict[str, Any]:
        """Compiles a complete operational dossier for a research campaign."""
        campaign = db.query(ResearchProject).filter(ResearchProject.id == campaign_id).first()
        if not campaign:
            raise ValueError(f"Campaign {campaign_id} not found.")

        target = db.query(Target).filter(Target.id == campaign.target_id).first()
        dossier = None
        if campaign.dossier_id:
            dossier = db.query(ProgramAuthorizationDossier).filter(ProgramAuthorizationDossier.id == campaign.dossier_id).first()

        findings = db.query(Finding).filter(Finding.project_id == campaign.id).all()
        reports = db.query(Report).filter(Report.project_id == campaign.id).all()
        time_logs = db.query(ResearchTimeLog).filter(ResearchTimeLog.project_id == campaign.id).all()
        total_minutes = sum(t.duration_minutes for t in time_logs if t.duration_minutes) or campaign.total_time_spent_minutes

        return {
            "campaign_id": campaign.id,
            "title": campaign.title,
            "organization": campaign.organization,
            "target_id": campaign.target_id,
            "target_domain": target.domain if target else "Unknown",
            "dossier_id": campaign.dossier_id,
            "program_name": dossier.program_name if dossier else "Direct Target Research",
            "policy_url": campaign.policy_url,
            "status": campaign.status,
            "priority": campaign.priority,
            "objective": campaign.objective,
            "scope_summary": campaign.scope_summary,
            "exclusions": campaign.exclusions,
            "authorization_status": campaign.authorization_status_snapshot,
            "safe_harbor_verified": campaign.safe_harbor_verified,
            "active_testing_allowed": campaign.active_testing_allowed,
            "started_at": campaign.started_at.isoformat() if campaign.started_at else None,
            "completed_at": campaign.completed_at.isoformat() if campaign.completed_at else None,
            "total_time_spent_minutes": total_minutes,
            "findings_count": len(findings),
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "category": f.category,
                    "verification_status": f.verification_status,
                }
                for f in findings
            ],
            "reports_count": len(reports),
            "reports": [
                {
                    "id": r.id,
                    "title": r.title,
                    "format": r.format,
                    "status": r.status,
                }
                for r in reports
            ],
            "notes": campaign.notes,
        }
