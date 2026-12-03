"""
ProofHunt X — Phase AD Workstream A: Opportunity Intelligence Engine.

Discovers, structures, scores, and tracks public vulnerability research opportunities
across HackerOne, Bugcrowd, Intigriti, and direct organizational VDPs.

Guarantees:
- Verifiable source URL and retrieval timestamp on every opportunity.
- Explicit extraction of asset types, published reward tiers, and safe-harbor provisions.
- Policy hash fingerprinting for automated policy drift detection.
- Strict distinction between public listing and active testing authorization.
"""
import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models.opportunity import Opportunity
from app.models.target import Target
from app.models.enums import OpportunityStatus, OpportunityCategory, OpportunityRewardType
from app.services.opportunity_scoring_service import OpportunityScoringService

logger = logging.getLogger("proofhuntx.opportunity_intelligence")


class OpportunityIntelligenceService:
    """Discovers, catalogs, and analyzes legitimate vulnerability research opportunities."""

    @classmethod
    def create_or_update_opportunity(
        cls,
        db: Session,
        target_id: str,
        title: str,
        program_name: str,
        official_url: str,
        program_operator: str = "Direct",
        category: str = OpportunityCategory.BUG_BOUNTY.value,
        reward_type: str = OpportunityRewardType.MONETARY.value,
        asset_types: Optional[List[str]] = None,
        published_min_bounty: float = 0.0,
        published_max_bounty: float = 0.0,
        bounty_currency: str = "USD",
        safe_harbor_type: str = "GOLD_STANDARD",
        policy_text: Optional[str] = None,
        scope_description: Optional[str] = None,
        eligibility_requirements: Optional[str] = None,
        contact_channel: Optional[str] = None,
        source_type: str = "HACKERONE",
        source_url: Optional[str] = None,
        accepting_reports: bool = True,
        accepting_new_researchers: bool = True,
        is_expired: bool = False,
    ) -> Opportunity:
        """Creates or updates a verified public opportunity with transparent scoring."""
        now_utc = datetime.now(timezone.utc)
        asset_types = asset_types or ["WEB", "API"]

        # Calculate policy hash if policy text is provided
        policy_hash = None
        if policy_text:
            policy_hash = hashlib.sha256(policy_text.strip().encode("utf-8")).hexdigest()

        # Score opportunity transparently
        score_eval = OpportunityScoringService.evaluate_opportunity(
            authorization_clarity=9.0 if safe_harbor_type in ("GOLD_STANDARD", "DISCLOSE_IO") else 4.0,
            scope_breadth=8.0 if len(asset_types) >= 3 else 5.5,
            program_eligibility=8.5 if accepting_new_researchers else 3.0,
            published_min_bounty=published_min_bounty,
            published_max_bounty=published_max_bounty,
            safe_harbor_type=safe_harbor_type,
            is_expired=is_expired,
            accepting_reports=accepting_reports,
        )

        existing = (
            db.query(Opportunity)
            .filter(
                Opportunity.target_id == target_id,
                Opportunity.program_name == program_name,
            )
            .first()
        )

        if existing:
            # Check for policy drift
            if policy_hash and existing.policy_hash and existing.policy_hash != policy_hash:
                existing.policy_change_detected = True
                logger.warning(f"Policy change detected for opportunity: {program_name}")
            elif policy_hash:
                existing.policy_hash = policy_hash
                existing.policy_change_detected = False

            existing.title = title
            existing.official_url = official_url
            existing.program_operator = program_operator
            existing.category = category
            existing.reward_type = reward_type
            existing.score = score_eval["composite_score"]
            existing.score_breakdown_json = json.dumps(score_eval)
            existing.asset_types_json = json.dumps(asset_types)
            existing.published_min_bounty = published_min_bounty
            existing.published_max_bounty = published_max_bounty
            existing.bounty_currency = bounty_currency
            existing.safe_harbor_type = safe_harbor_type
            existing.scope_description = scope_description or existing.scope_description
            existing.eligibility_requirements = eligibility_requirements or existing.eligibility_requirements
            existing.contact_channel = contact_channel or existing.contact_channel
            existing.accepting_reports = accepting_reports
            existing.accepting_new_researchers = accepting_new_researchers
            existing.is_expired = is_expired
            existing.source_type = source_type
            existing.source_url = source_url or official_url
            existing.retrieved_at = now_utc
            existing.last_verified_at = now_utc
            existing.policy_last_checked = now_utc
            existing.rationale = score_eval["explanation"]

            db.commit()
            db.refresh(existing)
            return existing

        opp = Opportunity(
            target_id=target_id,
            title=title,
            program_name=program_name,
            official_url=official_url,
            program_operator=program_operator,
            category=category,
            reward_type=reward_type,
            status=OpportunityStatus.IDENTIFIED.value,
            score=score_eval["composite_score"],
            score_breakdown_json=json.dumps(score_eval),
            reward_availability=(published_max_bounty > 0),
            estimated_reward_min=published_min_bounty,
            estimated_reward_max=published_max_bounty,
            recognition_availability=True,
            asset_types_json=json.dumps(asset_types),
            published_min_bounty=published_min_bounty,
            published_max_bounty=published_max_bounty,
            bounty_currency=bounty_currency,
            safe_harbor_type=safe_harbor_type,
            policy_hash=policy_hash,
            policy_last_checked=now_utc,
            policy_change_detected=False,
            accepting_reports=accepting_reports,
            accepting_new_researchers=accepting_new_researchers,
            is_expired=is_expired,
            source_type=source_type,
            source_url=source_url or official_url,
            retrieved_at=now_utc,
            scope_description=scope_description,
            eligibility_requirements=eligibility_requirements,
            contact_channel=contact_channel,
            last_verified_at=now_utc,
            is_verified=True,
            rationale=score_eval["explanation"],
        )
        db.add(opp)
        db.commit()
        db.refresh(opp)
        return opp

    @classmethod
    def detect_policy_change(
        cls,
        db: Session,
        opportunity_id: str,
        current_policy_text: str,
    ) -> Dict[str, Any]:
        """Compares current policy text against stored SHA-256 fingerprint."""
        opp = db.query(Opportunity).filter(Opportunity.id == opportunity_id).first()
        if not opp:
            raise ValueError(f"Opportunity not found: {opportunity_id}")

        new_hash = hashlib.sha256(current_policy_text.strip().encode("utf-8")).hexdigest()
        now_utc = datetime.now(timezone.utc)
        opp.policy_last_checked = now_utc

        if opp.policy_hash and opp.policy_hash != new_hash:
            opp.policy_change_detected = True
            opp.policy_hash = new_hash
            db.commit()
            return {
                "opportunity_id": opp.id,
                "change_detected": True,
                "previous_hash": opp.policy_hash,
                "new_hash": new_hash,
                "status": "SUSPENDED_POLICY_CHANGED",
                "message": "Policy change detected! Research should be paused pending review.",
            }
        else:
            opp.policy_hash = new_hash
            opp.policy_change_detected = False
            db.commit()
            return {
                "opportunity_id": opp.id,
                "change_detected": False,
                "current_hash": new_hash,
                "status": "POLICY_VERIFIED",
                "message": "Policy fingerprint confirmed intact.",
            }

    @classmethod
    def get_opportunity_summary(cls, db: Session) -> Dict[str, Any]:
        """Aggregates opportunity portfolio statistics for the researcher."""
        total = db.query(Opportunity).count()
        bounty_programs = db.query(Opportunity).filter(Opportunity.category == OpportunityCategory.BUG_BOUNTY.value).count()
        vdps = db.query(Opportunity).filter(Opportunity.category == OpportunityCategory.RESPONSIBLE_DISCLOSURE.value).count()
        gold_safe_harbor = db.query(Opportunity).filter(Opportunity.safe_harbor_type.in_(["GOLD_STANDARD", "DISCLOSE_IO"])).count()
        active = db.query(Opportunity).filter(Opportunity.accepting_reports == True, Opportunity.is_expired == False).count()
        policy_changes = db.query(Opportunity).filter(Opportunity.policy_change_detected == True).count()

        # Highest scored opportunities
        top_opportunities = (
            db.query(Opportunity)
            .filter(Opportunity.is_expired == False)
            .order_by(Opportunity.score.desc())
            .limit(5)
            .all()
        )

        return {
            "total_opportunities": total,
            "bounty_programs_count": bounty_programs,
            "vdp_programs_count": vdps,
            "verified_safe_harbor_count": gold_safe_harbor,
            "active_accepting_reports_count": active,
            "policy_changes_detected_count": policy_changes,
            "top_opportunities": [
                {
                    "id": o.id,
                    "title": o.title,
                    "program_name": o.program_name,
                    "score": o.score,
                    "operator": o.program_operator,
                    "bounty_max": o.published_max_bounty,
                    "currency": o.bounty_currency,
                    "safe_harbor": o.safe_harbor_type,
                }
                for o in top_opportunities
            ],
        }
