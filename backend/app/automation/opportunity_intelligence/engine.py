"""
Opportunity Intelligence Engine Orchestrator.

Coordinates research across official RFC 9116 security.txt directives, target website pages,
and public disclosure registries, linking verified opportunities to targets and findings.
"""
import json
import logging
from datetime import datetime, timezone
from urllib.parse import urlparse
from typing import Dict, Any, List, Optional
import httpx
from sqlalchemy.orm import Session

from app.models import (
    Target,
    Finding,
    Opportunity,
    DisclosurePolicy,
    ContactChannel,
    ActivityHistory,
    ActivityAction,
    ContactType,
    OpportunityStatus,
)
from app.automation.opportunity_intelligence.models import (
    OpportunityResearchConfig,
    OpportunityDraft,
    OpportunityRewardType,
    OpportunityCategory,
)
from app.automation.opportunity_intelligence.security_txt_researcher import SecurityTxtResearcher
from app.automation.opportunity_intelligence.website_crawler_researcher import WebsiteCrawlerResearcher
from app.automation.opportunity_intelligence.bounty_platform_detector import BountyPlatformDetector

logger = logging.getLogger("proofhuntx.opportunity_intelligence")


class OpportunityIntelligenceEngine:
    """Main orchestrator for discovering and scoring disclosure opportunities."""

    def __init__(self, db: Session, config: OpportunityResearchConfig):
        self.db = db
        self.config = config

    async def execute(self) -> Dict[str, Any]:
        """Runs complete Opportunity Intelligence discovery pipeline."""
        now_utc = datetime.now(timezone.utc)

        target = self.db.query(Target).filter(Target.id == self.config.target_id).first()
        if not target:
            return {"success": False, "error": f"Target not found: {self.config.target_id}"}

        target_domain = target.domain.lower().strip()
        base_url = target.url or f"https://{target_domain}/"

        drafts: List[OpportunityDraft] = []

        async with httpx.AsyncClient(
            verify=False,
            timeout=self.config.timeout_seconds,
            headers={"User-Agent": "ProofHuntX-OpportunityIntel/1.0"},
        ) as client:
            # 1. RFC 9116 security.txt Research
            if self.config.check_security_txt:
                sec_txt_drafts = await SecurityTxtResearcher.research(base_url, client)
                drafts.extend(sec_txt_drafts)

            # 2. Official Website Page Research
            if self.config.check_website:
                web_drafts = await WebsiteCrawlerResearcher.research(base_url, client)
                drafts.extend(web_drafts)

            # 3. Bounty Platform & Registry Research
            if self.config.check_platforms:
                plat_drafts = await BountyPlatformDetector.research(target_domain, target.organization, client)
                drafts.extend(plat_drafts)

        # 4. Deduplicate Drafts
        deduped: List[OpportunityDraft] = []
        seen_keys = set()
        for d in drafts:
            key = (d.category.value, d.official_url.rstrip("/").lower())
            if key not in seen_keys:
                seen_keys.add(key)
                deduped.append(d)

        # If zero opportunities found on web, generate a default UNKNOWN responsible disclosure entry
        if not deduped:
            default_draft = OpportunityDraft(
                title=f"{target_domain} Unverified Reporting Channel",
                program_name=f"{target_domain} Standard Contact",
                official_url=base_url,
                program_operator="Direct",
                category=OpportunityCategory.RESPONSIBLE_DISCLOSURE,
                reward_type=OpportunityRewardType.UNKNOWN,
                reward_availability=False,
                recognition_availability=False,
                eligibility_requirements="No public VDP or security.txt file detected. Attempt contact via official web channels.",
                scope_description=f"Public domain {target_domain}",
                accepted_categories=["Standard Security and Technical Feedback"],
                disclosure_requirements="Coordinate privately prior to any disclosure.",
                submission_procedure=f"Review official website contact options at {base_url}",
                contact_channel=f"admin@{target_domain}",
                source_evidence={"status": "No public policy found; unverified entry."},
                confidence_score=0.4,
                is_verified=False,
            )
            deduped.append(default_draft)

        # 5. Persist Opportunities to Database & Link with Target / Finding
        created_or_updated: List[Opportunity] = []
        for draft in deduped:
            score = self.calculate_priority_score(draft)
            opp = Opportunity(
                target_id=target.id,
                finding_id=self.config.finding_id,
                title=draft.title,
                program_name=draft.program_name,
                official_url=draft.official_url,
                program_operator=draft.program_operator,
                category=draft.category.value,
                reward_type=draft.reward_type.value,
                status=OpportunityStatus.IDENTIFIED.value,
                score=score,
                reward_availability=draft.reward_availability,
                estimated_reward_min=draft.estimated_reward_min,
                estimated_reward_max=draft.estimated_reward_max,
                reward_conditions=draft.reward_conditions,
                recognition_availability=draft.recognition_availability,
                eligibility_requirements=draft.eligibility_requirements,
                scope_description=draft.scope_description,
                accepted_categories=json.dumps(draft.accepted_categories),
                disclosure_requirements=draft.disclosure_requirements,
                submission_procedure=draft.submission_procedure,
                contact_channel=draft.contact_channel,
                source_evidence=json.dumps(draft.source_evidence),
                last_verified_at=now_utc,
                is_verified=draft.is_verified,
                rationale=f"Discovered via {draft.program_operator} ({draft.category.value}) with reward tier: {draft.reward_type.value}",
            )
            self.db.add(opp)
            self.db.commit()
            self.db.refresh(opp)
            created_or_updated.append(opp)

            # Auto-populate target contact channel if discovered
            if draft.contact_channel and "@" in draft.contact_channel:
                clean_email = draft.contact_channel.replace("mailto:", "").strip()
                existing_c = self.db.query(ContactChannel).filter(
                    ContactChannel.target_id == target.id,
                    ContactChannel.destination == clean_email,
                ).first()
                if not existing_c:
                    cc = ContactChannel(
                        target_id=target.id,
                        contact_type=ContactType.EMAIL.value,
                        destination=clean_email,
                        is_primary=True,
                        notes=f"Discovered via Opportunity Intelligence ({draft.category.value})",
                    )
                    self.db.add(cc)
                    self.db.commit()

        # Activity log
        log = ActivityHistory(
            target_id=target.id,
            action=ActivityAction.CREATE.value,
            entity_type="Opportunity",
            entity_id=created_or_updated[0].id if created_or_updated else target.id,
            details=json.dumps({
                "opportunities_discovered": len(created_or_updated),
                "target_domain": target_domain,
            }),
        )
        self.db.add(log)
        self.db.commit()

        return {
            "success": True,
            "target_id": target.id,
            "finding_id": self.config.finding_id,
            "opportunities_count": len(created_or_updated),
            "opportunities": [
                {
                    "id": o.id,
                    "title": o.title,
                    "program_name": o.program_name,
                    "official_url": o.official_url,
                    "operator": o.program_operator,
                    "category": o.category,
                    "reward_type": o.reward_type,
                    "score": o.score,
                    "reward_availability": o.reward_availability,
                    "recognition_availability": o.recognition_availability,
                    "contact_channel": o.contact_channel,
                    "is_verified": o.is_verified,
                }
                for o in created_or_updated
            ],
        }

    @staticmethod
    def calculate_priority_score(draft: OpportunityDraft) -> float:
        """Calculates Opportunity priority score (0.0 to 100.0)."""
        score = 20.0  # Base score
        if draft.reward_type == OpportunityRewardType.MONETARY:
            score += 35.0
        elif draft.reward_type == OpportunityRewardType.RECOGNITION_ONLY:
            score += 25.0
        elif draft.reward_type == OpportunityRewardType.UNPAID_DISCLOSURE:
            score += 15.0

        if draft.recognition_availability:
            score += 10.0
        if draft.is_verified:
            score += 15.0
        if draft.contact_channel and "@" in draft.contact_channel:
            score += 10.0

        return min(round(score, 1), 100.0)

