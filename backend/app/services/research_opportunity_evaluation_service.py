"""
ProofHunt X — Phase 6: Research Opportunity Intelligence & Prioritization Service.

Evaluates public vulnerability research opportunities across 7 empirical dimensions:
1. Authorization Clarity (25%) — Safe harbor verification, official VDP policy, RFC 9116 compliance.
2. Scope Clarity (20%) — Explicitly enumerated in-scope assets and documented exclusions.
3. Testing Restrictions (15%) — Clear rules of engagement, rate limits, non-intrusive boundaries.
4. Research Suitability (15%) — Program maturity, direct reporting channel, established coordination SLA.
5. Technology Compatibility (10%) — Web / REST API / JSON stack matching workstation automation capabilities.
6. Time Requirements (10%) — Focused attack surface vs open-ended sprawling infrastructure.
7. Potential Research Value (5%) — Recognition, Hall of Fame, CVE credit, discretionary bounties (strictly capped).

STRICT RULE: Never prioritize a program solely because it advertises high rewards.
Prioritize authorization safety, clear legal boundaries, and empirical research feasibility.
"""
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models.governance import ProgramAuthorizationDossier
from app.models.opportunity import Opportunity
from app.models.target import Target

logger = logging.getLogger("proofhuntx.opportunity_evaluation")


class ResearchOpportunityEvaluationService:
    """Evaluates candidate programs and calculates explainable priority scores for independent researchers."""

    WEIGHTS = {
        "authorization_clarity": 0.25,
        "scope_clarity": 0.20,
        "testing_restrictions": 0.15,
        "research_suitability": 0.15,
        "technology_compatibility": 0.10,
        "time_requirements": 0.10,
        "potential_research_value": 0.05,
    }

    @classmethod
    def evaluate_program(
        cls,
        dossier: ProgramAuthorizationDossier,
        target: Optional[Target] = None,
    ) -> Dict[str, Any]:
        """
        Calculates a transparent 0.0 to 100.0 prioritization score for a program dossier.
        """
        # 1. Authorization Clarity (0-10) - 25% weight
        auth_score = 0.0
        auth_reasons = []
        if dossier.safe_harbor_verified:
            auth_score += 4.0
            auth_reasons.append("Safe harbor formally verified.")
        else:
            auth_reasons.append("Safe harbor not verified; caution required.")

        if dossier.policy_url and (dossier.policy_url.startswith("https://") or "security" in dossier.policy_url):
            auth_score += 3.0
            auth_reasons.append("Official security policy published.")
        
        if dossier.security_txt_url or dossier.security_txt_sha256:
            auth_score += 1.5
            auth_reasons.append("RFC 9116 security.txt present.")

        if dossier.authorization_status in ("ACTIVE_TESTING_PERMITTED", "SCOPE_CONFIRMED"):
            auth_score += 1.5
            auth_reasons.append(f"Authorization status: {dossier.authorization_status}.")
        elif dossier.authorization_status == "POLICY_VERIFIED":
            auth_score += 1.0
        else:
            auth_reasons.append(f"Restricted status: {dossier.authorization_status}.")

        auth_score = min(10.0, max(0.0, auth_score))

        # 2. Scope Clarity (0-10) - 20% weight
        scope_score = 0.0
        scope_reasons = []
        in_scope = (dossier.in_scope_assets or "").strip()
        out_scope = (dossier.out_of_scope_assets or "").strip()

        if in_scope:
            if len(in_scope) > 20:
                scope_score += 5.0
                scope_reasons.append("Enumerated in-scope targets documented.")
            else:
                scope_score += 2.5
                scope_reasons.append("Minimal in-scope asset definition.")
        else:
            scope_reasons.append("Missing in-scope asset specifications.")

        if out_scope:
            scope_score += 5.0
            scope_reasons.append("Explicit out-of-scope exclusions documented.")
        else:
            scope_score += 2.0
            scope_reasons.append("No explicit out-of-scope exclusions listed.")

        scope_score = min(10.0, max(0.0, scope_score))

        # 3. Testing Restrictions (0-10) - 15% weight
        test_score = 0.0
        test_reasons = []
        if dossier.rate_limit_spec and ("rate" in dossier.rate_limit_spec.lower() or "rps" in dossier.rate_limit_spec.lower() or "flood" in dossier.rate_limit_spec.lower()):
            test_score += 4.0
            test_reasons.append("Explicit rate limit and non-disruptive testing policy.")
        else:
            test_score += 2.0

        if dossier.permitted_testing_methods:
            test_score += 3.0
            test_reasons.append("Documented permitted testing methodologies.")

        if dossier.prohibited_activities:
            test_score += 3.0
            test_reasons.append("Clear prohibited activities guardrails prevent accidental violations.")

        test_score = min(10.0, max(0.0, test_score))

        # 4. Research Suitability (0-10) - 15% weight
        suit_score = 0.0
        suit_reasons = []
        p_type = (dossier.program_type or "").lower()
        if "bug bounty" in p_type or "vdp" in p_type or "responsible disclosure" in p_type:
            suit_score += 5.0
            suit_reasons.append(f"Maturity type: {dossier.program_type}.")
        else:
            suit_score += 2.5

        if dossier.reporting_channel and ("@" in dossier.reporting_channel or "http" in dossier.reporting_channel):
            suit_score += 5.0
            suit_reasons.append(f"Direct reporting channel: {dossier.reporting_channel}.")
        else:
            suit_score += 2.0

        suit_score = min(10.0, max(0.0, suit_score))

        # 5. Technology Compatibility (0-10) - 10% weight
        tech_score = 0.0
        tech_reasons = []
        domain_or_scope = (dossier.official_domain or "") + " " + (dossier.in_scope_assets or "")
        domain_lower = domain_or_scope.lower()

        # Web & REST API targets are optimal for ProofHunt X
        if any(term in domain_lower for term in [".com", ".org", ".in", ".me", ".io", "api", "web"]):
            tech_score += 8.0
            tech_reasons.append("Web application & REST API architecture compatible with local engines.")
        else:
            tech_score += 4.0

        if target and (target.cms or target.tags):
            tech_score += 2.0
            tech_reasons.append(f"Target technology identified: {target.cms or target.tags}.")
        else:
            tech_score += 1.0

        tech_score = min(10.0, max(0.0, tech_score))

        # 6. Time Requirements & Turnaround (0-10) - 10% weight
        time_score = 0.0
        time_reasons = []
        resp_exp = (dossier.response_expectations or "").lower()
        if "day" in resp_exp or "hour" in resp_exp or "week" in resp_exp:
            time_score += 7.0
            time_reasons.append(f"Documented response timeline: {dossier.response_expectations}.")
        else:
            time_score += 5.0
            time_reasons.append("Standard response expectations assume 7-14 day SLA.")

        if dossier.platform in ("HackerOne", "Bugcrowd", "Direct VDP"):
            time_score += 3.0
            time_reasons.append(f"Standardized intake via {dossier.platform}.")
        else:
            time_score += 2.0

        time_score = min(10.0, max(0.0, time_score))

        # 7. Potential Research Value (0-10) - 5% weight
        # Strictly capped: monetary rewards can NEVER push an unsafe program into recommended status
        val_score = 0.0
        val_reasons = []
        if dossier.reward_eligibility or (dossier.reward_range_summary and "bounty" in dossier.reward_range_summary.lower()):
            val_score += 5.0
            val_reasons.append("Discretionary or formal monetary bounty eligibility.")
        else:
            val_score += 3.0
            val_reasons.append("Public recognition / Hall of Fame opportunity.")

        if dossier.recognition_opportunities:
            val_score += 5.0
            val_reasons.append("Public Hall of Fame / CVE credit confirmed.")
        else:
            val_score += 3.0

        val_score = min(10.0, max(0.0, val_score))

        # Calculate weighted composite score (0-100)
        composite = (
            auth_score * cls.WEIGHTS["authorization_clarity"] +
            scope_score * cls.WEIGHTS["scope_clarity"] +
            test_score * cls.WEIGHTS["testing_restrictions"] +
            suit_score * cls.WEIGHTS["research_suitability"] +
            tech_score * cls.WEIGHTS["technology_compatibility"] +
            time_score * cls.WEIGHTS["time_requirements"] +
            val_score * cls.WEIGHTS["potential_research_value"]
        ) * 10.0

        composite = round(composite, 1)

        # Categorize into Priority Tiers
        if composite >= 80.0 and dossier.safe_harbor_verified:
            tier = "TIER_1_RECOMMENDED"
            tier_label = "Highly Recommended (Safe Harbor & Clear Scope)"
        elif composite >= 65.0:
            tier = "TIER_2_VIABLE"
            tier_label = "Viable Opportunity (Exercise Standard Caution)"
        elif composite >= 50.0:
            tier = "TIER_3_RESTRICTED"
            tier_label = "Restricted (Requires Additional Permissions)"
        else:
            tier = "TIER_4_INELIGIBLE"
            tier_label = "Ineligible or High Legal Risk"

        return {
            "dossier_id": dossier.id,
            "organization_name": dossier.organization_name,
            "official_domain": dossier.official_domain,
            "platform": dossier.platform,
            "policy_url": dossier.policy_url,
            "safe_harbor_verified": dossier.safe_harbor_verified,
            "authorization_status": dossier.authorization_status,
            "composite_score": composite,
            "priority_tier": tier,
            "priority_label": tier_label,
            "component_scores": {
                "authorization_clarity": round(auth_score, 1),
                "scope_clarity": round(scope_score, 1),
                "testing_restrictions": round(test_score, 1),
                "research_suitability": round(suit_score, 1),
                "technology_compatibility": round(tech_score, 1),
                "time_requirements": round(time_score, 1),
                "potential_research_value": round(val_score, 1),
            },
            "component_weights": cls.WEIGHTS,
            "evaluation_reasons": {
                "authorization": auth_reasons,
                "scope": scope_reasons,
                "testing": test_reasons,
                "suitability": suit_reasons,
                "technology": tech_reasons,
                "time": time_reasons,
                "value": val_reasons,
            },
            "last_verified_at": dossier.last_verified_at.isoformat() if dossier.last_verified_at else None,
            "source_reliability": "OFFICIAL_POLICY_DIRECT",
        }

    @classmethod
    def get_prioritized_programs(
        cls,
        db: Session,
        limit: int = 50,
        min_score: float = 0.0,
        verified_safe_harbor_only: bool = False,
    ) -> List[Dict[str, Any]]:
        """Retrieves and scores all candidate program dossiers, sorted descending by priority."""
        query = db.query(ProgramAuthorizationDossier)
        if verified_safe_harbor_only:
            query = query.filter(ProgramAuthorizationDossier.safe_harbor_verified == True)

        dossiers = query.all()
        evaluations = []

        for d in dossiers:
            target = db.query(Target).filter(Target.domain == d.official_domain).first()
            ev = cls.evaluate_program(d, target)
            if ev["composite_score"] >= min_score:
                evaluations.append(ev)

        # Sort descending by composite score
        evaluations.sort(key=lambda x: x["composite_score"], reverse=True)
        return evaluations[:limit]
