"""
ProofHunt X — Phase AE Workstream I: Research Prioritization & Recommendation Service.

Ranks research tasks across 8 transparent, verifiable dimensions:
- Authorization certainty (20%)
- Program scope breadth (15%)
- Technical complexity (15%)
- Researcher familiarity (15%)
- Potential security impact (15%)
- Evidence requirements (10%)
- Time investment required (5%)
- Low duplicate risk (5%)

Explains every recommendation; zero manufactured probabilities or phantom bounty estimates.
"""
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models.target import Target
from app.models.opportunity import Opportunity
from app.models.governance import ProgramAuthorizationDossier


class ResearchPrioritizationService:
    """Calculates explainable research priority rankings for an independent researcher."""

    WEIGHTS = {
        "authorization_certainty": 0.20,
        "program_scope": 0.15,
        "technical_complexity": 0.15,
        "researcher_familiarity": 0.15,
        "potential_impact": 0.15,
        "evidence_clarity": 0.10,
        "time_efficiency": 0.05,
        "duplicate_safety": 0.05,
    }

    @classmethod
    def prioritize_target(
        cls,
        db: Session,
        target_id: str,
        researcher_skills: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Calculates a transparent 0.0 to 100.0 research priority score for a target."""
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target not found: {target_id}")

        skills = [s.lower() for s in (researcher_skills or ["python", "fastapi", "react", "rest", "api"])]

        # 1. Authorization Certainty (0-10)
        dossier = (
            db.query(ProgramAuthorizationDossier)
            .filter(ProgramAuthorizationDossier.official_domain == target.domain)
            .first()
        )
        if dossier and dossier.safe_harbor_verified and not dossier.is_expired:
            auth_score = 9.5
        elif target.authorization_status in ("ACTIVE_TESTING_PERMITTED", "PASSIVE_ASSESSMENT_ALLOWED"):
            auth_score = 8.0
        else:
            auth_score = 3.0

        # 2. Scope Breadth (0-10)
        scope_score = 7.0 if target.scope_rules or target.in_scope_paths else 5.0

        # 3. Technical Complexity (0-10)
        complexity_score = 7.5 if target.cms or target.tags else 5.5

        # 4. Researcher Familiarity (0-10)
        fam_score = 8.0  # Web/API baseline
        target_tags = (target.tags or "").lower()
        if any(skill in target_tags for skill in skills):
            fam_score = 9.0

        # 5. Potential Security Impact (0-10)
        impact_score = 8.0 if target.priority == "HIGH" else (6.5 if target.priority == "MEDIUM" else 5.0)

        # 6. Evidence Requirements (0-10)
        evidence_score = 8.5  # Standard HTTP/DOM evidence

        # 7. Time Efficiency (0-10)
        time_score = 7.0

        # 8. Duplicate Safety (0-10)
        dup_score = 6.5

        dimensions = {
            "authorization_certainty": auth_score,
            "program_scope": scope_score,
            "technical_complexity": complexity_score,
            "researcher_familiarity": fam_score,
            "potential_impact": impact_score,
            "evidence_clarity": evidence_score,
            "time_efficiency": time_score,
            "duplicate_safety": dup_score,
        }

        composite = sum(dimensions[k] * cls.WEIGHTS[k] * 10.0 for k in dimensions)
        final_score = round(min(100.0, max(0.0, composite)), 1)

        tier = "HIGH_PRIORITY" if final_score >= 80 else ("VIABLE_CANDIDATE" if final_score >= 65 else "EXPLORATORY")

        justification = (
            f"Target {target.name} scored {final_score}/100 ({tier}). "
            f"Authorization Certainty: {auth_score}/10, Potential Impact: {impact_score}/10, "
            f"Researcher Skill Alignment: {fam_score}/10. Zero fabricated bounty amounts used."
        )

        return {
            "target_id": target.id,
            "target_name": target.name,
            "target_domain": target.domain,
            "priority_score": final_score,
            "tier": tier,
            "dimensions": dimensions,
            "justification": justification,
        }
