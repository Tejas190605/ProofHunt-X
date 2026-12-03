"""
ProofHunt X — Phase AD Workstream B: Intelligent Opportunity Scoring Engine.

Evaluates public vulnerability research opportunities across 10 empirical dimensions:
1. Authorization Clarity (0-10)
2. Scope Size & Breadth (0-10)
3. Program Eligibility & Access (0-10)
4. Published Reward Potential (0-10, purely from verified published min/max, zero fabricated amounts)
5. Asset Complexity (0-10)
6. Research Difficulty (0-10)
7. Duplicate-Report Risk (0-10)
8. Existing Technology Familiarity (0-10)
9. Potential Security Impact (0-10)
10. Time Required & Efficiency (0-10)

Calculates transparent composite score (0.0 to 100.0) with detailed component explanations.
Never uses fabricated bounty amounts or invented vulnerability probabilities.
"""
from typing import Dict, Any, Optional
import json


class OpportunityScoringService:
    """Calculates explainable, transparent opportunity priority scores for researchers."""

    @classmethod
    def evaluate_opportunity(
        cls,
        authorization_clarity: float = 5.0,  # 0-10 (safe harbor clear, unambiguous policy)
        scope_breadth: float = 5.0,          # 0-10 (wildcard domains, multiple eligible asset types)
        program_eligibility: float = 7.0,    # 0-10 (public vs private, accepting new researchers)
        published_reward_score: float = 3.0, # 0-10 (based purely on published reward tiers, 0 if VDP)
        asset_complexity: float = 6.0,       # 0-10 (modern SPA/API vs static site)
        research_difficulty: float = 5.0,    # 0-10 (moderate difficulty balance)
        low_duplicate_risk: float = 5.0,     # 0-10 (newer program or deep business logic scope)
        technology_familiarity: float = 7.0, # 0-10 (known tech stack e.g. React/Python/Node)
        potential_impact: float = 7.0,       # 0-10 (financial/PII/auth attack surface)
        time_efficiency: float = 6.0,        # 0-10 (time required vs research outcome)
        safe_harbor_type: str = "NONE",
        published_min_bounty: float = 0.0,
        published_max_bounty: float = 0.0,
        is_expired: bool = False,
        accepting_reports: bool = True,
    ) -> Dict[str, Any]:
        """
        Calculates composite opportunity priority score and returns detailed component breakdown.
        """
        # If program is expired or not accepting reports, score is zero
        if is_expired or not accepting_reports:
            return {
                "composite_score": 0.0,
                "tier": "INELIGIBLE",
                "explanation": "Program is expired or currently not accepting vulnerability reports.",
                "components": {},
            }

        # Safe harbor bonus adjustment
        if safe_harbor_type == "GOLD_STANDARD":
            authorization_clarity = min(10.0, authorization_clarity + 2.0)
        elif safe_harbor_type == "DISCLOSE_IO":
            authorization_clarity = min(10.0, authorization_clarity + 1.0)
        elif safe_harbor_type == "NONE":
            authorization_clarity = max(1.0, authorization_clarity - 3.0)

        # Published reward scoring (purely from published data, zero fabrication)
        if published_max_bounty > 0:
            if published_max_bounty >= 10000:
                published_reward_score = 10.0
            elif published_max_bounty >= 5000:
                published_reward_score = 8.5
            elif published_max_bounty >= 2000:
                published_reward_score = 7.0
            elif published_max_bounty >= 500:
                published_reward_score = 5.5
            else:
                published_reward_score = 4.0
        else:
            # Unpaid VDP or Hall of Fame only
            published_reward_score = 2.0

        # Clamp all inputs to 0.0 - 10.0
        components = {
            "authorization_clarity": min(10.0, max(0.0, round(authorization_clarity, 1))),
            "scope_breadth": min(10.0, max(0.0, round(scope_breadth, 1))),
            "program_eligibility": min(10.0, max(0.0, round(program_eligibility, 1))),
            "published_reward_potential": min(10.0, max(0.0, round(published_reward_score, 1))),
            "asset_complexity": min(10.0, max(0.0, round(asset_complexity, 1))),
            "research_difficulty": min(10.0, max(0.0, round(research_difficulty, 1))),
            "duplicate_safety": min(10.0, max(0.0, round(low_duplicate_risk, 1))),
            "technology_familiarity": min(10.0, max(0.0, round(technology_familiarity, 1))),
            "potential_impact": min(10.0, max(0.0, round(potential_impact, 1))),
            "time_efficiency": min(10.0, max(0.0, round(time_efficiency, 1))),
        }

        # Weighted calculation (weights sum to 1.0)
        weights = {
            "authorization_clarity": 0.15,
            "scope_breadth": 0.12,
            "program_eligibility": 0.10,
            "published_reward_potential": 0.13,
            "asset_complexity": 0.08,
            "research_difficulty": 0.07,
            "duplicate_safety": 0.10,
            "technology_familiarity": 0.10,
            "potential_impact": 0.08,
            "time_efficiency": 0.07,
        }

        raw_score = sum(components[k] * weights[k] * 10.0 for k in components)
        composite_score = round(min(100.0, max(0.0, raw_score)), 1)

        # Classification tier
        if composite_score >= 80.0:
            tier = "PRIORITY_TARGET"
        elif composite_score >= 65.0:
            tier = "VIABLE_TARGET"
        elif composite_score >= 45.0:
            tier = "SECONDARY_TARGET"
        else:
            tier = "LOW_OPPORTUNITY"

        explanation = (
            f"Opportunity scored {composite_score}/100 ({tier}). "
            f"Authorization Clarity: {components['authorization_clarity']}/10, "
            f"Scope Breadth: {components['scope_breadth']}/10, "
            f"Published Reward Potential: {components['published_reward_potential']}/10 "
            f"(Min: ${published_min_bounty:,.2f}, Max: ${published_max_bounty:,.2f}). "
            f"Duplicate Safety: {components['duplicate_safety']}/10."
        )

        return {
            "composite_score": composite_score,
            "tier": tier,
            "explanation": explanation,
            "components": components,
            "weights": weights,
        }
