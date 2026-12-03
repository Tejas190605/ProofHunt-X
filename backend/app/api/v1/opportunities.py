"""Module 13: Opportunity Intelligence CRUD API Router."""
import json
from typing import Optional, List, Union
from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Opportunity, Target, OpportunityStatus, AuditType
from app.schemas.opportunity import (
    OpportunityCreate,
    OpportunityResponse,
    OpportunityResearchRequest,
)
from app.schemas.common import ResponseEnvelope, PaginatedResponse
from app.exceptions import EntityNotFoundException
from app.utils.query_builder import apply_search, apply_sorting, paginate_query
from app.services.opportunity_scoring_service import OpportunityScoringService
from app.services.opportunity_intelligence_service import OpportunityIntelligenceService
from app.services.research_opportunity_evaluation_service import ResearchOpportunityEvaluationService

router = APIRouter()


class OpportunityUpdate(BaseModel):
    title: Optional[str] = None
    status: Optional[OpportunityStatus] = None
    score: Optional[float] = Field(None, ge=0.0, le=100.0)
    estimated_reward_min: Optional[float] = None
    estimated_reward_max: Optional[float] = None
    rationale: Optional[str] = None
    recommended_audits: Optional[Union[List[AuditType], List[str], str]] = None


@router.get("/opportunities/prioritized", response_model=ResponseEnvelope[List[dict]], summary="Get Prioritized Research Programs")
def get_prioritized_research_programs(
    limit: int = Query(default=50, ge=1, le=100),
    min_score: float = Query(default=0.0, ge=0.0, le=100.0),
    verified_safe_harbor_only: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    """
    Evaluates and ranks candidate programs across the 7 empirical research dimensions:
    Authorization Clarity (25%), Scope Clarity (20%), Testing Restrictions (15%),
    Research Suitability (15%), Technology Compatibility (10%), Time Requirements (10%),
    and Potential Research Value (5%).
    """
    results = ResearchOpportunityEvaluationService.get_prioritized_programs(
        db=db,
        limit=limit,
        min_score=min_score,
        verified_safe_harbor_only=verified_safe_harbor_only,
    )
    return ResponseEnvelope(data=results)


@router.get("/opportunities", response_model=ResponseEnvelope[PaginatedResponse[OpportunityResponse]], summary="List Opportunities")
def list_opportunities(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    target_id: Optional[str] = Query(None, description="Filter by target UUID"),
    finding_id: Optional[str] = Query(None, description="Filter by finding UUID"),
    category: Optional[str] = Query(None, description="Filter by opportunity category"),
    reward_type: Optional[str] = Query(None, description="Filter by reward type (MONETARY, RECOGNITION_ONLY, UNPAID_DISCLOSURE)"),
    status: Optional[str] = Query(None, description="Filter by opportunity status"),
    search: Optional[str] = Query(None, description="Search title, program name, or rationale"),
    sort_by: Optional[str] = Query("score"),
    sort_order: Optional[str] = Query("desc"),
    db: Session = Depends(get_db),
):
    """List opportunities sorted by priority score with search and pagination."""
    query = db.query(Opportunity)

    if target_id:
        query = query.filter(Opportunity.target_id == target_id)
    if finding_id:
        query = query.filter(Opportunity.finding_id == finding_id)
    if category:
        query = query.filter(Opportunity.category == category.upper())
    if reward_type:
        query = query.filter(Opportunity.reward_type == reward_type.upper())
    if status:
        query = query.filter(Opportunity.status == status.upper())

    query = apply_search(query, Opportunity, search, ["title", "program_name", "rationale", "official_url"])
    query = apply_sorting(query, Opportunity, sort_by, sort_order)
    items, total, pages = paginate_query(query, page, page_size)

    return ResponseEnvelope(
        data=PaginatedResponse(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            pages=pages,
        )
    )


@router.post("/opportunities/research", response_model=ResponseEnvelope[dict], summary="Run Opportunity Intelligence Research")
async def research_opportunities(payload: OpportunityResearchRequest, db: Session = Depends(get_db)):
    """
    Autonomously research public bug bounties, VDP policies, security.txt,
    Hall of Fame lists, and feedback channels for the given target (and optional finding).
    """
    from app.automation.opportunity_intelligence import OpportunityIntelligenceEngine, OpportunityResearchConfig

    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise EntityNotFoundException("Target", payload.target_id)

    target_url = target.url or f"https://{target.domain}/"
    config = OpportunityResearchConfig(
        target_id=target.id,
        target_url=target_url,
        finding_id=payload.finding_id,
        check_security_txt=payload.check_security_txt,
        check_website=payload.check_website,
        check_platforms=payload.check_platforms,
        check_github=payload.check_github,
    )

    engine = OpportunityIntelligenceEngine(db, config)
    results = await engine.execute()

    return ResponseEnvelope(
        message=f"Opportunity Intelligence research completed: {results.get('opportunities_count', 0)} channels discovered.",
        data=results,
    )



@router.post("/opportunities", response_model=ResponseEnvelope[OpportunityResponse], status_code=status.HTTP_201_CREATED, summary="Create Opportunity")
def create_opportunity(payload: OpportunityCreate, db: Session = Depends(get_db)):
    """Record an identified target opportunity with feasibility scores."""
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise EntityNotFoundException("Target", payload.target_id)

    opp_data = payload.model_dump()
    for k in ("recommended_audits", "accepted_categories", "permitted_vuln_categories", "excluded_vuln_categories"):
        if isinstance(opp_data.get(k), list):
            opp_data[k] = json.dumps([a.value if hasattr(a, "value") else str(a) for a in opp_data[k]])
    if hasattr(opp_data["status"], "value"):
        opp_data["status"] = opp_data["status"].value

    opp = Opportunity(**opp_data)
    db.add(opp)
    db.commit()
    db.refresh(opp)

    return ResponseEnvelope(message="Opportunity logged successfully", data=opp)


class EvaluateOpportunityRequest(BaseModel):
    authorization_clarity: float = 5.0
    scope_breadth: float = 5.0
    program_eligibility: float = 7.0
    published_reward_score: float = 3.0
    asset_complexity: float = 6.0
    research_difficulty: float = 5.0
    low_duplicate_risk: float = 5.0
    technology_familiarity: float = 7.0
    potential_impact: float = 7.0
    time_efficiency: float = 6.0
    safe_harbor_type: str = "NONE"
    published_min_bounty: float = 0.0
    published_max_bounty: float = 0.0
    is_expired: bool = False
    accepting_reports: bool = True


class CheckPolicyDriftRequest(BaseModel):
    opportunity_id: str
    current_policy_text: str


@router.get("/opportunities/summary", response_model=ResponseEnvelope[dict], summary="Get Opportunity Intelligence Summary")
def get_opportunity_summary(db: Session = Depends(get_db)):
    """Retrieve portfolio statistics and top research targets."""
    summary = OpportunityIntelligenceService.get_opportunity_summary(db)
    return ResponseEnvelope(data=summary)


@router.post("/opportunities/evaluate", response_model=ResponseEnvelope[dict], summary="Evaluate Opportunity Score")
def evaluate_opportunity_score(payload: EvaluateOpportunityRequest):
    """Calculates a transparent 10-dimension composite priority score."""
    eval_res = OpportunityScoringService.evaluate_opportunity(
        authorization_clarity=payload.authorization_clarity,
        scope_breadth=payload.scope_breadth,
        program_eligibility=payload.program_eligibility,
        published_reward_score=payload.published_reward_score,
        asset_complexity=payload.asset_complexity,
        research_difficulty=payload.research_difficulty,
        low_duplicate_risk=payload.low_duplicate_risk,
        technology_familiarity=payload.technology_familiarity,
        potential_impact=payload.potential_impact,
        time_efficiency=payload.time_efficiency,
        safe_harbor_type=payload.safe_harbor_type,
        published_min_bounty=payload.published_min_bounty,
        published_max_bounty=payload.published_max_bounty,
        is_expired=payload.is_expired,
        accepting_reports=payload.accepting_reports,
    )
    return ResponseEnvelope(data=eval_res)


@router.post("/opportunities/check-policy-drift", response_model=ResponseEnvelope[dict], summary="Check Opportunity Policy Drift")
def check_policy_drift(payload: CheckPolicyDriftRequest, db: Session = Depends(get_db)):
    """Compares live policy text against stored SHA-256 fingerprint."""
    try:
        res = OpportunityIntelligenceService.detect_policy_change(
            db=db,
            opportunity_id=payload.opportunity_id,
            current_policy_text=payload.current_policy_text,
        )
        return ResponseEnvelope(data=res)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/opportunities/{opportunity_id}", response_model=ResponseEnvelope[OpportunityResponse], summary="Get Opportunity")
def get_opportunity(opportunity_id: str, db: Session = Depends(get_db)):
    """Retrieve details of a specific research opportunity."""
    opp = db.query(Opportunity).filter(Opportunity.id == opportunity_id).first()
    if not opp:
        raise EntityNotFoundException("Opportunity", opportunity_id)
    return ResponseEnvelope(data=opp)


@router.put("/opportunities/{opportunity_id}", response_model=ResponseEnvelope[OpportunityResponse], summary="Update Opportunity")
def update_opportunity(opportunity_id: str, payload: OpportunityUpdate, db: Session = Depends(get_db)):
    """Update opportunity status, score, or reward estimates."""
    opp = db.query(Opportunity).filter(Opportunity.id == opportunity_id).first()
    if not opp:
        raise EntityNotFoundException("Opportunity", opportunity_id)

    update_dict = payload.model_dump(exclude_unset=True)
    if "recommended_audits" in update_dict and isinstance(update_dict["recommended_audits"], list):
        update_dict["recommended_audits"] = json.dumps([
            a.value if hasattr(a, "value") else str(a) for a in update_dict["recommended_audits"]
        ])
    if "status" in update_dict and hasattr(update_dict["status"], "value"):
        update_dict["status"] = update_dict["status"].value

    for field, value in update_dict.items():
        setattr(opp, field, value)

    db.commit()
    db.refresh(opp)

    return ResponseEnvelope(message="Opportunity updated successfully", data=opp)


@router.delete("/opportunities/{opportunity_id}", response_model=ResponseEnvelope[dict], summary="Delete Opportunity")
def delete_opportunity(opportunity_id: str, db: Session = Depends(get_db)):
    """Delete an opportunity entry."""
    opp = db.query(Opportunity).filter(Opportunity.id == opportunity_id).first()
    if not opp:
        raise EntityNotFoundException("Opportunity", opportunity_id)

    db.delete(opp)
    db.commit()
    return ResponseEnvelope(message="Opportunity deleted successfully", data={"id": opportunity_id})
