"""Phase AD Personal Research Workspace Router."""
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, Query, status, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.common import ResponseEnvelope
from app.models.research_workspace import ResearchProject, FindingHypothesis, ResearchChecklistItem, ResearchTimeLog
from app.services.research_workspace_service import ResearchWorkspaceService
from app.services.research_campaign_service import ResearchCampaignService, CampaignAuthorizationError, CampaignStateError
from app.services.research_productivity_service import ResearchProductivityService
from app.services.finding_lifecycle_analytics_service import FindingLifecycleAnalyticsService
from app.services.research_workspace_summary_service import ResearchWorkspaceSummaryService

router = APIRouter()


class CreateProjectRequest(BaseModel):
    target_id: str
    title: str = Field(..., min_length=3, max_length=255)
    description: Optional[str] = None
    priority: str = Field("MEDIUM", pattern="^(HIGH|MEDIUM|LOW)$")
    objective: Optional[str] = None
    tags: Optional[List[str]] = None
    initialize_checklist: bool = True


class UpdateProjectRequest(BaseModel):
    status: Optional[str] = Field(None, pattern="^(ACTIVE|PAUSED|COMPLETED|ARCHIVED)$")
    priority: Optional[str] = Field(None, pattern="^(HIGH|MEDIUM|LOW)$")
    notes: Optional[str] = None
    next_actions: Optional[str] = None


class CreateHypothesisRequest(BaseModel):
    title: str = Field(..., min_length=5, max_length=255)
    category: str = Field(..., min_length=2, max_length=100)
    initial_observation: str = Field(..., min_length=10)
    test_steps: Optional[str] = None
    confidence_score: float = Field(0.5, ge=0.0, le=1.0)
    notes: Optional[str] = None


class UpdateHypothesisRequest(BaseModel):
    status: str = Field(..., pattern="^(UNTESTED|TESTING|VALIDATED|REFUTED|DISCARDED)$")
    notes: Optional[str] = None


class PromoteHypothesisRequest(BaseModel):
    affected_url: str = Field(..., min_length=5)
    severity: str = Field("MEDIUM", pattern="^(CRITICAL|HIGH|MEDIUM|LOW|INFORMATIONAL)$")
    cwe_id: Optional[str] = None
    cwe_name: Optional[str] = None


class ToggleChecklistRequest(BaseModel):
    is_completed: bool
    notes: Optional[str] = None


class LogTimeRequest(BaseModel):
    task_description: str = Field(..., min_length=3, max_length=255)
    duration_minutes: int = Field(..., ge=1, le=1440)
    operator_name: str = "Lead Researcher"


class CreateCampaignRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    target_id: str
    dossier_id: Optional[str] = None
    objective: Optional[str] = None
    scope_summary: Optional[str] = None
    exclusions: Optional[str] = None
    priority: str = Field("MEDIUM", pattern="^(HIGH|MEDIUM|LOW)$")
    notes: Optional[str] = None


class TransitionCampaignRequest(BaseModel):
    target_status: str = Field(..., pattern="^(PLANNED|AUTHORIZATION_REVIEW|READY|ACTIVE|PAUSED|COMPLETED|ARCHIVED)$")
    operator_notes: Optional[str] = None


@router.post("/workspace/projects", response_model=ResponseEnvelope[Dict[str, Any]], status_code=status.HTTP_201_CREATED)
def create_research_project(payload: CreateProjectRequest, db: Session = Depends(get_db)):
    """Initializes a new personal research workspace project."""
    try:
        project = ResearchWorkspaceService.create_project(
            db=db,
            target_id=payload.target_id,
            title=payload.title,
            description=payload.description,
            priority=payload.priority,
            objective=payload.objective,
            tags=payload.tags,
            initialize_checklist=payload.initialize_checklist,
        )
        return ResponseEnvelope(
            data={
                "project_id": project.id,
                "title": project.title,
                "target_id": project.target_id,
                "status": project.status,
                "priority": project.priority,
                "checklist_items_count": len(project.checklist_items),
            }
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/workspace/projects", response_model=ResponseEnvelope[List[Dict[str, Any]]])
def list_research_projects(
    target_id: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """Lists research workspace projects with status and target filters."""
    query = db.query(ResearchProject)
    if target_id:
        query = query.filter(ResearchProject.target_id == target_id)
    if status:
        query = query.filter(ResearchProject.status == status.upper())

    projects = query.order_by(ResearchProject.created_at.desc()).all()
    res = [
        {
            "id": p.id,
            "title": p.title,
            "target_id": p.target_id,
            "target_domain": p.target.domain if p.target else None,
            "status": p.status,
            "priority": p.priority,
            "total_time_spent_minutes": p.total_time_spent_minutes,
            "hypotheses_count": len(p.hypotheses),
            "checklist_count": len(p.checklist_items),
            "created_at": p.created_at.isoformat() if p.created_at else None,
        }
        for p in projects
    ]
    return ResponseEnvelope(data=res)


@router.get("/workspace/projects/{project_id}", response_model=ResponseEnvelope[Dict[str, Any]])
def get_project_details(project_id: str, db: Session = Depends(get_db)):
    """Retrieves full research project dashboard, checklists, and hypotheses."""
    project = db.query(ResearchProject).filter(ResearchProject.id == project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    dashboard = ResearchWorkspaceService.get_project_dashboard(db, project_id)
    dashboard["hypotheses"] = [
        {
            "id": h.id,
            "title": h.title,
            "category": h.category,
            "status": h.verification_status,
            "confidence": h.confidence_score,
            "observation": h.initial_observation,
            "associated_finding_id": h.associated_finding_id,
        }
        for h in project.hypotheses
    ]
    dashboard["checklist"] = [
        {
            "id": c.id,
            "category": c.category,
            "item_text": c.item_text,
            "is_completed": c.is_completed,
            "order_index": c.order_index,
            "notes": c.notes,
        }
        for c in project.checklist_items
    ]
    dashboard["time_logs"] = [
        {
            "id": t.id,
            "task": t.task_description,
            "duration_minutes": t.duration_minutes,
            "logged_at": t.logged_at.isoformat() if t.logged_at else None,
        }
        for t in project.time_logs
    ]
    return ResponseEnvelope(data=dashboard)


@router.patch("/workspace/projects/{project_id}", response_model=ResponseEnvelope[Dict[str, Any]])
def update_project(project_id: str, payload: UpdateProjectRequest, db: Session = Depends(get_db)):
    """Updates research project status, priority, notes, and next actions."""
    try:
        project = ResearchWorkspaceService.update_project_status(
            db=db,
            project_id=project_id,
            status=payload.status or "ACTIVE",
            notes=payload.notes,
            next_actions=payload.next_actions,
        )
        return ResponseEnvelope(data={"project_id": project.id, "status": project.status})
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/workspace/projects/{project_id}/hypotheses", response_model=ResponseEnvelope[Dict[str, Any]], status_code=status.HTTP_201_CREATED)
def create_hypothesis(project_id: str, payload: CreateHypothesisRequest, db: Session = Depends(get_db)):
    """Adds a new vulnerability hypothesis to the project incubator."""
    try:
        hyp = ResearchWorkspaceService.create_hypothesis(
            db=db,
            project_id=project_id,
            title=payload.title,
            category=payload.category,
            initial_observation=payload.initial_observation,
            test_steps=payload.test_steps,
            confidence_score=payload.confidence_score,
            notes=payload.notes,
        )
        return ResponseEnvelope(data={"hypothesis_id": hyp.id, "title": hyp.title, "status": hyp.verification_status})
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.patch("/workspace/hypotheses/{hypothesis_id}", response_model=ResponseEnvelope[Dict[str, Any]])
def update_hypothesis(hypothesis_id: str, payload: UpdateHypothesisRequest, db: Session = Depends(get_db)):
    """Updates verification status on a hypothesis."""
    try:
        hyp = ResearchWorkspaceService.update_hypothesis_status(
            db=db,
            hypothesis_id=hypothesis_id,
            status=payload.status,
            notes=payload.notes,
        )
        return ResponseEnvelope(data={"hypothesis_id": hyp.id, "status": hyp.verification_status})
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/workspace/hypotheses/{hypothesis_id}/promote", response_model=ResponseEnvelope[Dict[str, Any]])
def promote_hypothesis(hypothesis_id: str, payload: PromoteHypothesisRequest, db: Session = Depends(get_db)):
    """Promotes a validated hypothesis into a confirmed finding."""
    try:
        finding = ResearchWorkspaceService.promote_hypothesis_to_finding(
            db=db,
            hypothesis_id=hypothesis_id,
            affected_url=payload.affected_url,
            severity=payload.severity,
            cwe_id=payload.cwe_id,
            cwe_name=payload.cwe_name,
        )
        return ResponseEnvelope(data={"finding_id": finding.id, "title": finding.title, "status": finding.status})
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.patch("/workspace/checklist/{item_id}", response_model=ResponseEnvelope[Dict[str, Any]])
def toggle_checklist_item(item_id: str, payload: ToggleChecklistRequest, db: Session = Depends(get_db)):
    """Toggles checklist completion state."""
    try:
        item = ResearchWorkspaceService.toggle_checklist_item(
            db=db,
            item_id=item_id,
            completed=payload.is_completed,
            notes=payload.notes,
        )
        return ResponseEnvelope(data={"item_id": item.id, "is_completed": item.is_completed})
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/workspace/projects/{project_id}/time-log", response_model=ResponseEnvelope[Dict[str, Any]], status_code=status.HTTP_201_CREATED)
def log_research_time(project_id: str, payload: LogTimeRequest, db: Session = Depends(get_db)):
    """Logs time spent on research activities."""
    try:
        log = ResearchWorkspaceService.log_time(
            db=db,
            project_id=project_id,
            task_description=payload.task_description,
            duration_minutes=payload.duration_minutes,
            operator_name=payload.operator_name,
        )
        return ResponseEnvelope(data={"time_log_id": log.id, "duration_minutes": log.duration_minutes})
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


# =========================================================================
# Phase 6: Research Campaigns, Productivity & Workspace Summary Endpoints
# =========================================================================

@router.get("/workspace/daily-summary", response_model=ResponseEnvelope[Dict[str, Any]], summary="Daily Researcher Cockpit Summary")
def get_daily_summary(db: Session = Depends(get_db)):
    """Returns the 6 central daily researcher questions, unified timeline, and recommended next action."""
    summary = ResearchWorkspaceSummaryService.get_daily_summary(db)
    return ResponseEnvelope(data=summary)


@router.get("/workspace/productivity", response_model=ResponseEnvelope[Dict[str, Any]], summary="Researcher Productivity Metrics")
def get_research_productivity(db: Session = Depends(get_db)):
    """Computes the 8 core researcher productivity metrics strictly from authentic operational records."""
    metrics = ResearchProductivityService.calculate_productivity_metrics(db)
    return ResponseEnvelope(data=metrics)


@router.get("/workspace/lifecycle-analytics", response_model=ResponseEnvelope[Dict[str, Any]], summary="Finding Lifecycle Analytics")
def get_finding_lifecycle_analytics(db: Session = Depends(get_db)):
    """Analyzes finding quality across the 13 lifecycle stages and 6 defect domains."""
    analytics = FindingLifecycleAnalyticsService.get_lifecycle_analytics(db)
    return ResponseEnvelope(data=analytics)


@router.post("/workspace/campaigns", response_model=ResponseEnvelope[Dict[str, Any]], status_code=status.HTTP_201_CREATED, summary="Create Research Campaign")
def create_research_campaign(payload: CreateCampaignRequest, db: Session = Depends(get_db)):
    """Initializes a new research campaign with authorization snapshot and scope boundaries."""
    try:
        campaign = ResearchCampaignService.create_campaign(
            db=db,
            title=payload.title,
            target_id=payload.target_id,
            dossier_id=payload.dossier_id,
            objective=payload.objective,
            scope_summary=payload.scope_summary,
            exclusions=payload.exclusions,
            priority=payload.priority,
            notes=payload.notes,
        )
        return ResponseEnvelope(data=ResearchCampaignService.get_campaign_summary(db, campaign.id))
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/workspace/campaigns/{campaign_id}/transition", response_model=ResponseEnvelope[Dict[str, Any]], summary="Advance Campaign Lifecycle")
def transition_campaign(campaign_id: str, payload: TransitionCampaignRequest, db: Session = Depends(get_db)):
    """Advances campaign lifecycle state through the formal 7-stage state machine."""
    try:
        campaign = ResearchCampaignService.advance_campaign_status(
            db=db,
            campaign_id=campaign_id,
            target_status=payload.target_status,
            operator_notes=payload.operator_notes,
        )
        return ResponseEnvelope(data=ResearchCampaignService.get_campaign_summary(db, campaign.id))
    except (CampaignAuthorizationError, CampaignStateError) as ce:
        raise HTTPException(status_code=403, detail=str(ce))
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/workspace/campaigns/{campaign_id}/revalidate", response_model=ResponseEnvelope[Dict[str, Any]], summary="Revalidate Campaign Authorization")
def revalidate_campaign(campaign_id: str, db: Session = Depends(get_db)):
    """Fails closed and revalidates safe harbor, authorization status, and policy expiration."""
    try:
        res = ResearchCampaignService.revalidate_authorization(db, campaign_id)
        return ResponseEnvelope(data=res)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/workspace/campaigns/{campaign_id}/summary", response_model=ResponseEnvelope[Dict[str, Any]], summary="Get Campaign Summary")
def get_campaign_summary(campaign_id: str, db: Session = Depends(get_db)):
    """Retrieves full campaign dossier, linked findings, reports, and time investment."""
    try:
        summary = ResearchCampaignService.get_campaign_summary(db, campaign_id)
        return ResponseEnvelope(data=summary)
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/workspace/campaigns/{campaign_id}/findings/{finding_id}", response_model=ResponseEnvelope[Dict[str, Any]], summary="Link Finding to Campaign")
def link_finding_to_campaign(campaign_id: str, finding_id: str, db: Session = Depends(get_db)):
    """Associates finding exclusively with this campaign for research isolation."""
    try:
        finding = ResearchCampaignService.link_finding(db, campaign_id, finding_id)
        return ResponseEnvelope(data={"finding_id": finding.id, "campaign_id": campaign_id, "status": "LINKED"})
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
