"""Module 04: Investigation Engine CRUD API Router."""
import json
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import (
    Investigation,
    AuditJob,
    Target,
    InvestigationStatus,
    AuditJobStatus,
    AuditType,
)
from app.schemas.investigation import (
    InvestigationCreate,
    InvestigationResponse,
    AuditJobCreate,
    AuditJobResponse,
    FunctionalAuditRunRequest,
    SecurityAuditRunRequest,
)
from app.schemas.common import ResponseEnvelope, PaginatedResponse
from app.exceptions import EntityNotFoundException
from app.utils.query_builder import apply_search, apply_sorting, paginate_query

router = APIRouter()


class InvestigationUpdate(BaseModel):
    name: Optional[str] = None
    status: Optional[InvestigationStatus] = None
    summary: Optional[str] = None
    error_message: Optional[str] = None


@router.get("/investigations", response_model=ResponseEnvelope[PaginatedResponse[InvestigationResponse]], summary="List Investigations")
def list_investigations(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    target_id: Optional[str] = Query(None, description="Filter by target UUID"),
    status: Optional[str] = Query(None, description="Filter by investigation status"),
    search: Optional[str] = Query(None, description="Search name or summary"),
    sort_by: Optional[str] = Query("created_at"),
    sort_order: Optional[str] = Query("desc"),
    db: Session = Depends(get_db),
):
    """Retrieve investigations across targets with pagination, filtering, search, and sorting."""
    query = db.query(Investigation)

    if target_id:
        query = query.filter(Investigation.target_id == target_id)
    if status:
        query = query.filter(Investigation.status == status.upper())

    query = apply_search(query, Investigation, search, ["name", "summary"])
    query = apply_sorting(query, Investigation, sort_by, sort_order)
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


@router.post("/investigations", response_model=ResponseEnvelope[InvestigationResponse], status_code=status.HTTP_201_CREATED, summary="Create Investigation")
def create_investigation(payload: InvestigationCreate, db: Session = Depends(get_db)):
    """Initialize and spawn an investigation with designated audit jobs."""
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise EntityNotFoundException("Target", payload.target_id)

    scope_urls_val = None
    if payload.scope_urls:
        scope_urls_val = json.dumps(payload.scope_urls) if isinstance(payload.scope_urls, list) else payload.scope_urls

    investigation = Investigation(
        target_id=target.id,
        name=payload.name,
        status=InvestigationStatus.QUEUED.value,
        scope_urls=scope_urls_val,
        summary=payload.summary,
    )
    db.add(investigation)
    db.flush()

    # Automatically provision audit jobs
    requested_types = payload.audit_types or [AuditType.SECURITY]
    for a_type in requested_types:
        job = AuditJob(
            investigation_id=investigation.id,
            audit_type=a_type.value if hasattr(a_type, "value") else str(a_type),
            status=AuditJobStatus.PENDING.value,
            progress_percent=0,
        )
        db.add(job)

    db.commit()
    db.refresh(investigation)

    return ResponseEnvelope(
        message="Investigation created successfully",
        data=investigation,
    )


@router.get("/investigations/{investigation_id}", response_model=ResponseEnvelope[InvestigationResponse], summary="Get Investigation")
def get_investigation(investigation_id: str, db: Session = Depends(get_db)):
    """Fetch details of an investigation including all associated audit jobs."""
    investigation = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not investigation:
        raise EntityNotFoundException("Investigation", investigation_id)
    return ResponseEnvelope(data=investigation)


@router.put("/investigations/{investigation_id}", response_model=ResponseEnvelope[InvestigationResponse], summary="Update Investigation")
def update_investigation(investigation_id: str, payload: InvestigationUpdate, db: Session = Depends(get_db)):
    """Update investigation status, summary, or error logs."""
    investigation = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not investigation:
        raise EntityNotFoundException("Investigation", investigation_id)

    update_dict = payload.model_dump(exclude_unset=True)
    if "status" in update_dict and hasattr(update_dict["status"], "value"):
        update_dict["status"] = update_dict["status"].value
        if update_dict["status"] == InvestigationStatus.RUNNING.value and not investigation.started_at:
            investigation.started_at = datetime.now(timezone.utc)
        elif update_dict["status"] in [InvestigationStatus.COMPLETED.value, InvestigationStatus.FAILED.value]:
            investigation.completed_at = datetime.now(timezone.utc)

    for field, value in update_dict.items():
        setattr(investigation, field, value)

    db.commit()
    db.refresh(investigation)

    return ResponseEnvelope(
        message="Investigation updated successfully",
        data=investigation,
    )


@router.delete("/investigations/{investigation_id}", response_model=ResponseEnvelope[dict], summary="Delete Investigation")
def delete_investigation(investigation_id: str, db: Session = Depends(get_db)):
    """Delete an investigation and cascade all audit jobs."""
    investigation = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not investigation:
        raise EntityNotFoundException("Investigation", investigation_id)

    db.delete(investigation)
    db.commit()
    return ResponseEnvelope(message="Investigation deleted successfully", data={"id": investigation_id})


@router.post("/investigations/{investigation_id}/run-functional", response_model=ResponseEnvelope[dict], summary="Execute Functional Audit")
async def run_investigation_functional_audit(
    investigation_id: str,
    payload: Optional[FunctionalAuditRunRequest] = None,
    db: Session = Depends(get_db),
):
    """Execute the complete Website Functional Audit Engine against the target."""
    from app.automation.functional_audit import FunctionalAuditEngine, FunctionalAuditConfig

    investigation = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not investigation:
        raise EntityNotFoundException("Investigation", investigation_id)

    target = db.query(Target).filter(Target.id == investigation.target_id).first()
    if not target:
        raise EntityNotFoundException("Target", investigation.target_id)

    target_url = target.url or f"https://{target.domain}/"

    # Find or provision functional audit job
    job = (
        db.query(AuditJob)
        .filter(
            AuditJob.investigation_id == investigation.id,
            AuditJob.audit_type == AuditType.FUNCTIONAL.value,
        )
        .first()
    )
    if not job:
        job = AuditJob(
            investigation_id=investigation.id,
            audit_type=AuditType.FUNCTIONAL.value,
            status=AuditJobStatus.PENDING.value,
            progress_percent=0,
        )
        db.add(job)
        db.commit()
        db.refresh(job)

    opts = payload or FunctionalAuditRunRequest()
    config = FunctionalAuditConfig(
        target_url=target_url,
        target_id=target.id,
        investigation_id=investigation.id,
        audit_job_id=job.id,
        max_depth=opts.max_depth,
        max_pages=opts.max_pages,
        rate_limit_delay=opts.rate_limit_delay,
        check_playwright=opts.check_playwright,
        check_responsive=opts.check_responsive,
        allow_private_ips=opts.allow_private_ips,
    )

    engine = FunctionalAuditEngine(db, config)
    results = await engine.execute()

    return ResponseEnvelope(
        message=f"Functional audit completed: {results['findings_count']} issues identified across {results['pages_crawled']} crawled pages.",
        data=results,
    )


@router.post("/investigations/{investigation_id}/run-security", response_model=ResponseEnvelope[dict], summary="Execute Security Audit")
async def run_investigation_security_audit(
    investigation_id: str,
    payload: Optional[SecurityAuditRunRequest] = None,
    db: Session = Depends(get_db),
):
    """Execute the Security Audit Engine against the target scope."""
    from app.automation.security_audit import SecurityAuditEngine, SecurityAuditConfig

    investigation = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not investigation:
        raise EntityNotFoundException("Investigation", investigation_id)

    target = db.query(Target).filter(Target.id == investigation.target_id).first()
    if not target:
        raise EntityNotFoundException("Target", investigation.target_id)

    target_url = target.url or f"https://{target.domain}/"

    # Find or provision security audit job
    job = (
        db.query(AuditJob)
        .filter(
            AuditJob.investigation_id == investigation.id,
            AuditJob.audit_type == AuditType.SECURITY.value,
        )
        .first()
    )
    if not job:
        job = AuditJob(
            investigation_id=investigation.id,
            audit_type=AuditType.SECURITY.value,
            status=AuditJobStatus.PENDING.value,
            progress_percent=0,
        )
        db.add(job)
        db.commit()
        db.refresh(job)

    opts = payload or SecurityAuditRunRequest()
    if opts.is_authorized or opts.allow_active:
        from app.services.authorization_governance_service import (
            AuthorizationGovernanceService,
            AuthorizationScopeViolation,
        )
        try:
            AuthorizationGovernanceService.enforce_external_active_engagement_gate(
                target=target,
                requested_action="ACTIVE_SCAN",
                target_path="/",
            )
        except AuthorizationScopeViolation as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))

    config = SecurityAuditConfig(
        target_url=target_url,
        target_id=target.id,
        investigation_id=investigation.id,
        audit_job_id=job.id,
        is_authorized=opts.is_authorized,
        allow_active_scanning=opts.allow_active,
        check_headers=opts.check_headers,
        check_tls=opts.check_tls,
        check_cookies=opts.check_cookies,
        check_mixed_content=opts.check_mixed_content,
        check_outdated_components=opts.check_outdated_components,
        check_source_maps=opts.check_source_maps,
        check_sensitive_files=opts.check_sensitive_files,
        check_secrets=opts.check_secrets,
        check_dependencies=opts.check_dependencies,
        check_insecure_config=opts.check_insecure_config,
        use_playwright=opts.use_playwright,
        allow_private_ips=opts.allow_private_ips,
    )

    engine = SecurityAuditEngine(db, config)
    results = await engine.execute()

    return ResponseEnvelope(
        message=f"Security audit completed: {results['findings_count']} issues identified (Auth Level: {results.get('authorization_level')}).",
        data=results,
    )


