"""Batch Auditing and Multi-Website Orchestration API Router."""
import json
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import BatchAuditJob, BatchAuditItem, Target
from app.schemas.common import ResponseEnvelope, PaginatedResponse
from app.schemas.batch_audit import (
    BatchAuditCreate,
    BatchAuditJobResponse,
    BatchAuditItemResponse,
    BatchAuditPreviewRequest,
    BatchAuditPreviewResponse,
)
from app.services.batch_audit_service import BatchAuditService

router = APIRouter(prefix="/batch-audits", tags=["Batch Auditing"])


@router.post("", response_model=ResponseEnvelope[BatchAuditJobResponse], status_code=status.HTTP_201_CREATED, summary="Create and Start Batch Audit Job")
async def create_batch_audit(payload: BatchAuditCreate, db: Session = Depends(get_db)):
    """Creates a persistent multi-website batch audit job and launches concurrent worker execution."""
    try:
        job = BatchAuditService.create_batch_job(
            db=db,
            name=payload.name,
            target_ids=payload.target_ids,
            engine_types=payload.engine_types,
            concurrency=payload.concurrency,
            rate_limit_delay_seconds=payload.rate_limit_delay_seconds,
            allow_private_ips=payload.allow_private_ips,
        )
        return ResponseEnvelope(
            message=f"Batch audit job '{job.name}' enqueued successfully for {job.total_targets} targets.",
            data=BatchAuditJobResponse.model_validate(job),
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get("", response_model=ResponseEnvelope[PaginatedResponse[BatchAuditJobResponse]], summary="List Batch Audit Jobs")
def list_batch_audits(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Retrieve paginated list of batch audit jobs."""
    total = db.query(BatchAuditJob).count()
    jobs = (
        db.query(BatchAuditJob)
        .order_by(BatchAuditJob.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    data = [BatchAuditJobResponse.model_validate(j) for j in jobs]
    pages = max(1, (total + page_size - 1) // page_size)
    return ResponseEnvelope(
        data=PaginatedResponse(items=data, total=total, page=page, page_size=page_size, pages=pages)
    )


@router.get("/{job_id}", response_model=ResponseEnvelope[BatchAuditJobResponse], summary="Get Batch Audit Job Details")
def get_batch_audit(job_id: str, db: Session = Depends(get_db)):
    """Retrieve details, live progress, and items of a specific batch audit job."""
    job = db.query(BatchAuditJob).filter(BatchAuditJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Batch audit job not found")

    items_res = []
    for item in job.items:
        target = db.query(Target).filter(Target.id == item.target_id).first()
        meta = json.loads(target.metadata_json or "{}") if target else {}
        item_data = BatchAuditItemResponse(
            id=item.id,
            batch_job_id=item.batch_job_id,
            target_id=item.target_id,
            status=item.status,
            current_engine=item.current_engine,
            engines_completed=item.engines_completed,
            findings_count=item.findings_count,
            execution_time_seconds=item.execution_time_seconds,
            error_message=item.error_message,
            started_at=item.started_at,
            completed_at=item.completed_at,
            created_at=item.created_at,
            target_name=target.name if target else None,
            target_domain=target.domain if target else None,
            target_url=target.url if target else None,
            target_category=target.category if target else None,
            target_city=meta.get("city"),
        )
        items_res.append(item_data)

    res = BatchAuditJobResponse.model_validate(job)
    res.items = items_res
    return ResponseEnvelope(data=res)


@router.post("/{job_id}/pause", response_model=ResponseEnvelope[BatchAuditJobResponse], summary="Pause Batch Audit Job")
def pause_batch_audit(job_id: str, db: Session = Depends(get_db)):
    """Pauses an active batch audit run."""
    try:
        job = BatchAuditService.pause_batch_job(db, job_id)
        return ResponseEnvelope(message="Batch audit paused.", data=BatchAuditJobResponse.model_validate(job))
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.post("/{job_id}/resume", response_model=ResponseEnvelope[BatchAuditJobResponse], summary="Resume Batch Audit Job")
async def resume_batch_audit(job_id: str, db: Session = Depends(get_db)):
    """Resumes a paused batch audit run."""
    try:
        job = BatchAuditService.resume_batch_job(db, job_id)
        return ResponseEnvelope(message="Batch audit resumed.", data=BatchAuditJobResponse.model_validate(job))
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.post("/{job_id}/cancel", response_model=ResponseEnvelope[BatchAuditJobResponse], summary="Cancel Batch Audit Job")
def cancel_batch_audit(job_id: str, db: Session = Depends(get_db)):
    """Cancels a batch audit run."""
    try:
        job = BatchAuditService.cancel_batch_job(db, job_id)
        return ResponseEnvelope(message="Batch audit cancelled.", data=BatchAuditJobResponse.model_validate(job))
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.post("/preview", response_model=ResponseEnvelope[BatchAuditPreviewResponse], summary="Preview Batch Audit Selection")
def preview_batch_audit(payload: BatchAuditPreviewRequest, db: Session = Depends(get_db)):
    """Evaluates targets and checks authorization flags before launching batch audit."""
    preview_data = BatchAuditService.preview_batch(db, payload.target_ids, payload.engine_types)
    return ResponseEnvelope(data=BatchAuditPreviewResponse(**preview_data))

