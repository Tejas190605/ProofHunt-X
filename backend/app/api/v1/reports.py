"""Module 15: Professional Report Generator API Router."""
import os
import json
from typing import Optional, List, Union
from fastapi import APIRouter, Depends, Query, status, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Report, Target, Finding, ReportStatus, ReportFormat, ReportTemplate, ActivityHistory, ActivityAction
from app.schemas.report import ReportCreate, ReportResponse, ReportGenerateRequest, ReportTemplateInfo
from app.schemas.common import ResponseEnvelope, PaginatedResponse
from app.services.assessment_category_service import DomainSeparationError
from app.services.report_generator import ReportGeneratorService
from app.exceptions import EntityNotFoundException
from app.utils.query_builder import apply_search, apply_sorting, paginate_query

router = APIRouter()


class ReportUpdate(BaseModel):
    title: Optional[str] = None
    status: Optional[ReportStatus] = None
    format: Optional[ReportFormat] = None
    template_type: Optional[ReportTemplate] = None
    executive_summary: Optional[str] = None
    content: Optional[str] = None
    included_finding_ids: Optional[Union[List[str], str]] = None


@router.get("/reports/templates", response_model=ResponseEnvelope[List[ReportTemplateInfo]], summary="Get Report Templates")
def list_report_templates():
    """Retrieve catalog of customizable report templates."""
    templates = ReportGeneratorService.get_template_catalog()
    return ResponseEnvelope(data=templates)


@router.get("/reports", response_model=ResponseEnvelope[PaginatedResponse[ReportResponse]], summary="List Reports")
def list_reports(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    target_id: Optional[str] = Query(None, description="Filter by target UUID"),
    status: Optional[str] = Query(None, description="Filter by report status"),
    template_type: Optional[str] = Query(None, description="Filter by template"),
    search: Optional[str] = Query(None, description="Search title or summary"),
    sort_by: Optional[str] = Query("created_at"),
    sort_order: Optional[str] = Query("desc"),
    db: Session = Depends(get_db),
):
    """Retrieve generated vulnerability reports with search, sorting, and pagination."""
    query = db.query(Report)

    if target_id:
        query = query.filter(Report.target_id == target_id)
    if status:
        query = query.filter(Report.status == status.upper())
    if template_type:
        query = query.filter(Report.template_type == template_type.upper())

    query = apply_search(query, Report, search, ["title", "executive_summary"])
    query = apply_sorting(query, Report, sort_by, sort_order)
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


@router.post("/reports/generate", response_model=ResponseEnvelope[ReportResponse], status_code=status.HTTP_201_CREATED, summary="Compile Professional Report Dossier")
def generate_report(payload: ReportGenerateRequest, db: Session = Depends(get_db)):
    """
    Compiles a comprehensive disclosure report dossier in PDF, HTML, or Markdown.
    Supports individual findings or batching all validated findings on a target.
    """
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise EntityNotFoundException("Target", payload.target_id)

    # Resolve findings
    if payload.finding_ids:
        findings = db.query(Finding).filter(Finding.id.in_(payload.finding_ids)).all()
    else:
        # Default to all findings under the target
        findings = db.query(Finding).filter(Finding.target_id == target.id).all()

    try:
        report = ReportGeneratorService.compile_report(
            db=db,
            target=target,
            findings=findings,
            template_type=payload.template_type,
            output_format=payload.format,
            custom_title=payload.title,
            executive_summary=payload.executive_summary,
            disclosure_notes=payload.disclosure_notes,
            embed_screenshots=payload.embed_screenshots,
            researcher_name=payload.researcher_name or "ProofHunt X Security Research",
            report_category=payload.report_category,
            includes_commercial_proposal=payload.includes_commercial_proposal,
        )
    except DomainSeparationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    # Activity log
    log = ActivityHistory(
        target_id=target.id,
        action=ActivityAction.REPORT_EXPORT.value,
        entity_type="Report",
        entity_id=report.id,
        details=json.dumps({
            "title": report.title,
            "format": report.format,
            "template": report.template_type,
            "findings_count": len(findings),
        }),
    )
    db.add(log)
    db.commit()

    return ResponseEnvelope(message="Report dossier compiled successfully", data=report)


@router.post("/reports/batch/{batch_job_id}/generate", response_model=ResponseEnvelope[ReportResponse], summary="Generate Consolidated Batch Audit Report")
def generate_batch_report(
    batch_job_id: str,
    output_format: ReportFormat = Query(ReportFormat.PDF),
    researcher_name: str = Query("ProofHunt X Research Lead"),
    db: Session = Depends(get_db),
):
    """Compiles a consolidated multi-website batch audit report across all targets in the batch."""
    try:
        report = ReportGeneratorService.generate_batch_report(
            db=db,
            batch_job_id=batch_job_id,
            output_format=output_format,
            researcher_name=researcher_name,
        )
        return ResponseEnvelope(message="Consolidated batch report compiled successfully", data=report)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.get("/reports/{report_id}/download", summary="Download Report Dossier")
def download_report(report_id: str, db: Session = Depends(get_db)):
    """Download the generated PDF, HTML, or Markdown report file."""
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise EntityNotFoundException("Report", report_id)

    if not report.file_path or not os.path.exists(report.file_path):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report file not found on disk")

    media_type_map = {
        ReportFormat.PDF.value: "application/pdf",
        ReportFormat.HTML.value: "text/html",
        ReportFormat.MARKDOWN.value: "text/markdown",
        ReportFormat.JSON.value: "application/json",
    }
    media_type = media_type_map.get(report.format, "application/octet-stream")
    ext = report.format.lower()
    if ext == "markdown":
        ext = "md"

    safe_title = "".join(c if c.isalnum() or c in "._-" else "_" for c in report.title)
    filename = f"{safe_title}.{ext}"

    return FileResponse(
        path=report.file_path,
        media_type=media_type,
        filename=filename,
    )


@router.post("/reports", response_model=ResponseEnvelope[ReportResponse], status_code=status.HTTP_201_CREATED, summary="Create Manual Report")
def create_report(payload: ReportCreate, db: Session = Depends(get_db)):
    """Manually create report record."""
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise EntityNotFoundException("Target", payload.target_id)

    rep_data = payload.model_dump()
    if isinstance(rep_data.get("included_finding_ids"), list):
        rep_data["included_finding_ids"] = json.dumps(rep_data["included_finding_ids"])
    if hasattr(rep_data["format"], "value"):
        rep_data["format"] = rep_data["format"].value
    if hasattr(rep_data["template_type"], "value"):
        rep_data["template_type"] = rep_data["template_type"].value

    if not rep_data.get("content"):
        rep_data["content"] = f"# Security Assessment Report: {target.name}\n\nTarget Domain: {target.domain}\n"
    if not rep_data.get("executive_summary"):
        rep_data["executive_summary"] = f"Ethical assessment overview for {target.domain}."

    report = Report(**rep_data, status=ReportStatus.GENERATED.value)
    db.add(report)
    db.commit()
    db.refresh(report)

    return ResponseEnvelope(message="Report created successfully", data=report)


@router.get("/reports/{report_id}", response_model=ResponseEnvelope[ReportResponse], summary="Get Report")
def get_report(report_id: str, db: Session = Depends(get_db)):
    """Retrieve a specific report dossier."""
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise EntityNotFoundException("Report", report_id)
    return ResponseEnvelope(data=report)


@router.put("/reports/{report_id}", response_model=ResponseEnvelope[ReportResponse], summary="Update Report")
def update_report(report_id: str, payload: ReportUpdate, db: Session = Depends(get_db)):
    """Update report title, content, or final status."""
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise EntityNotFoundException("Report", report_id)

    update_dict = payload.model_dump(exclude_unset=True)
    if "included_finding_ids" in update_dict and isinstance(update_dict["included_finding_ids"], list):
        update_dict["included_finding_ids"] = json.dumps(update_dict["included_finding_ids"])
    if "status" in update_dict and hasattr(update_dict["status"], "value"):
        update_dict["status"] = update_dict["status"].value
    if "format" in update_dict and hasattr(update_dict["format"], "value"):
        update_dict["format"] = update_dict["format"].value
    if "template_type" in update_dict and hasattr(update_dict["template_type"], "value"):
        update_dict["template_type"] = update_dict["template_type"].value

    for field, value in update_dict.items():
        setattr(report, field, value)

    db.commit()
    db.refresh(report)

    return ResponseEnvelope(message="Report updated successfully", data=report)


@router.delete("/reports/{report_id}", response_model=ResponseEnvelope[dict], summary="Delete Report")
def delete_report(report_id: str, db: Session = Depends(get_db)):
    """Delete a report dossier."""
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise EntityNotFoundException("Report", report_id)

    db.delete(report)
    db.commit()
    return ResponseEnvelope(message="Report deleted successfully", data={"id": report_id})
