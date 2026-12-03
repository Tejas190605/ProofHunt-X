"""Company Disclosure & Outreach Manager REST API Router."""
import os
from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.outreach import (
    CompanyProfile,
    CompanyContact,
    OutreachCampaign,
    EvidencePackage,
    OutreachReport,
    OutreachDraft,
    OutreachApproval,
)
from app.services.company_directory_service import CompanyDirectoryService
from app.services.finding_grouping_service import FindingGroupingService
from app.services.outreach_contact_service import OutreachContactService
from app.services.outreach_evidence_package_service import OutreachEvidencePackageService
from app.services.outreach_report_generator_service import OutreachReportGeneratorService
from app.services.outreach_email_composer_service import OutreachEmailComposerService
from app.services.outreach_dispatch_service import OutreachDispatchService, UnauthorizedDispatchError
from app.services.outreach_tracking_service import OutreachTrackingService
from app.services.outreach_analytics_service import OutreachAnalyticsService

router = APIRouter(prefix="/outreach", tags=["Company Disclosure & Outreach Manager"])


# -----------------------------------------------------------------------------
# Pydantic Request Schemas
# -----------------------------------------------------------------------------
class CompanyCreateSchema(BaseModel):
    name: str = Field(..., min_length=2, max_length=255)
    domain: str = Field(..., min_length=3, max_length=255)
    website_url: Optional[str] = None
    industry: Optional[str] = None
    country: Optional[str] = "Global"
    classification: Optional[str] = "GENERAL_BUSINESS"
    description: Optional[str] = None
    is_verified: bool = False
    verification_source: Optional[str] = "User Input"


class ContactCreateSchema(BaseModel):
    email_or_url: str = Field(..., min_length=3, max_length=255)
    contact_type: str = "SECURITY_TEAM"
    name: Optional[str] = None
    department: Optional[str] = None
    source_url: Optional[str] = None
    verification_status: str = "OFFICIALLY_VERIFIED"
    confidence_level: str = "HIGH"
    disclosure_restrictions: Optional[str] = None
    is_primary: bool = False


class CampaignCreateSchema(BaseModel):
    name: str = Field(..., min_length=3, max_length=255)
    company_id: Optional[str] = None
    target_id: str
    campaign_type: str = "COMBINED"  # SECURITY, WEBSITE_QUALITY, ACCESSIBILITY, etc.
    notes: Optional[str] = None


class GroupFindingsRequestSchema(BaseModel):
    finding_ids: List[str]


class BuildEvidenceRequestSchema(BaseModel):
    selected_evidence_ids: Optional[List[str]] = None
    package_title: Optional[str] = None


class GenerateReportRequestSchema(BaseModel):
    report_type: str = "COMBINED"
    custom_executive_summary: Optional[str] = None


class ComposeEmailRequestSchema(BaseModel):
    template_name: str = "INITIAL_OUTREACH"
    recipient_contact_id: Optional[str] = None
    custom_subject: Optional[str] = None
    custom_body: Optional[str] = None


class ApprovalRequestSchema(BaseModel):
    approved_by: str = "Lead Researcher"
    approval_notes: Optional[str] = None


class DispatchRequestSchema(BaseModel):
    channel: str = "MANUAL_EMAIL"
    reference_code: Optional[str] = None
    notes: Optional[str] = None


class ResponseRecordSchema(BaseModel):
    event_type: str  # ACKNOWLEDGMENT_RECEIVED, INFO_REQUESTED, FINDING_ACCEPTED, FIX_CONFIRMED, REJECTED
    summary: str
    reference_code: Optional[str] = None
    responder_name: Optional[str] = None
    details: Optional[Dict[str, Any]] = None


class RecognitionCreateSchema(BaseModel):
    title: str = Field(..., min_length=2)
    recognition_type: str = "HALL_OF_FAME"
    campaign_id: Optional[str] = None
    public_url: Optional[str] = None
    notes: Optional[str] = None


class RewardCreateSchema(BaseModel):
    program_name: str = Field(..., min_length=2)
    reward_status: str = "NOT_REQUESTED"
    offered_amount: float = 0.0
    confirmed_amount_paid: float = 0.0
    currency: str = "INR"
    documentary_proof_reference: Optional[str] = None
    is_confirmed: bool = False
    campaign_id: Optional[str] = None
    notes: Optional[str] = None


# -----------------------------------------------------------------------------
# Endpoints
# -----------------------------------------------------------------------------

@router.get("/analytics")
def get_analytics(db: Session = Depends(get_db)):
    """Computes full database-derived analytics for the Outreach Cockpit."""
    return {"status": "success", "data": OutreachAnalyticsService.get_dashboard_analytics(db)}


@router.get("/companies")
def list_companies(
    classification: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    """Lists company directory with attached targets and findings metrics."""
    result = CompanyDirectoryService.list_companies(
        db, classification=classification, search=search, skip=skip, limit=limit
    )
    return {"status": "success", "data": result}


@router.post("/companies", status_code=status.HTTP_201_CREATED)
def create_company(payload: CompanyCreateSchema, db: Session = Depends(get_db)):
    """Creates a new structured company profile."""
    company = CompanyDirectoryService.get_or_create_company(
        db=db,
        name=payload.name,
        domain=payload.domain,
        website_url=payload.website_url,
        industry=payload.industry,
        country=payload.country,
        classification=payload.classification or "GENERAL_BUSINESS",
        is_verified=payload.is_verified,
        verification_source=payload.verification_source,
        description=payload.description,
    )
    return {"status": "success", "data": {"id": company.id, "name": company.name, "domain": company.domain}}


@router.get("/companies/{company_id}")
def get_company(company_id: str, db: Session = Depends(get_db)):
    """Retrieves full company profile, linked targets, findings, and outreach history."""
    details = CompanyDirectoryService.get_company_details(db, company_id)
    if not details:
        raise HTTPException(status_code=404, detail="Company not found")
    return {"status": "success", "data": details}


@router.post("/companies/{company_id}/targets/{target_id}")
def associate_target(company_id: str, target_id: str, db: Session = Depends(get_db)):
    """Associates an existing Target with a CompanyProfile."""
    try:
        t = CompanyDirectoryService.associate_target_to_company(db, target_id=target_id, company_id=company_id)
        return {"status": "success", "data": {"target_id": t.id, "company_id": t.company_id}}
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/companies/{company_id}/contacts", status_code=status.HTTP_201_CREATED)
def add_company_contact(company_id: str, payload: ContactCreateSchema, db: Session = Depends(get_db)):
    """Adds a discovered/verified contact to a company profile."""
    try:
        contact = CompanyDirectoryService.add_contact(
            db=db,
            company_id=company_id,
            email_or_url=payload.email_or_url,
            contact_type=payload.contact_type,
            name=payload.name,
            department=payload.department,
            source_url=payload.source_url,
            verification_status=payload.verification_status,
            confidence_level=payload.confidence_level,
            disclosure_restrictions=payload.disclosure_restrictions,
            is_primary=payload.is_primary,
        )
        return {"status": "success", "data": {"id": contact.id, "email_or_url": contact.email_or_url}}
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/companies/{company_id}/discover-contacts")
async def discover_company_contacts(company_id: str, db: Session = Depends(get_db)):
    """Runs automated contact discovery across official endpoints without email guessing."""
    try:
        contacts = await OutreachContactService.discover_company_contacts(db, company_id)
        return {
            "status": "success",
            "data": {
                "total_discovered": len(contacts),
                "contacts": [{"id": c.id, "email_or_url": c.email_or_url, "type": c.contact_type, "confidence": c.confidence_level} for c in contacts]
            }
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/companies/{company_id}/findings")
def get_company_findings(
    company_id: str,
    audit_type: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """Retrieves eligible findings for a company with quality gate evaluation."""
    findings = FindingGroupingService.get_company_findings(
        db, company_id=company_id, audit_type=audit_type, severity=severity, search=search
    )
    return {"status": "success", "data": {"total": len(findings), "findings": findings}}


@router.post("/campaigns", status_code=status.HTTP_201_CREATED)
def create_campaign(payload: CampaignCreateSchema, db: Session = Depends(get_db)):
    """Creates a new outreach campaign."""
    camp = OutreachCampaign(
        name=payload.name,
        company_id=payload.company_id,
        target_id=payload.target_id,
        campaign_type=payload.campaign_type,
        status="DRAFT",
        current_step=1,
        notes=payload.notes,
    )
    db.add(camp)
    db.commit()
    db.refresh(camp)
    return {"status": "success", "data": {"id": camp.id, "name": camp.name, "status": camp.status}}


@router.get("/campaigns/{campaign_id}")
def get_campaign(campaign_id: str, db: Session = Depends(get_db)):
    """Retrieves full campaign state including grouped findings, reports, drafts, and approval."""
    camp = db.query(OutreachCampaign).filter(OutreachCampaign.id == campaign_id).first()
    if not camp:
        raise HTTPException(status_code=404, detail="Campaign not found")

    approval = camp.approval
    latest_draft = camp.drafts[-1] if camp.drafts else None
    latest_report = camp.reports[-1] if camp.reports else None
    latest_pkg = camp.evidence_packages[-1] if camp.evidence_packages else None

    return {
        "status": "success",
        "data": {
            "id": camp.id,
            "name": camp.name,
            "company_id": camp.company_id,
            "company_name": camp.company.name if camp.company else None,
            "target_id": camp.target_id,
            "target_domain": camp.target.domain if camp.target else None,
            "campaign_type": camp.campaign_type,
            "status": camp.status,
            "current_step": camp.current_step,
            "notes": camp.notes,
            "created_at": camp.created_at.isoformat() if camp.created_at else None,
            "groups_count": len(camp.finding_groups),
            "approval": {
                "approved_by": approval.approved_by,
                "approved_at": approval.approved_at.isoformat(),
            } if approval else None,
            "latest_draft": {
                "id": latest_draft.id,
                "subject": latest_draft.subject,
                "recipient_email": latest_draft.recipient_email,
                "template_name": latest_draft.template_name,
                "body_text": latest_draft.body_text,
            } if latest_draft else None,
            "latest_report": {
                "id": latest_report.id,
                "title": latest_report.title,
                "report_type": latest_report.report_type,
                "total_findings": latest_report.total_findings,
                "pdf_path": latest_report.pdf_path,
                "html_path": latest_report.html_path,
                "markdown_path": latest_report.markdown_path,
            } if latest_report else None,
            "latest_package": {
                "id": latest_pkg.id,
                "title": latest_pkg.title,
                "total_items": latest_pkg.total_items,
                "zip_path": latest_pkg.zip_path,
            } if latest_pkg else None,
        }
    }


@router.post("/campaigns/{campaign_id}/group-findings")
def group_findings(campaign_id: str, payload: GroupFindingsRequestSchema, db: Session = Depends(get_db)):
    """Groups findings by canonical defect or shared-template and persists to campaign."""
    grouped = FindingGroupingService.group_findings_intelligently(db, payload.finding_ids)
    persisted = FindingGroupingService.persist_campaign_groups(db, campaign_id, grouped)
    return {"status": "success", "data": {"grouped_count": len(grouped), "persisted_items": len(persisted), "groups": grouped}}


@router.post("/campaigns/{campaign_id}/build-evidence")
def build_evidence(campaign_id: str, payload: BuildEvidenceRequestSchema, db: Session = Depends(get_db)):
    """Builds a sanitized evidence package (.zip + manifest + checksums)."""
    try:
        pkg = OutreachEvidencePackageService.build_evidence_package(
            db=db,
            campaign_id=campaign_id,
            selected_evidence_ids=payload.selected_evidence_ids,
            package_title=payload.package_title,
        )
        return {
            "status": "success",
            "data": {
                "package_id": pkg.id,
                "title": pkg.title,
                "total_items": pkg.total_items,
                "total_bytes": pkg.total_bytes,
                "manifest_sha256": pkg.manifest_sha256,
                "zip_path": pkg.zip_path,
            }
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/campaigns/{campaign_id}/generate-report")
def generate_report(campaign_id: str, payload: GenerateReportRequestSchema, db: Session = Depends(get_db)):
    """Generates 18-section professional report across Markdown, HTML, and PDF."""
    try:
        rep = OutreachReportGeneratorService.generate_report(
            db=db,
            campaign_id=campaign_id,
            report_type=payload.report_type,
            custom_executive_summary=payload.custom_executive_summary,
        )
        return {
            "status": "success",
            "data": {
                "report_id": rep.id,
                "title": rep.title,
                "total_findings": rep.total_findings,
                "pdf_path": rep.pdf_path,
                "html_path": rep.html_path,
                "markdown_path": rep.markdown_path,
            }
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/campaigns/{campaign_id}/compose-email")
def compose_email(campaign_id: str, payload: ComposeEmailRequestSchema, db: Session = Depends(get_db)):
    """Composes email draft based on chosen template and attachments."""
    try:
        draft = OutreachEmailComposerService.compose_draft(
            db=db,
            campaign_id=campaign_id,
            template_name=payload.template_name,
            recipient_contact_id=payload.recipient_contact_id,
            custom_subject=payload.custom_subject,
            custom_body=payload.custom_body,
        )
        mailto = OutreachEmailComposerService.get_mailto_link(draft)
        return {
            "status": "success",
            "data": {
                "draft_id": draft.id,
                "recipient_email": draft.recipient_email,
                "subject": draft.subject,
                "body_text": draft.body_text,
                "mailto_link": mailto,
                "attachments": json.loads(draft.attachments_json or "[]"),
            }
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/campaigns/{campaign_id}/approve")
def approve_campaign(campaign_id: str, payload: ApprovalRequestSchema, db: Session = Depends(get_db)):
    """Records mandatory researcher sign-off before dispatch."""
    try:
        approval = OutreachDispatchService.record_human_approval(
            db=db,
            campaign_id=campaign_id,
            approved_by=payload.approved_by,
            approval_notes=payload.approval_notes,
        )
        return {
            "status": "success",
            "data": {
                "approval_id": approval.id,
                "approved_by": approval.approved_by,
                "approved_at": approval.approved_at.isoformat(),
            }
        }
    except (ValueError, UnauthorizedDispatchError) as e:
        raise HTTPException(status_code=403, detail=str(e))


@router.post("/campaigns/{campaign_id}/dispatch")
def execute_dispatch(campaign_id: str, payload: DispatchRequestSchema, db: Session = Depends(get_db)):
    """Executes authorized dispatch (or simulated delivery) and schedules follow-up SLA reminder."""
    try:
        res = OutreachDispatchService.execute_dispatch(
            db=db,
            campaign_id=campaign_id,
            channel=payload.channel,
            reference_code=payload.reference_code,
            notes=payload.notes,
        )
        return {"status": "success", "data": res}
    except UnauthorizedDispatchError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/campaigns/{campaign_id}/response")
def record_response(campaign_id: str, payload: ResponseRecordSchema, db: Session = Depends(get_db)):
    """Records vendor response / acknowledgment / fix confirmation."""
    try:
        ev = OutreachTrackingService.record_company_response(
            db=db,
            campaign_id=campaign_id,
            event_type=payload.event_type,
            summary=payload.summary,
            reference_code=payload.reference_code,
            responder_name=payload.responder_name,
            details=payload.details,
        )
        return {"status": "success", "data": {"event_id": ev.id, "event_type": ev.event_type}}
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/reminders")
def list_reminders(include_dismissed: bool = False, db: Session = Depends(get_db)):
    """Lists pending SLA reminders."""
    reminders = OutreachTrackingService.list_follow_up_reminders(db, include_dismissed=include_dismissed)
    return {"status": "success", "data": {"total": len(reminders), "reminders": reminders}}


@router.post("/reminders/{reminder_id}/dismiss")
def dismiss_reminder(reminder_id: str, db: Session = Depends(get_db)):
    """Dismisses an active SLA reminder."""
    ok = OutreachTrackingService.dismiss_reminder(db, reminder_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Reminder not found")
    return {"status": "success", "message": "Reminder dismissed"}


@router.post("/companies/{company_id}/recognitions", status_code=status.HTTP_201_CREATED)
def record_recognition(company_id: str, payload: RecognitionCreateSchema, db: Session = Depends(get_db)):
    """Records public acknowledgment or Hall of Fame entry."""
    try:
        rec = OutreachTrackingService.record_recognition(
            db=db,
            company_id=company_id,
            title=payload.title,
            recognition_type=payload.recognition_type,
            campaign_id=payload.campaign_id,
            public_url=payload.public_url,
            notes=payload.notes,
        )
        return {"status": "success", "data": {"id": rec.id, "title": rec.title}}
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/companies/{company_id}/rewards", status_code=status.HTTP_201_CREATED)
def record_reward(company_id: str, payload: RewardCreateSchema, db: Session = Depends(get_db)):
    """Records monetary reward with strict verification rule."""
    try:
        reward = OutreachTrackingService.record_reward(
            db=db,
            company_id=company_id,
            program_name=payload.program_name,
            offered_amount=payload.offered_amount,
            confirmed_amount_paid=payload.confirmed_amount_paid,
            currency=payload.currency,
            reward_status=payload.reward_status,
            documentary_proof_reference=payload.documentary_proof_reference,
            is_confirmed=payload.is_confirmed,
            campaign_id=payload.campaign_id,
            notes=payload.notes,
        )
        return {
            "status": "success",
            "data": {
                "id": reward.id,
                "reward_status": reward.reward_status,
                "confirmed_amount_paid": reward.confirmed_amount_paid,
            }
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/download-package/{package_id}")
def download_evidence_package(package_id: str, db: Session = Depends(get_db)):
    """Downloads sanitized evidence package ZIP archive."""
    pkg = db.query(EvidencePackage).filter(EvidencePackage.id == package_id).first()
    if not pkg or not pkg.zip_path or not os.path.exists(pkg.zip_path):
        raise HTTPException(status_code=404, detail="Evidence package archive not found")
    return FileResponse(pkg.zip_path, media_type="application/zip", filename=os.path.basename(pkg.zip_path))


@router.get("/download-report/{report_id}")
def download_outreach_report(report_id: str, fmt: str = "pdf", db: Session = Depends(get_db)):
    """Downloads report in requested format (pdf, html, markdown)."""
    rep = db.query(OutreachReport).filter(OutreachReport.id == report_id).first()
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found")

    if fmt == "html" and rep.html_path and os.path.exists(rep.html_path):
        return FileResponse(rep.html_path, media_type="text/html", filename=os.path.basename(rep.html_path))
    elif fmt == "markdown" and rep.markdown_path and os.path.exists(rep.markdown_path):
        return FileResponse(rep.markdown_path, media_type="text/markdown", filename=os.path.basename(rep.markdown_path))
    elif rep.pdf_path and os.path.exists(rep.pdf_path):
        return FileResponse(rep.pdf_path, media_type="application/pdf", filename=os.path.basename(rep.pdf_path))

    raise HTTPException(status_code=404, detail="Report file not found")

