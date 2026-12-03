"""Module 16: Submission Tracker and Recognition Management API Router."""
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import (
    Submission,
    SubmissionResponse,
    RewardRecognition,
    Target,
    Finding,
    Report,
    SubmissionStatus,
    RewardType,
    SubmissionMethod,
    PaymentStatus,
)
from app.schemas.submission import (
    SubmissionCreate,
    SubmissionUpdate,
    SubmissionModel,
    SubmissionResponseCreate,
    SubmissionResponseModel,
    RewardRecognitionCreate,
    RewardRecognitionUpdate,
    RewardRecognitionModel,
    SubmissionDashboardMetrics,
)
from app.schemas.common import ResponseEnvelope, PaginatedResponse
from app.services.assessment_category_service import AssessmentCategoryService, DomainSeparationError
from app.services.submission_service import SubmissionService
from app.exceptions import EntityNotFoundException
from app.utils.query_builder import apply_search, apply_sorting, paginate_query

router = APIRouter()


@router.get("/submissions/dashboard", response_model=ResponseEnvelope[SubmissionDashboardMetrics], summary="Submission Dashboard Indicators")
def get_submission_dashboard(db: Session = Depends(get_db)):
    """
    Returns aggregated metrics for ethical submissions:
    - Total submitted, acknowledged, accepted, rejected, awaiting response.
    - Confirmed monetary rewards (strictly excluding unconfirmed bounties).
    - Recognition count and average response time.
    """
    metrics = SubmissionService.calculate_metrics(db)
    return ResponseEnvelope(data=metrics)


@router.get("/submissions/reminders", response_model=ResponseEnvelope[List[SubmissionModel]], summary="Get Due Follow-Up Reminders")
def get_due_reminders(db: Session = Depends(get_db)):
    """Returns all active submissions where the scheduled follow-up date is due or past due."""
    subs = SubmissionService.get_due_follow_ups(db)
    enriched = [SubmissionService.enrich_submission_model(db, s) for s in subs]
    return ResponseEnvelope(data=enriched)


@router.get("/submissions", response_model=ResponseEnvelope[PaginatedResponse[SubmissionModel]], summary="List Submissions")
def list_submissions(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    target_id: Optional[str] = Query(None, description="Filter by target UUID"),
    status: Optional[str] = Query(None, description="Filter by submission status"),
    needs_follow_up: Optional[bool] = Query(None, description="Filter submissions due for follow-up"),
    search: Optional[str] = Query(None, description="Search reference code, destination, program, or notes"),
    sort_by: Optional[str] = Query("created_at"),
    sort_order: Optional[str] = Query("desc"),
    db: Session = Depends(get_db),
):
    """List tracked disclosure submissions with pagination, search, and correspondence logs."""
    query = db.query(Submission)

    if target_id:
        query = query.filter(Submission.target_id == target_id)
    if status:
        query = query.filter(Submission.status == status.upper())
    if needs_follow_up is True:
        now = datetime.now(timezone.utc)
        query = query.filter(
            Submission.follow_up_date != None,
            Submission.follow_up_date <= now,
            ~Submission.status.in_([
                SubmissionStatus.RESOLVED.value,
                SubmissionStatus.CLOSED.value,
                SubmissionStatus.REJECTED.value,
                SubmissionStatus.DUPLICATE.value,
            ]),
        )

    query = apply_search(query, Submission, search, ["reference_code", "destination", "program_reference", "notes"])
    query = apply_sorting(query, Submission, sort_by, sort_order)
    items, total, pages = paginate_query(query, page, page_size)

    # Enrich each model with Target, Finding, and Report metadata
    enriched_items = [SubmissionService.enrich_submission_model(db, item) for item in items]

    return ResponseEnvelope(
        data=PaginatedResponse(
            items=enriched_items,
            total=total,
            page=page,
            page_size=page_size,
            pages=pages,
        )
    )


@router.post("/submissions/generate-draft", response_model=ResponseEnvelope[dict], summary="Generate Owner Outreach Draft")
def generate_owner_outreach_draft(target_id: str = Query(...), proposal_type: str = Query("BUSINESS_PROPOSAL"), db: Session = Depends(get_db)):
    """Synthesizes a polite, evidence-grounded communication proposal draft for explicit user review and confirmation."""
    from app.services.ai_analysis_service import AIAnalysisService
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)
    findings = db.query(Finding).filter(Finding.target_id == target_id).all()
    analysis = AIAnalysisService.analyze_findings_dossier(target, findings)
    draft = AIAnalysisService.generate_outreach_draft(target, findings, proposal_type)
    return ResponseEnvelope(data={"analysis": analysis, "draft": draft})


@router.post("/submissions/commercial-proposal", response_model=ResponseEnvelope[dict], summary="Generate Commercial Quality Proposal")
def generate_commercial_proposal(
    target_id: str = Query(...),
    currency: str = Query("INR"),
    custom_hourly_rate: Optional[float] = Query(None),
    operator_notes: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """Generates structured Category B commercial quality and performance proposal with transparent pricing."""
    from app.services.commercial_proposal_service import CommercialProposalService
    try:
        data = CommercialProposalService.generate_proposal(
            db=db,
            target_id=target_id,
            currency=currency,
            custom_hourly_rate=custom_hourly_rate,
            operator_notes=operator_notes,
        )
        md = CommercialProposalService.render_markdown(data)
        data["markdown"] = md
        return ResponseEnvelope(message="Commercial quality proposal generated", data=data)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))



@router.post("/submissions", response_model=ResponseEnvelope[SubmissionModel], status_code=status.HTTP_201_CREATED, summary="Create Tracked Submission")
def create_submission(payload: SubmissionCreate, db: Session = Depends(get_db)):
    """Log an ethical disclosure submission under explicit user control (never automatically sent)."""
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise EntityNotFoundException("Target", payload.target_id)

    status_val = payload.status.value if hasattr(payload.status, "value") else str(payload.status)
    method_val = payload.submission_method.value if hasattr(payload.submission_method, "value") else str(payload.submission_method)

    linked_report = db.query(Report).filter(Report.id == payload.report_id).first() if payload.report_id else None
    linked_finding = db.query(Finding).filter(Finding.id == payload.finding_id).first() if payload.finding_id else None

    try:
        AssessmentCategoryService.validate_submission_separation(
            proposal_type=payload.proposal_type,
            destination=payload.destination,
            report=linked_report,
            finding=linked_finding,
            status_val=status_val,
            manual_approval_by=payload.manual_approval_by,
            notes=payload.notes,
        )
    except DomainSeparationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    guard_passed = bool(
        payload.destination
        and (status_val == SubmissionStatus.DRAFT.value or (payload.manual_approval_by and payload.manual_approval_by.strip()))
    )
    approval_at = payload.manual_approval_at
    if payload.manual_approval_by and not approval_at:
        approval_at = datetime.now(timezone.utc)

    submitted_dt = payload.submitted_at
    if not submitted_dt and status_val != SubmissionStatus.DRAFT.value:
        submitted_dt = datetime.now(timezone.utc)

    submission = Submission(
        target_id=target.id,
        finding_id=payload.finding_id,
        report_id=payload.report_id,
        channel_id=payload.channel_id,
        reference_code=payload.reference_code,
        destination=payload.destination,
        submission_method=method_val,
        program_reference=payload.program_reference,
        status=status_val,
        proposal_type=payload.proposal_type,
        proposal_status=payload.proposal_status,
        offered_services=payload.offered_services,
        proposed_amount=payload.proposed_amount,
        currency=payload.currency,
        negotiated_amount=payload.negotiated_amount,
        client_response_summary=payload.client_response_summary,
        submitted_at=submitted_dt,
        follow_up_date=payload.follow_up_date,
        is_acknowledged=payload.is_acknowledged,
        acknowledged_at=payload.acknowledged_at,
        is_resolved=payload.is_resolved,
        resolved_at=payload.resolved_at,
        notes=payload.notes,
        manual_approval_by=payload.manual_approval_by,
        manual_approval_at=approval_at,
        outreach_guard_passed=guard_passed,
        delivery_channel=payload.delivery_channel,
        email_draft_path=payload.email_draft_path,
        remediation_deadline=payload.remediation_deadline,
        retest_evidence_id=payload.retest_evidence_id,
        portal_submission_notes=payload.portal_submission_notes,
        engagement_id=payload.engagement_id,
        official_submission_id=payload.official_submission_id,
        submission_url=payload.submission_url,
        confirmation_receipt=payload.confirmation_receipt,
        evidence_package_path=payload.evidence_package_path,
        report_version=payload.report_version,
    )
    db.add(submission)
    db.commit()
    db.refresh(submission)

    enriched = SubmissionService.enrich_submission_model(db, submission)
    return ResponseEnvelope(message="Submission tracked successfully", data=enriched)


@router.get("/submissions/{submission_id}", response_model=ResponseEnvelope[SubmissionModel], summary="Get Submission")
def get_submission(submission_id: str, db: Session = Depends(get_db)):
    """Fetch complete details of a submission."""
    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if not submission:
        raise EntityNotFoundException("Submission", submission_id)

    enriched = SubmissionService.enrich_submission_model(db, submission)
    return ResponseEnvelope(data=enriched)


@router.put("/submissions/{submission_id}", response_model=ResponseEnvelope[SubmissionModel], summary="Update Submission")
def update_submission(submission_id: str, payload: SubmissionUpdate, db: Session = Depends(get_db)):
    """Update submission status, notes, follow-up reminders, or resolution dates."""
    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if not submission:
        raise EntityNotFoundException("Submission", submission_id)

    update_dict = payload.model_dump(exclude_unset=True)

    next_status = update_dict.get("status", submission.status)
    if hasattr(next_status, "value"):
        next_status = next_status.value
    next_proposal_type = update_dict.get("proposal_type", submission.proposal_type)
    next_destination = update_dict.get("destination", submission.destination)
    next_approval_by = update_dict.get("manual_approval_by", submission.manual_approval_by)
    next_notes = update_dict.get("notes", submission.notes)

    linked_report = db.query(Report).filter(Report.id == submission.report_id).first() if submission.report_id else None
    linked_finding = db.query(Finding).filter(Finding.id == submission.finding_id).first() if submission.finding_id else None

    try:
        AssessmentCategoryService.validate_submission_separation(
            proposal_type=next_proposal_type,
            destination=next_destination,
            report=linked_report,
            finding=linked_finding,
            status_val=str(next_status),
            manual_approval_by=next_approval_by,
            notes=next_notes,
        )
    except DomainSeparationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    if "manual_approval_by" in update_dict and update_dict["manual_approval_by"] and not update_dict.get("manual_approval_at"):
        update_dict["manual_approval_at"] = datetime.now(timezone.utc)
    if next_destination:
        update_dict["outreach_guard_passed"] = bool(
            str(next_status) == SubmissionStatus.DRAFT.value or (next_approval_by and str(next_approval_by).strip())
        )

    if "status" in update_dict and update_dict["status"]:
        st_val = update_dict["status"].value if hasattr(update_dict["status"], "value") else str(update_dict["status"])
        update_dict["status"] = st_val

        # Auto-manage dates
        if st_val in [
            SubmissionStatus.ACKNOWLEDGED.value,
            SubmissionStatus.UNDER_REVIEW.value,
            SubmissionStatus.ACCEPTED.value,
            SubmissionStatus.RESOLVED.value,
        ]:
            submission.is_acknowledged = True
            if not submission.acknowledged_at:
                submission.acknowledged_at = datetime.now(timezone.utc)

        if st_val in [SubmissionStatus.RESOLVED.value, SubmissionStatus.CLOSED.value]:
            submission.is_resolved = True
            if not submission.resolved_at:
                submission.resolved_at = datetime.now(timezone.utc)

    if "submission_method" in update_dict and update_dict["submission_method"]:
        update_dict["submission_method"] = (
            update_dict["submission_method"].value
            if hasattr(update_dict["submission_method"], "value")
            else str(update_dict["submission_method"])
        )

    for field, value in update_dict.items():
        setattr(submission, field, value)

    db.commit()
    db.refresh(submission)

    enriched = SubmissionService.enrich_submission_model(db, submission)
    return ResponseEnvelope(message="Submission updated successfully", data=enriched)


@router.delete("/submissions/{submission_id}", response_model=ResponseEnvelope[dict], summary="Delete Submission")
def delete_submission(submission_id: str, db: Session = Depends(get_db)):
    """Delete a tracked submission and associated correspondence."""
    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if not submission:
        raise EntityNotFoundException("Submission", submission_id)

    db.delete(submission)
    db.commit()
    return ResponseEnvelope(message="Submission deleted successfully", data={"id": submission_id})


@router.post("/submissions/{submission_id}/responses", response_model=ResponseEnvelope[SubmissionResponseModel], summary="Log Program Response")
def add_submission_response(submission_id: str, payload: SubmissionResponseCreate, db: Session = Depends(get_db)):
    """Log maintainer or security team triage response and update status."""
    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if not submission:
        raise EntityNotFoundException("Submission", submission_id)

    response = SubmissionResponse(
        submission_id=submission.id,
        responder_name=payload.responder_name,
        response_date=payload.response_date,
        message=payload.message,
        status_update=payload.status_update,
        attachment_path=payload.attachment_path,
        follow_up_due_at=payload.follow_up_due_at,
        response_stage=payload.response_stage,
        remediation_notes=payload.remediation_notes,
        evidence_hash=payload.evidence_hash,
    )

    if payload.follow_up_due_at:
        submission.follow_up_date = payload.follow_up_due_at

    submission.is_acknowledged = True
    if not submission.acknowledged_at:
        submission.acknowledged_at = payload.response_date

    if payload.status_update:
        submission.status = payload.status_update
        if payload.status_update in [
            SubmissionStatus.RESOLVED.value,
            SubmissionStatus.CLOSED.value,
            SubmissionStatus.RETEST_COMPLETED.value,
        ]:
            submission.is_resolved = True
            if not submission.resolved_at:
                submission.resolved_at = payload.response_date

    db.add(response)
    db.commit()
    db.refresh(response)

    return ResponseEnvelope(message="Response logged successfully", data=response)


@router.get("/submissions/{submission_id}/delivery-checklist", response_model=ResponseEnvelope[dict], summary="Evaluate 12-Step Delivery Checklist")
def get_submission_delivery_checklist(submission_id: str, db: Session = Depends(get_db)):
    """Evaluates all 12 human-in-the-loop prerequisites prior to manual external report delivery."""
    from app.services.delivery_workflow_service import DeliveryWorkflowService
    sub = db.query(Submission).filter(Submission.id == submission_id).first()
    if not sub:
        raise EntityNotFoundException("Submission", submission_id)
    return ResponseEnvelope(data=DeliveryWorkflowService.evaluate_12_step_checklist(db, sub))


@router.post("/submissions/{submission_id}/delivery-draft", response_model=ResponseEnvelope[dict], summary="Generate Guided .eml & Portal Delivery Draft")
def generate_submission_delivery_draft(
    submission_id: str,
    delivery_channel: Optional[str] = Query(None, description="PORTAL_HACKERONE, PORTAL_BUGCROWD, EMAIL, WEB_FORM, OTHER"),
    db: Session = Depends(get_db),
):
    """Generates RFC-2822 .eml file, mailto: link, SHA-256 attachment manifest & portal instructions. Zero auto-send."""
    from app.services.delivery_workflow_service import DeliveryWorkflowService
    try:
        res = DeliveryWorkflowService.generate_delivery_draft(db, submission_id, delivery_channel=delivery_channel)
        return ResponseEnvelope(message="Guided delivery draft prepared (manual send only)", data=res)
    except ValueError:
        raise EntityNotFoundException("Submission", submission_id)


def _validate_ethical_reward_notes(payload) -> None:
    joined = " ".join(
        str(getattr(payload, attr, "") or "")
        for attr in ("recognition_details", "acknowledgement_details", "published_reward_range")
    ).lower()
    banned_phrases = ("pay or we publish", "ransom", "demand payment", "extort", "unless paid")
    for p in banned_phrases:
        if p in joined:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Blocked unethical payment demand phrasing: '{p}'. Voluntary program recognition only.",
            )


@router.post("/submissions/{submission_id}/rewards", response_model=ResponseEnvelope[RewardRecognitionModel], summary="Record Reward / Recognition")
def record_reward(submission_id: str, payload: RewardRecognitionCreate, db: Session = Depends(get_db)):
    """Record bounty (EXPECTED/OFFERED/CONFIRMED/RECEIVED), Hall of Fame recognition, certificate, or swag."""
    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if not submission:
        raise EntityNotFoundException("Submission", submission_id)

    _validate_ethical_reward_notes(payload)
    reward_type_val = payload.reward_type.value if hasattr(payload.reward_type, "value") else str(payload.reward_type)
    payment_status_val = payload.payment_status.value if hasattr(payload.payment_status, "value") else str(payload.payment_status)
    stage_val = (payload.reward_stage or "EXPECTED").upper()
    if stage_val not in ("EXPECTED", "OFFERED", "CONFIRMED", "RECEIVED"):
        raise HTTPException(status_code=400, detail="reward_stage must be EXPECTED, OFFERED, CONFIRMED, or RECEIVED")

    is_confirmed_val = bool(payload.is_confirmed)
    if stage_val in ("EXPECTED", "OFFERED"):
        is_confirmed_val = False
    elif stage_val in ("CONFIRMED", "RECEIVED") or payment_status_val in [PaymentStatus.CONFIRMED.value, PaymentStatus.PAID.value, PaymentStatus.RECEIVED.value]:
        is_confirmed_val = True

    reward = RewardRecognition(
        submission_id=submission.id,
        reward_type=reward_type_val,
        monetary_amount=payload.monetary_amount,
        currency=payload.currency.upper(),
        payment_status=payment_status_val,
        is_confirmed=is_confirmed_val,
        swag_details=payload.swag_details,
        hall_of_fame_url=payload.hall_of_fame_url,
        certificate_path=payload.certificate_path,
        recognition_details=payload.recognition_details,
        acknowledgement_details=payload.acknowledgement_details,
        awarded_at=payload.awarded_at or datetime.now(timezone.utc),
        reward_stage=stage_val,
        published_reward_range=payload.published_reward_range,
        payment_date=payload.payment_date,
        transaction_reference=payload.transaction_reference,
        public_credit_url=payload.public_credit_url,
        cve_id=payload.cve_id,
        advisory_url=payload.advisory_url,
        payment_evidence_path=payload.payment_evidence_path,
        payment_evidence_sha256=payload.payment_evidence_sha256,
    )

    if reward_type_val == RewardType.BOUNTY_CASH.value and payload.monetary_amount > 0 and stage_val in ("OFFERED", "CONFIRMED", "RECEIVED"):
        submission.status = SubmissionStatus.REWARD_OFFERED.value
    elif reward_type_val in [RewardType.HALL_OF_FAME.value, RewardType.CERTIFICATE.value, RewardType.SWAG.value, RewardType.APPRECIATION_LETTER.value]:
        submission.status = SubmissionStatus.RECOGNITION_RECEIVED.value

    db.add(reward)
    db.commit()
    db.refresh(reward)

    return ResponseEnvelope(message="Reward / recognition recorded", data=reward)


@router.put("/submissions/{submission_id}/rewards/{reward_id}", response_model=ResponseEnvelope[RewardRecognitionModel], summary="Update Reward Status")
def update_reward(submission_id: str, reward_id: str, payload: RewardRecognitionUpdate, db: Session = Depends(get_db)):
    """Update reward confirmation, stage (EXPECTED/OFFERED/CONFIRMED/RECEIVED), payment date, or details."""
    reward = (
        db.query(RewardRecognition)
        .filter(
            RewardRecognition.id == reward_id,
            RewardRecognition.submission_id == submission_id,
        )
        .first()
    )
    if not reward:
        raise EntityNotFoundException("RewardRecognition", reward_id)

    _validate_ethical_reward_notes(payload)
    update_dict = payload.model_dump(exclude_unset=True)

    if "reward_type" in update_dict and update_dict["reward_type"]:
        update_dict["reward_type"] = (
            update_dict["reward_type"].value
            if hasattr(update_dict["reward_type"], "value")
            else str(update_dict["reward_type"])
        )

    if "currency" in update_dict and update_dict["currency"]:
        update_dict["currency"] = update_dict["currency"].upper()

    if "reward_stage" in update_dict and update_dict["reward_stage"]:
        st = str(update_dict["reward_stage"]).upper()
        if st not in ("EXPECTED", "OFFERED", "CONFIRMED", "RECEIVED"):
            raise HTTPException(status_code=400, detail="reward_stage must be EXPECTED, OFFERED, CONFIRMED, or RECEIVED")
        update_dict["reward_stage"] = st
        if st in ("EXPECTED", "OFFERED"):
            update_dict["is_confirmed"] = False
        elif st in ("CONFIRMED", "RECEIVED"):
            update_dict["is_confirmed"] = True

    if "payment_status" in update_dict and update_dict["payment_status"]:
        p_val = (
            update_dict["payment_status"].value
            if hasattr(update_dict["payment_status"], "value")
            else str(update_dict["payment_status"])
        )
        update_dict["payment_status"] = p_val
        if p_val in [PaymentStatus.CONFIRMED.value, PaymentStatus.PAID.value, PaymentStatus.RECEIVED.value]:
            update_dict["is_confirmed"] = True

    for field, value in update_dict.items():
        setattr(reward, field, value)

    db.commit()
    db.refresh(reward)

    return ResponseEnvelope(message="Reward updated successfully", data=reward)


class DuplicateCheckPayload(BaseModel):
    target_id: str
    finding_id: Optional[str] = None
    destination: Optional[str] = None


@router.post("/submissions/check-duplicate", response_model=ResponseEnvelope[Dict[str, Any]], summary="Check Duplicate Submission")
def check_duplicate_submission_endpoint(payload: DuplicateCheckPayload, db: Session = Depends(get_db)):
    """
    Phase AB Workstream E: Checks if an active submission already covers target/finding.
    """
    res = SubmissionService.prevent_duplicate_submission(
        db=db,
        target_id=payload.target_id,
        finding_id=payload.finding_id,
        destination=payload.destination,
    )
    return ResponseEnvelope(data=res)


class LifecycleEventPayload(BaseModel):
    event_type: str
    message: str = Field(..., min_length=2)
    responder_name: Optional[str] = "Operator"
    communication_channel: Optional[str] = "EMAIL"
    contact_identifier: Optional[str] = None
    attachment_path: Optional[str] = None
    attachment_sha256: Optional[str] = None
    operator_notes: Optional[str] = None
    verified_by_operator: bool = True
    status_update: Optional[str] = None
    remediation_notes: Optional[str] = None
    follow_up_due_at: Optional[datetime] = None


@router.post("/submissions/{submission_id}/lifecycle-events", response_model=ResponseEnvelope[Dict[str, Any]], summary="Record 13-Event Organization Lifecycle Event")
def record_lifecycle_event_endpoint(
    submission_id: str,
    payload: LifecycleEventPayload,
    db: Session = Depends(get_db),
):
    """
    Phase AB Workstream F: Records an event in the genuine 13-stage organization response lifecycle.
    """
    try:
        resp = SubmissionService.record_lifecycle_event(
            db=db,
            submission_id=submission_id,
            event_type=payload.event_type,
            message=payload.message,
            responder_name=payload.responder_name,
            communication_channel=payload.communication_channel,
            contact_identifier=payload.contact_identifier,
            attachment_path=payload.attachment_path,
            attachment_sha256=payload.attachment_sha256,
            operator_notes=payload.operator_notes,
            verified_by_operator=payload.verified_by_operator,
            status_update=payload.status_update,
            remediation_notes=payload.remediation_notes,
            follow_up_due_at=payload.follow_up_due_at,
        )
        return ResponseEnvelope(
            message=f"Lifecycle event '{payload.event_type}' recorded successfully",
            data={
                "id": resp.id,
                "submission_id": resp.submission_id,
                "event_type": resp.event_type,
                "communication_channel": resp.communication_channel,
                "contact_identifier": resp.contact_identifier,
                "status_update": resp.status_update,
                "response_date": resp.response_date.isoformat() if resp.response_date else None,
                "verified_by_operator": resp.verified_by_operator,
            },
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


class PreparePackageRequest(BaseModel):
    finding_id: str
    platform_type: str = "HACKERONE"
    author_name: str = "Security Researcher"


class RecordManualSubmissionRequest(BaseModel):
    finding_id: str
    destination: str
    submission_method: str = "EMAIL"
    official_submission_id: Optional[str] = None
    submission_url: Optional[str] = None
    confirmation_receipt: Optional[str] = None
    operator_name: str = "Lead Researcher"


@router.post("/submissions/prepare-package", response_model=ResponseEnvelope[Dict[str, Any]], summary="Prepare Platform Submission Package")
def prepare_submission_package_endpoint(payload: PreparePackageRequest, db: Session = Depends(get_db)):
    """Prepares and validates a disclosure package for manual researcher delivery."""
    from app.services.submission_assistant_service import SubmissionAssistantService
    try:
        pkg = SubmissionAssistantService.prepare_submission_package(
            db=db,
            finding_id=payload.finding_id,
            platform_type=payload.platform_type,
            author_name=payload.author_name,
        )
        return ResponseEnvelope(data=pkg)
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve))


@router.post("/submissions/record-manual", response_model=ResponseEnvelope[Dict[str, Any]], summary="Record Manual External Submission")
def record_manual_submission_endpoint(payload: RecordManualSubmissionRequest, db: Session = Depends(get_db)):
    """Records manual external disclosure delivery with receipt and operator sign-off."""
    from app.services.submission_assistant_service import SubmissionAssistantService
    try:
        sub = SubmissionAssistantService.record_manual_submission(
            db=db,
            finding_id=payload.finding_id,
            destination=payload.destination,
            submission_method=payload.submission_method,
            official_submission_id=payload.official_submission_id,
            submission_url=payload.submission_url,
            confirmation_receipt=payload.confirmation_receipt,
            operator_name=payload.operator_name,
        )
        return ResponseEnvelope(
            message="Manual submission recorded successfully",
            data={
                "submission_id": sub.id,
                "status": sub.status,
                "destination": sub.destination,
                "reference_code": sub.reference_code,
                "submitted_at": sub.submitted_at.isoformat() if sub.submitted_at else None,
            },
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.get("/submissions/{submission_id}/follow-up-draft", response_model=ResponseEnvelope[Dict[str, Any]], summary="Generate Follow-Up Draft")
def get_follow_up_draft_endpoint(
    submission_id: str,
    author_name: str = Query("Lead Security Researcher"),
    db: Session = Depends(get_db),
):
    """Generates polite, policy-aware follow-up draft based on elapsed days and response status."""
    from app.services.communication_management_service import CommunicationManagementService
    try:
        draft = CommunicationManagementService.generate_follow_up_draft(
            db=db,
            submission_id=submission_id,
            author_name=author_name,
        )
        return ResponseEnvelope(data=draft)
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve))

