"""Submission Tracker, Responses, and Rewards Schemas."""
from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, Field, ConfigDict
from app.models.enums import SubmissionStatus, RewardType, SubmissionMethod, PaymentStatus


class SubmissionResponseBase(BaseModel):
    responder_name: Optional[str] = Field(None, description="Name or handle of vendor maintainer / triage engineer")
    response_date: datetime = Field(..., description="Date and time of correspondence")
    message: str = Field(..., description="Message content or excerpt")
    status_update: Optional[str] = Field(None, description="Optional resulting status transition")
    attachment_path: Optional[str] = Field(None, description="Local path to vendor reply attachment or receipt")
    follow_up_due_at: Optional[datetime] = Field(None, description="Optional SLA follow-up deadline")
    response_stage: Optional[str] = Field(None, description="One of 11 ResponseStage lifecycle stages")
    remediation_notes: Optional[str] = Field(None, description="Remediation or patch verification notes")
    evidence_hash: Optional[str] = Field(None, description="SHA-256 digest of response artifact or receipt")


class SubmissionResponseCreate(SubmissionResponseBase):
    pass


class SubmissionResponseModel(SubmissionResponseBase):
    id: str
    submission_id: str
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class RewardRecognitionBase(BaseModel):
    reward_type: RewardType = Field(default=RewardType.NONE, description="BOUNTY_CASH, SWAG, HALL_OF_FAME, CERTIFICATE, APPRECIATION_LETTER")
    monetary_amount: float = Field(default=0.0, ge=0.0, description="Numerical bounty amount")
    currency: str = Field(default="USD", description="Currency symbol / code (USD, EUR, GBP)")
    payment_status: PaymentStatus = Field(default=PaymentStatus.PENDING, description="OFFERED, PENDING, CONFIRMED, PAID, CANCELLED")
    is_confirmed: bool = Field(default=False, description="Strict confirmation flag; unconfirmed rewards are NOT counted as earnings")
    swag_details: Optional[str] = Field(None, description="T-shirt, hoodie, sticker pack details")
    hall_of_fame_url: Optional[str] = Field(None, description="Public acknowledgment / HoF URL")
    certificate_path: Optional[str] = Field(None, description="Path to appreciation certificate")
    recognition_details: Optional[str] = Field(None, description="Details of recognition received")
    acknowledgement_details: Optional[str] = Field(None, description="Text acknowledgments or thank-you notes")
    awarded_at: Optional[datetime] = Field(None, description="Award date")
    reward_stage: str = Field(default="EXPECTED", description="EXPECTED, OFFERED, CONFIRMED, RECEIVED")
    published_reward_range: Optional[str] = Field(None, description="Program documented bounty range")
    payment_date: Optional[datetime] = Field(None, description="Settlement / payout date")
    transaction_reference: Optional[str] = Field(None, description="Payment receipt or transaction ID")
    public_credit_url: Optional[str] = Field(None, description="Published researcher credit / advisory URL")
    cve_id: Optional[str] = Field(None, description="Assigned CVE identifier (e.g. CVE-2026-XXXXX)")
    advisory_url: Optional[str] = Field(None, description="Published security advisory URL")
    payment_evidence_path: Optional[str] = Field(None, description="Local path to payment proof / invoice / receipt")
    payment_evidence_sha256: Optional[str] = Field(None, description="SHA-256 digest of payment proof file")


class RewardRecognitionCreate(RewardRecognitionBase):
    pass


class RewardRecognitionUpdate(BaseModel):
    reward_type: Optional[RewardType] = None
    monetary_amount: Optional[float] = None
    currency: Optional[str] = None
    payment_status: Optional[PaymentStatus] = None
    is_confirmed: Optional[bool] = None
    swag_details: Optional[str] = None
    hall_of_fame_url: Optional[str] = None
    certificate_path: Optional[str] = None
    recognition_details: Optional[str] = None
    acknowledgement_details: Optional[str] = None
    awarded_at: Optional[datetime] = None
    reward_stage: Optional[str] = None
    published_reward_range: Optional[str] = None
    payment_date: Optional[datetime] = None
    transaction_reference: Optional[str] = None
    public_credit_url: Optional[str] = None
    cve_id: Optional[str] = None
    advisory_url: Optional[str] = None
    payment_evidence_path: Optional[str] = None
    payment_evidence_sha256: Optional[str] = None


class RewardRecognitionModel(RewardRecognitionBase):
    id: str
    submission_id: str
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class SubmissionBase(BaseModel):
    reference_code: Optional[str] = Field(None, description="Ticket number, report ID, or bug tracker reference")
    destination: Optional[str] = Field(None, description="Submission destination (email address, web form, or platform URL)")
    submission_method: SubmissionMethod = Field(default=SubmissionMethod.EMAIL, description="EMAIL, PLATFORM, WEB_FORM, OTHER")
    program_reference: Optional[str] = Field(None, description="Name of VDP or bug bounty program")
    status: SubmissionStatus = Field(default=SubmissionStatus.DRAFT, description="One of 12 lifecycle stages")
    proposal_type: str = Field(default="SECURITY_DISCLOSURE", description="SECURITY_DISCLOSURE or BUSINESS_PROPOSAL")
    proposal_status: Optional[str] = Field(None, description="DRAFT, PROPOSED, IN_DISCUSSION, ACCEPTED, REJECTED, COMPLETED")
    offered_services: Optional[str] = Field(None, description="Details of services/audits offered")
    proposed_amount: float = Field(default=0.0, ge=0.0, description="Proposed fee or consulting quote")
    currency: str = Field(default="INR", description="Currency symbol / code (INR, USD, EUR)")
    negotiated_amount: Optional[float] = Field(None, ge=0.0, description="Final agreed price after negotiation")
    client_response_summary: Optional[str] = Field(None, description="Summary of client's feedback or reply")
    submitted_at: Optional[datetime] = Field(None, description="Submission timestamp")
    follow_up_date: Optional[datetime] = Field(None, description="Scheduled follow-up reminder date")
    is_acknowledged: bool = Field(default=False, description="Whether vendor has acknowledged receipt")
    acknowledged_at: Optional[datetime] = Field(None, description="Vendor acknowledgment timestamp")
    is_resolved: bool = Field(default=False, description="Whether vulnerability has been resolved")
    resolved_at: Optional[datetime] = Field(None, description="Resolution timestamp")
    notes: Optional[str] = Field(None, description="Internal notes or communication timeline")
    manual_approval_by: Optional[str] = Field(None, description="Human operator manually approving non-DRAFT submission transitions")
    manual_approval_at: Optional[datetime] = None
    outreach_guard_passed: bool = False
    delivery_channel: Optional[str] = Field(None, description="PORTAL_HACKERONE, PORTAL_BUGCROWD, EMAIL, WEB_FORM, OTHER")
    email_draft_path: Optional[str] = None
    remediation_deadline: Optional[datetime] = None
    retest_evidence_id: Optional[str] = None
    portal_submission_notes: Optional[str] = None
    engagement_id: Optional[str] = Field(None, description="Associated external engagement ID (ENG-...)")
    official_submission_id: Optional[str] = Field(None, description="Vendor intake reference / ticket ID")
    submission_url: Optional[str] = Field(None, description="Portal submission URL or intake endpoint")
    confirmation_receipt: Optional[str] = Field(None, description="Confirmation receipt summary or details")
    evidence_package_path: Optional[str] = Field(None, description="Path to bundled evidence package")
    report_version: Optional[str] = Field(None, description="Version of report submitted (e.g. 1.0, 1.1)")


class SubmissionCreate(SubmissionBase):
    target_id: str
    finding_id: Optional[str] = None
    report_id: Optional[str] = None
    channel_id: Optional[str] = None


class SubmissionUpdate(BaseModel):
    reference_code: Optional[str] = None
    destination: Optional[str] = None
    submission_method: Optional[SubmissionMethod] = None
    program_reference: Optional[str] = None
    status: Optional[SubmissionStatus] = None
    proposal_type: Optional[str] = None
    proposal_status: Optional[str] = None
    offered_services: Optional[str] = None
    proposed_amount: Optional[float] = None
    currency: Optional[str] = None
    negotiated_amount: Optional[float] = None
    client_response_summary: Optional[str] = None
    submitted_at: Optional[datetime] = None
    follow_up_date: Optional[datetime] = None
    is_acknowledged: Optional[bool] = None
    acknowledged_at: Optional[datetime] = None
    is_resolved: Optional[bool] = None
    resolved_at: Optional[datetime] = None
    notes: Optional[str] = None
    manual_approval_by: Optional[str] = None
    manual_approval_at: Optional[datetime] = None
    delivery_channel: Optional[str] = None
    email_draft_path: Optional[str] = None
    remediation_deadline: Optional[datetime] = None
    retest_evidence_id: Optional[str] = None
    portal_submission_notes: Optional[str] = None
    engagement_id: Optional[str] = Field(None, description="Associated external engagement ID (ENG-...)")
    official_submission_id: Optional[str] = Field(None, description="Vendor intake reference / ticket ID")
    submission_url: Optional[str] = Field(None, description="Portal submission URL or intake endpoint")
    confirmation_receipt: Optional[str] = Field(None, description="Confirmation receipt summary or details")
    evidence_package_path: Optional[str] = Field(None, description="Path to bundled evidence package")
    report_version: Optional[str] = Field(None, description="Version of report submitted (e.g. 1.0, 1.1)")


class SubmissionModel(SubmissionBase):
    id: str
    target_id: str
    finding_id: Optional[str] = None
    report_id: Optional[str] = None
    channel_id: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    target_name: Optional[str] = None
    target_domain: Optional[str] = None
    finding_title: Optional[str] = None
    report_title: Optional[str] = None

    responses: List[SubmissionResponseModel] = []
    rewards: List[RewardRecognitionModel] = []
    model_config = ConfigDict(from_attributes=True)


class SubmissionDashboardMetrics(BaseModel):
    """Aggregated dashboard indicators for the submission and recognition module."""
    total_submitted: int = 0
    acknowledged_reports: int = 0
    accepted_reports: int = 0
    rejected_reports: int = 0
    awaiting_responses: int = 0
    confirmed_rewards_total: float = 0.0
    confirmed_rewards_count: int = 0
    unconfirmed_rewards_count: int = 0
    recognition_received: int = 0
    average_response_time_hours: Optional[float] = None
    due_follow_up_count: int = 0
    # Phase Y: Strict 4-stage multi-currency accounting (never mixes expected/offered with confirmed/received)
    confirmed_inr_total: float = 0.0
    received_inr_total: float = 0.0
    confirmed_usd_total: float = 0.0
    received_usd_total: float = 0.0
    expected_offered_count: int = 0
