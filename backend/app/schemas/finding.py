"""
Standardized Finding Schema shared across all investigation and audit modules:
- Security Audit
- Functional Audit
- Accessibility Audit
- SEO Audit
- Performance Audit
"""
from datetime import datetime
from typing import Optional, List, Dict, Any, Union
from pydantic import BaseModel, Field, ConfigDict
from app.models.enums import (
    AuditType,
    FindingSeverity,
    FindingStatus,
    ValidationStatus,
    DuplicateRelationType,
)
from app.utils.sanitizer import sanitize_file_path
from pydantic import field_validator


class FindingEvidenceBase(BaseModel):
    """Evidence artifact summary."""

    evidence_type: str = Field(..., description="SCREENSHOT, FULLPAGE_SCREENSHOT, HTML_EXCERPT, HTTP_REQUEST, HTTP_RESPONSE, CONSOLE_LOG, etc.")
    target_id: Optional[str] = None
    finding_id: Optional[str] = None
    file_path: Optional[str] = None
    file_size_bytes: Optional[int] = None
    content_type: Optional[str] = None
    payload_data: Optional[str] = None
    caption: Optional[str] = None
    sha256_hash: Optional[str] = None
    integrity_status: Optional[str] = "INTACT"
    is_missing: Optional[bool] = False
    last_verified_at: Optional[datetime] = None
    evidence_class: Optional[str] = "DATABASE_PAYLOAD"
    captured_url: Optional[str] = None
    captured_at: Optional[datetime] = None
    provenance_json: Optional[str] = None
    artifact_readable: Optional[bool] = True
    is_metadata_stub: Optional[bool] = False


class FindingEvidenceCreate(FindingEvidenceBase):
    pass


class FindingEvidenceResponse(FindingEvidenceBase):
    id: str
    target_id: Optional[str] = None
    finding_id: Optional[str] = None
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)

    @field_validator("file_path", mode="after")
    @classmethod
    def sanitize_path(cls, v: Optional[str]) -> Optional[str]:
        return sanitize_file_path(v)


class ValidationResultBase(BaseModel):
    """Validation test outcome schema."""

    status: ValidationStatus = ValidationStatus.UNTESTED
    automated_reproduction: bool = False
    reproduction_output: Optional[str] = None
    tested_at: Optional[datetime] = None
    duration_ms: Optional[int] = None
    error_details: Optional[str] = None


class ValidationResultResponse(ValidationResultBase):
    id: str
    finding_id: str
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class SeverityAssessmentBase(BaseModel):
    """Severity calculation and business impact rating schema."""

    assessed_severity: FindingSeverity
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    justification: Optional[str] = None
    business_impact: Optional[str] = None
    assessed_by: str = "system"


class SeverityAssessmentResponse(SeverityAssessmentBase):
    id: str
    finding_id: str
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class DuplicateRelationshipBase(BaseModel):
    """Deduplication linkage schema."""

    source_finding_id: str
    duplicate_finding_id: str
    relation_type: DuplicateRelationType = DuplicateRelationType.DUPLICATE_OF
    similarity_score: float = 1.0
    notes: Optional[str] = None


class DuplicateRelationshipResponse(DuplicateRelationshipBase):
    id: str
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class FindingBase(BaseModel):
    """
    Standardized Finding core schema. Shared by all audit types.
    """

    audit_type: AuditType = Field(..., description="Audit family (SECURITY, FUNCTIONAL, ACCESSIBILITY, SEO, PERFORMANCE)")
    category: str = Field(..., description="Specific finding category (e.g. XSS, WCAG-1.4.3, LCP-DEGRADATION)")
    title: str = Field(..., min_length=3, max_length=255, description="Brief concise title of the finding")
    description: str = Field(..., description="Detailed description of the issue discovered")
    severity: FindingSeverity = Field(default=FindingSeverity.MEDIUM, description="Normalized severity rating")
    status: FindingStatus = Field(default=FindingStatus.DRAFT, description="Current lifecycle state")

    affected_url: str = Field(..., description="Target URL, endpoint, or resource path where issue exists")
    component_selector: Optional[str] = Field(None, description="DOM selector, query param, or component identifier")

    cvss_score: Optional[float] = Field(None, ge=0.0, le=10.0, description="CVSS v3.1 base score")
    cvss_vector: Optional[str] = Field(None, description="CVSS v3.1 vector string")

    reproduction_steps: Optional[Union[List[str], str]] = Field(None, description="Step-by-step reproduction guide")
    remediation_guidance: Optional[str] = Field(None, description="Prescriptive remediation and fix instructions")
    impact_analysis: Optional[str] = Field(None, description="Realistic technical and business impact")
    raw_details: Optional[Union[Dict[str, Any], str]] = Field(None, description="Raw engine output or JSON-encoded payload")
    engagement_id: Optional[str] = Field(None, description="Associated external engagement ID (ENG-...)")
    severity_justification: Optional[str] = Field(None, description="Explicit justification for severity rating")
    scope_confirmed: Optional[bool] = Field(True, description="Whether finding falls strictly within authorized asset scope")


class FindingCreate(FindingBase):
    """Creation payload for a standardized finding."""

    target_id: str = Field(..., description="Target foreign key UUID")
    investigation_id: Optional[str] = Field(None, description="Associated investigation ID")
    audit_job_id: Optional[str] = Field(None, description="Associated audit execution job ID")


class FindingUpdate(BaseModel):
    """Partial update payload for a standardized finding."""

    category: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[FindingSeverity] = None
    status: Optional[FindingStatus] = None
    affected_url: Optional[str] = None
    component_selector: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    reproduction_steps: Optional[Union[List[str], str]] = None
    remediation_guidance: Optional[str] = None
    impact_analysis: Optional[str] = None
    raw_details: Optional[Union[Dict[str, Any], str]] = None
    engagement_id: Optional[str] = None
    severity_justification: Optional[str] = None
    scope_confirmed: Optional[bool] = None


class FindingReviewUpdate(BaseModel):
    """Reviewer decision, notes, and verification outcome schema."""

    reviewer_decision: Optional[str] = Field(None, description="ACCEPTED, REJECTED, SUPPRESSED, PENDING")
    verification_status: Optional[str] = Field(None, description="OBSERVED, NEEDS_REVIEW, REPRODUCIBLE, VERIFIED, FALSE_POSITIVE, INCONCLUSIVE, RESOLVED")
    reviewer_notes: Optional[str] = Field(None, description="Operator notes and rationale")
    confidence_score: Optional[float] = Field(None, ge=0.0, le=1.0)
    remediation_status: Optional[str] = Field(None, description="OPEN, ACKNOWLEDGED, IN_REMEDIATION, FIX_VERIFIED, CLOSED")
    disclosure_eligible: Optional[bool] = None
    human_verified_by: Optional[str] = Field(None, description="Human operator confirming final status")
    verification_rationale: Optional[str] = Field(None, description="Mandatory technical rationale for VERIFIED or FALSE_POSITIVE")
    expected_behavior: Optional[str] = Field(None, description="Expected compliant behavior")
    actual_behavior: Optional[str] = Field(None, description="Observed behavior on target")
    reproduction_steps: Optional[Union[List[str], str]] = Field(None, description="Minimal non-destructive reproduction steps")
    limitations_notes: Optional[str] = Field(None, description="Verification limitations or edge constraints")


class FindingResponse(FindingBase):
    """Standardized finding response."""

    id: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None
    canonical_defect_id: Optional[str] = None
    execution_id: Optional[str] = None
    first_detected_at: Optional[datetime] = None
    last_observed_at: Optional[datetime] = None
    last_verified_at: Optional[datetime] = None
    verification_method: Optional[str] = None
    verification_status: Optional[str] = None
    confidence_score: Optional[float] = None
    reviewer_decision: Optional[str] = None
    reviewer_notes: Optional[str] = None
    remediation_status: Optional[str] = None
    disclosure_eligible: bool = False
    assessment_domain: Optional[str] = "WEBSITE_QUALITY"
    assessment_mode: Optional[str] = "PASSIVE"
    human_verified_by: Optional[str] = None
    verification_rationale: Optional[str] = None
    expected_behavior: Optional[str] = None
    actual_behavior: Optional[str] = None
    limitations_notes: Optional[str] = None
    manual_review_status: Optional[str] = "NOT_REQUIRED"
    manual_review_decision: Optional[str] = None
    manual_review_by: Optional[str] = None
    manual_review_at: Optional[datetime] = None
    finding_classification: Optional[str] = "CONFIRMED_VULNERABILITY"
    retest_status: Optional[str] = "NOT_RETESTED"
    claimed_remediation_date: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class FindingDetailResponse(FindingResponse):
    """Deep finding response with all associated evidence, validations, and assessments."""

    evidence: List[FindingEvidenceResponse] = []
    validation_results: List[ValidationResultResponse] = []
    severity_assessments: List[SeverityAssessmentResponse] = []
    model_config = ConfigDict(from_attributes=True)

