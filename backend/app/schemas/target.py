"""Target Management Schemas."""
from datetime import datetime
from typing import Optional, List, Dict, Any, Union
from pydantic import BaseModel, Field, ConfigDict
from app.models.enums import TargetStatus, TargetPriority, ScopeType


class TargetTechnologyBase(BaseModel):
    name: str
    category: Optional[str] = None
    version: Optional[str] = None
    confidence_score: float = 1.0
    detection_source: Optional[str] = None
    raw_metadata: Optional[str] = None


class TargetTechnologyCreate(TargetTechnologyBase):
    pass


class TargetTechnologyResponse(TargetTechnologyBase):
    id: str
    target_id: str
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class TargetBase(BaseModel):
    name: str = Field(..., min_length=2, max_length=255)
    domain: str = Field(..., min_length=3, max_length=255)
    url: Optional[str] = None
    website_title: Optional[str] = None
    cms: Optional[str] = None
    category: Optional[str] = None
    tags: Optional[str] = None
    priority: TargetPriority = TargetPriority.MEDIUM
    organization: Optional[str] = None
    status: TargetStatus = TargetStatus.ACTIVE
    description: Optional[str] = None
    notes: Optional[str] = None
    scope_type: ScopeType = ScopeType.IN_SCOPE
    scope_rules: Optional[str] = None
    rate_limit_per_min: int = Field(default=60, ge=1, le=1000)
    last_investigated_at: Optional[datetime] = None
    custom_headers: Optional[Union[Dict[str, str], str]] = None
    metadata_json: Optional[Union[Dict[str, Any], str]] = None

    # Phase S: Authorization & Scope Governance
    authorization_status: Optional[str] = "UNAUTHORIZED_PASSIVE_ONLY"
    in_scope_paths: Optional[str] = None
    out_of_scope_paths: Optional[str] = None
    allowed_ports: Optional[str] = "80,443"
    permitted_methods: Optional[str] = None
    prohibited_actions: Optional[str] = None
    authorized_from: Optional[datetime] = None
    authorized_until: Optional[datetime] = None
    operator_approval_status: Optional[str] = "APPROVED"
    operator_notes: Optional[str] = None
    authorization_checklist_json: Optional[str] = None
    human_approved_by: Optional[str] = None
    human_approved_at: Optional[datetime] = None
    written_authorization_ref: Optional[str] = None
    emergency_stop_contact: Optional[str] = None
    default_engagement_class: Optional[str] = "WEBSITE_QUALITY"
    authorization_classification: Optional[str] = "PASSIVE_ASSESSMENT_ALLOWED"
    policy_verified_at: Optional[datetime] = None
    policy_content_hash: Optional[str] = None
    policy_change_detected: Optional[bool] = False
    safe_harbor_excerpt: Optional[str] = None
    authorization_evidence_path: Optional[str] = None


class TargetCreate(TargetBase):
    probe_on_create: Optional[bool] = Field(default=False, description="Automatically retrieve initial metadata and tech")


class TargetUpdate(BaseModel):
    name: Optional[str] = None
    domain: Optional[str] = None
    url: Optional[str] = None
    website_title: Optional[str] = None
    cms: Optional[str] = None
    category: Optional[str] = None
    tags: Optional[str] = None
    priority: Optional[TargetPriority] = None
    organization: Optional[str] = None
    status: Optional[TargetStatus] = None
    description: Optional[str] = None
    notes: Optional[str] = None
    scope_type: Optional[ScopeType] = None
    scope_rules: Optional[str] = None
    rate_limit_per_min: Optional[int] = None
    last_investigated_at: Optional[datetime] = None
    custom_headers: Optional[Union[Dict[str, str], str]] = None
    metadata_json: Optional[Union[Dict[str, Any], str]] = None

    # Phase S Authorization fields
    authorization_status: Optional[str] = None
    in_scope_paths: Optional[str] = None
    out_of_scope_paths: Optional[str] = None
    allowed_ports: Optional[str] = None
    permitted_methods: Optional[str] = None
    prohibited_actions: Optional[str] = None
    authorized_from: Optional[datetime] = None
    authorized_until: Optional[datetime] = None
    operator_approval_status: Optional[str] = None
    operator_notes: Optional[str] = None


class TargetAuthorizationUpdate(BaseModel):
    authorization_status: Optional[str] = None
    in_scope_paths: Optional[Union[List[str], str]] = None
    out_of_scope_paths: Optional[Union[List[str], str]] = None
    allowed_ports: Optional[str] = None
    permitted_methods: Optional[List[str]] = None
    prohibited_actions: Optional[List[str]] = None
    authorized_from: Optional[datetime] = None
    authorized_until: Optional[datetime] = None
    operator_approval_status: Optional[str] = None
    operator_notes: Optional[str] = None
    metadata_json: Optional[Union[Dict[str, Any], str]] = None
    written_authorization_ref: Optional[str] = None
    emergency_stop_contact: Optional[str] = None
    default_engagement_class: Optional[str] = None


class TargetApprovalChecklistRequest(BaseModel):
    """Explicit Human-Reviewed External Engagement Approval Checklist (Phase X Workstream B)."""

    approved_by: str = Field(..., min_length=2, description="Human operator approving active/external engagement")
    written_authorization_ref: str = Field(..., min_length=3, description="Signed consent ref or verified VDP URL + snapshot ID")
    emergency_stop_contact: Optional[str] = Field(None, description="Verified owner escalation/halt contact")
    engagement_class: str = Field(default="SECURITY_RESEARCH", description="SECURITY_RESEARCH or WEBSITE_QUALITY")
    authorization_status: Optional[str] = Field(None, description="AUTHORIZED_OWNED, AUTHORIZED_WRITTEN_CONSENT, or AUTHORIZED_VDP_POLICY")
    scope_verified: bool = False
    vdp_safe_harbor_checked: bool = False
    rate_limit_confirmed: bool = False
    excluded_paths_reviewed: bool = False
    non_destructive_pledge: bool = False
    reporting_channel_verified: bool = False
    emergency_stop_defined: bool = False
    candidate_program_url: Optional[str] = None
    notes: Optional[str] = None


class TargetAuthorizationOnboardRequest(BaseModel):
    """Phase Y full target authorization onboarding payload with 7-tier classification & scope."""

    authorization_classification: str
    approved_by: Optional[str] = None
    written_authorization_ref: Optional[str] = None
    emergency_stop_contact: Optional[str] = None
    scope_type: Optional[str] = None
    in_scope_assets: Optional[Union[List[str], str]] = None
    out_of_scope_assets: Optional[Union[List[str], str]] = None
    permitted_methods: Optional[List[str]] = None
    prohibited_actions: Optional[List[str]] = None
    authorized_from: Optional[datetime] = None
    authorized_until: Optional[datetime] = None
    safe_harbor: Optional[bool] = None
    safe_harbor_excerpt: Optional[str] = None
    policy_url: Optional[str] = None
    policy_text: Optional[str] = None
    policy_content_hash: Optional[str] = None
    authorization_evidence_path: Optional[str] = None
    checklist: Optional[Dict[str, bool]] = None
    notes: Optional[str] = None


class PolicyHashCheckRequest(BaseModel):
    policy_text: str = Field(..., min_length=10)
    actor: str = "policy_monitor"


class TargetResponse(TargetBase):
    id: str
    created_at: datetime
    updated_at: datetime
    technologies: List[TargetTechnologyResponse] = []
    investigation_count: int = 0
    finding_count: int = 0

    model_config = ConfigDict(from_attributes=True)


class TargetAnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=3, description="Website URL or domain to probe")
    probe_security_txt: bool = Field(default=True, description="Probe for RFC 9116 security.txt")


class TargetImportRequest(BaseModel):
    content: str = Field(..., min_length=3, description="CSV or plain text containing target URLs")
    format_type: str = Field(default="AUTO", description="'CSV', 'TXT', or 'AUTO'")
    default_category: Optional[str] = None
    default_tags: Optional[str] = None
    default_priority: TargetPriority = TargetPriority.MEDIUM
    probe_metadata: bool = Field(default=False, description="Whether to probe metadata on import")

