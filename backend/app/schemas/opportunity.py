"""Opportunity Intelligence Schemas."""
from datetime import datetime
from typing import Optional, List, Union
from pydantic import BaseModel, Field, ConfigDict
from app.models.enums import OpportunityStatus, OpportunityCategory, OpportunityRewardType, AuditType


class OpportunityBase(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    target_id: Optional[str] = None
    finding_id: Optional[str] = None
    program_name: Optional[str] = None
    official_url: Optional[str] = None
    program_operator: str = "Direct"
    category: str = OpportunityCategory.RESPONSIBLE_DISCLOSURE.value
    reward_type: str = OpportunityRewardType.UNKNOWN.value

    status: OpportunityStatus = OpportunityStatus.IDENTIFIED
    score: float = Field(default=0.0, ge=0.0, le=100.0)

    reward_availability: bool = False
    estimated_reward_min: float = Field(default=0.0, ge=0.0)
    estimated_reward_max: float = Field(default=0.0, ge=0.0)
    reward_conditions: Optional[str] = None
    recognition_availability: bool = False

    eligibility_requirements: Optional[str] = None
    scope_description: Optional[str] = None
    accepted_categories: Optional[Union[List[str], str]] = None
    disclosure_requirements: Optional[str] = None
    submission_procedure: Optional[str] = None
    contact_channel: Optional[str] = None

    source_evidence: Optional[Union[dict, str]] = None
    last_verified_at: Optional[datetime] = None
    is_verified: bool = False

    # Phase Y: External Organization Engagement & 6-Tier Eligibility
    permitted_vuln_categories: Optional[Union[List[str], str]] = None
    excluded_vuln_categories: Optional[Union[List[str], str]] = None
    safe_harbor_summary: Optional[str] = None
    reporting_instructions: Optional[str] = None
    program_eligibility_class: str = "Unknown eligibility"
    policy_verified_date: Optional[datetime] = None

    rationale: Optional[str] = None
    recommended_audits: Optional[Union[List[AuditType], List[str], str]] = None


class OpportunityCreate(OpportunityBase):
    target_id: str


class OpportunityResearchRequest(BaseModel):
    target_id: str
    finding_id: Optional[str] = None
    check_security_txt: bool = True
    check_website: bool = True
    check_platforms: bool = True
    check_github: bool = True


class OpportunityResponse(OpportunityBase):
    id: str
    target_id: str
    created_at: datetime
    updated_at: datetime
    model_config = ConfigDict(from_attributes=True)


