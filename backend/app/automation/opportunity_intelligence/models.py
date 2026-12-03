"""
Opportunity Intelligence Models & Data Structures.
Defines schemas for researching and classifying disclosure and recognition channels.
"""
from enum import Enum
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field
from app.models.enums import OpportunityCategory, OpportunityRewardType


class ProgramOperator(str, Enum):
    DIRECT = "Direct / Self-Hosted"
    HACKERONE = "HackerOne"
    BUGCROWD = "Bugcrowd"
    INTIGRITI = "Intigriti"
    YESWEHACK = "YesWeHack"
    OPEN_BUG_BOUNTY = "Open Bug Bounty"
    GITHUB = "GitHub Security Advisories"
    OTHER = "Other Third-Party"


class OpportunityResearchConfig(BaseModel):
    """Configuration for running Opportunity Intelligence research."""
    target_id: str
    target_url: str
    finding_id: Optional[str] = None
    check_security_txt: bool = True
    check_website: bool = True
    check_platforms: bool = True
    check_github: bool = True
    timeout_seconds: float = 6.0


class OpportunityDraft(BaseModel):
    """Normalized draft representation of a discovered reporting or reward opportunity."""
    title: str
    program_name: str
    official_url: str
    program_operator: str = ProgramOperator.DIRECT.value
    category: OpportunityCategory
    reward_type: OpportunityRewardType
    reward_availability: bool = False
    estimated_reward_min: float = 0.0
    estimated_reward_max: float = 0.0
    reward_conditions: Optional[str] = None
    recognition_availability: bool = False
    eligibility_requirements: Optional[str] = None
    scope_description: Optional[str] = None
    accepted_categories: Optional[List[str]] = Field(default_factory=list)
    disclosure_requirements: Optional[str] = None
    submission_procedure: Optional[str] = None
    contact_channel: Optional[str] = None
    source_evidence: Dict[str, Any] = Field(default_factory=dict)
    confidence_score: float = Field(default=0.8, ge=0.0, le=1.0)
    is_verified: bool = False

