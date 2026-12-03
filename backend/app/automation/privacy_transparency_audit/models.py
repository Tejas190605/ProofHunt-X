"""Data models for Privacy and Business Transparency Audit."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Dict, Any, List


class PrivacyTransparencyCategory(str, Enum):
    MISSING_PRIVACY_POLICY = "PRIVACY_MISSING_PRIVACY_POLICY"
    MISSING_TERMS_OF_SERVICE = "PRIVACY_MISSING_TERMS_OF_SERVICE"
    MISSING_COOKIE_DISCLOSURE = "PRIVACY_MISSING_COOKIE_DISCLOSURE"
    MISSING_GRIEVANCE_OFFICER = "PRIVACY_MISSING_GRIEVANCE_OFFICER"
    MISSING_PHYSICAL_ADDRESS = "PRIVACY_MISSING_PHYSICAL_ADDRESS"
    INSECURE_FORM_TRANSMISSION = "PRIVACY_INSECURE_FORM_TRANSMISSION"


@dataclass
class PrivacyTransparencyFindingDraft:
    category: PrivacyTransparencyCategory
    title: str
    description: str
    severity: str  # HIGH, MEDIUM, LOW, INFO
    affected_url: str
    component_selector: Optional[str] = None
    remediation_guidance: Optional[str] = None
    impact_analysis: Optional[str] = None
    raw_details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PrivacyTransparencyAuditConfig:
    target_url: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None
    timeout_seconds: float = 20.0
    allow_private_ips: bool = False

