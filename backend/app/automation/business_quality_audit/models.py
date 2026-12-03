"""Data models for Business Website Quality Audit."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Dict, Any, List


class BusinessQualityCategory(str, Enum):
    INCOMPLETE_CONTACT_INFO = "BIZ_INCOMPLETE_CONTACT_INFO"
    MISSING_BUSINESS_HOURS = "BIZ_MISSING_BUSINESS_HOURS"
    PRICING_OPACITY = "BIZ_PRICING_OPACITY"
    ABSENT_CUSTOMER_SUPPORT = "BIZ_ABSENT_CUSTOMER_SUPPORT"
    LACK_OF_TRUST_SIGNALS = "BIZ_LACK_OF_TRUST_SIGNALS"


@dataclass
class BusinessQualityFindingDraft:
    category: BusinessQualityCategory
    title: str
    description: str
    severity: str  # HIGH, MEDIUM, LOW, INFO
    affected_url: str
    component_selector: Optional[str] = None
    remediation_guidance: Optional[str] = None
    impact_analysis: Optional[str] = None
    raw_details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class BusinessQualityAuditConfig:
    target_url: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None
    timeout_seconds: float = 20.0
    allow_private_ips: bool = False

