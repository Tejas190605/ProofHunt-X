"""Data models for Content Quality Audit."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Dict, Any, List


class ContentQualityCategory(str, Enum):
    PLACEHOLDER_TEXT = "CONTENT_PLACEHOLDER_TEXT"
    OUTDATED_COPYRIGHT = "CONTENT_OUTDATED_COPYRIGHT"
    DUPLICATE_PARAGRAPHS = "CONTENT_DUPLICATE_PARAGRAPHS"
    BROKEN_INTERNAL_ANCHOR = "CONTENT_BROKEN_INTERNAL_ANCHOR"
    GENERIC_ALT_TEXT = "CONTENT_GENERIC_ALT_TEXT"


@dataclass
class ContentQualityFindingDraft:
    category: ContentQualityCategory
    title: str
    description: str
    severity: str  # HIGH, MEDIUM, LOW, INFO
    affected_url: str
    component_selector: Optional[str] = None
    remediation_guidance: Optional[str] = None
    impact_analysis: Optional[str] = None
    raw_details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ContentQualityAuditConfig:
    target_url: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None
    timeout_seconds: float = 20.0
    allow_private_ips: bool = False

