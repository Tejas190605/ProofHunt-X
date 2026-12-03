"""Data models for Technology Intelligence Audit."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Dict, Any, List


class TechIntelligenceCategory(str, Enum):
    OUTDATED_SOFTWARE = "TECH_OUTDATED_SOFTWARE"
    VERSION_DISCLOSURE = "TECH_VERSION_DISCLOSURE"
    UNSECURED_FRAMEWORK = "TECH_UNSECURED_FRAMEWORK"
    OBSOLETE_LIBRARY = "TECH_OBSOLETE_LIBRARY"


@dataclass
class DetectedTechnology:
    name: str
    category: str  # CMS, Web Server, Framework, Analytics, CDN, Language
    version: Optional[str] = None
    confidence_score: float = 1.0
    detection_source: str = "Header"  # Header, Script, Meta, DOM
    raw_evidence: Optional[str] = None


@dataclass
class TechIntelligenceFindingDraft:
    category: TechIntelligenceCategory
    title: str
    description: str
    severity: str  # HIGH, MEDIUM, LOW, INFO
    affected_url: str
    component_selector: Optional[str] = None
    remediation_guidance: Optional[str] = None
    impact_analysis: Optional[str] = None
    raw_details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TechIntelligenceAuditConfig:
    target_url: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None
    timeout_seconds: float = 20.0
    allow_private_ips: bool = False

