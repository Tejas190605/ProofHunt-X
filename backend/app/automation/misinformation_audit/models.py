"""Data models for Misinformation and Fact-Checking Engine."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Dict, Any, List
from app.models.enums import FactCheckVerdict


class MisinformationCategory(str, Enum):
    UNVERIFIED_REGULATORY_CLAIM = "FACT_UNVERIFIED_REGULATORY_CLAIM"
    HYPERBOLIC_SUPERLATIVE = "FACT_HYPERBOLIC_SUPERLATIVE"
    UNSUBSTANTIATED_METRIC = "FACT_UNSUBSTANTIATED_METRIC"
    MISLEADING_ENDORSEMENT = "FACT_MISLEADING_ENDORSEMENT"
    CONTRADICTORY_POLICY = "FACT_CONTRADICTORY_POLICY"


@dataclass
class FactCheckClaim:
    claim_text: str
    context_sentence: str
    verdict: FactCheckVerdict
    category: MisinformationCategory
    confidence_score: float = 0.85
    suggested_citation: Optional[str] = None
    verification_source: Optional[str] = None


@dataclass
class MisinformationFindingDraft:
    category: MisinformationCategory
    title: str
    description: str
    severity: str  # HIGH, MEDIUM, LOW, INFO
    affected_url: str
    component_selector: Optional[str] = None
    remediation_guidance: Optional[str] = None
    impact_analysis: Optional[str] = None
    raw_details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MisinformationAuditConfig:
    target_url: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None
    timeout_seconds: float = 20.0
    allow_private_ips: bool = False

