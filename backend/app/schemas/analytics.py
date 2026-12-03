"""Analytics Schemas for ProofHunt X."""
from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class TargetFindingBreakdown(BaseModel):
    target_id: str
    target_name: str
    target_domain: str
    investigation_count: int = 0
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0


class TargetAnalytics(BaseModel):
    websites_investigated_count: int = 0
    total_targets_count: int = 0
    most_investigated_domains: List[Dict[str, Any]] = []
    investigation_frequency: List[Dict[str, Any]] = []  # timeline grouped by month/week
    findings_per_website: List[TargetFindingBreakdown] = []


class FindingAnalytics(BaseModel):
    total_findings: int = 0
    findings_by_category: Dict[str, int] = {}
    findings_by_severity: Dict[str, int] = {}
    findings_by_audit_type: Dict[str, int] = {}
    validated_count: int = 0
    false_positive_count: int = 0
    validation_rate_pct: float = 0.0
    duplicate_count: int = 0
    duplicate_rate_pct: float = 0.0
    confidence_distribution: Dict[str, int] = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }


class OpportunityAnalytics(BaseModel):
    total_opportunities: int = 0
    websites_with_bounties: int = 0
    websites_with_recognition: int = 0
    websites_with_general_reporting: int = 0
    verified_opportunities_count: int = 0
    unverified_opportunities_count: int = 0
    verification_rate_pct: float = 0.0
    opportunities_by_category: Dict[str, int] = {}
    opportunities_by_operator: Dict[str, int] = {}


class SubmissionAnalytics(BaseModel):
    total_submissions: int = 0
    reports_submitted: int = 0
    accepted_count: int = 0
    rejected_count: int = 0
    acknowledged_count: int = 0
    awaiting_response_count: int = 0
    acceptance_rate_pct: float = 0.0
    rejection_rate_pct: float = 0.0
    response_rate_pct: float = 0.0
    average_response_time_hours: Optional[float] = None
    submissions_by_status: Dict[str, int] = {}
    submissions_by_method: Dict[str, int] = {}


class RewardAnalytics(BaseModel):
    confirmed_rewards_total_usd: float = 0.0
    confirmed_rewards_count: int = 0
    pending_rewards_total_usd: float = 0.0
    pending_rewards_count: int = 0
    recognition_received_count: int = 0
    reward_distribution_by_program: List[Dict[str, Any]] = []
    reward_distribution_by_type: Dict[str, int] = {}


class FullAnalyticsOverview(BaseModel):
    generated_at: str
    filter_applied: Dict[str, Any] = {}
    target_analytics: TargetAnalytics
    finding_analytics: FindingAnalytics
    opportunity_analytics: OpportunityAnalytics
    submission_analytics: SubmissionAnalytics
    reward_analytics: RewardAnalytics


class TargetComparisonData(BaseModel):
    target_a: Dict[str, Any]
    target_b: Dict[str, Any]
    comparison_summary: Dict[str, Any]

