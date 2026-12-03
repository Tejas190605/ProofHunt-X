"""
ProofHunt X — Phase T Schemas: Investigation Intelligence, Website Change & Outcomes.
"""
from typing import Dict, Any, List, Optional
from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict


# ---------------------------------------------------------------------------
# Workstream A: Investigation Intelligence & Queue
# ---------------------------------------------------------------------------
class FindingQueueItem(BaseModel):
    finding_id: str
    target_id: str
    target_domain: str
    target_name: str
    title: str
    audit_type: str
    category: str
    severity: str
    confidence_score: float
    verification_status: str
    remediation_status: str
    affected_url: str
    evidence_count: int
    has_reproducible_evidence: bool
    priority_score: float
    first_detected_at: Optional[datetime] = None
    last_observed_at: Optional[datetime] = None
    days_since_detected: int = 0
    recommendation: str
    root_cause_tag: Optional[str] = None


class InvestigationQueueLane(BaseModel):
    lane_id: str
    title: str
    description: str
    count: int
    items: List[FindingQueueItem]


class InvestigationQueueOut(BaseModel):
    total_queue_items: int
    generated_at: datetime
    lanes: Dict[str, InvestigationQueueLane]


class RootCauseClusterItem(BaseModel):
    cluster_id: str
    cluster_name: str
    root_cause_type: str
    target_count: int
    finding_count: int
    sample_targets: List[str]
    representative_findings: List[str]
    systemic_remediation: str
    aggregate_severity: str


class RootCauseClustersOut(BaseModel):
    total_clusters: int
    clusters: List[RootCauseClusterItem]


# ---------------------------------------------------------------------------
# Workstream B: Website Change Intelligence & Snapshots
# ---------------------------------------------------------------------------
class WebsiteSnapshotOut(BaseModel):
    id: str
    target_id: str
    target_domain: Optional[str] = None
    snapshot_timestamp: datetime
    http_status: Optional[int]
    final_url: Optional[str]
    page_title: Optional[str]
    security_headers_hash: Optional[str]
    robots_txt_hash: Optional[str]
    security_txt_hash: Optional[str]
    sitemap_url: Optional[str]
    content_hash: Optional[str]
    findings_count: int
    notes: Optional[str]

    model_config = ConfigDict(from_attributes=True)


class WebsiteChangeEventOut(BaseModel):
    id: str
    target_id: str
    target_domain: Optional[str] = None
    snapshot_id: Optional[str]
    event_type: str
    category: str
    severity: str
    previous_value: Optional[str]
    current_value: Optional[str]
    description: str
    detected_at: datetime
    is_reviewed: bool
    reviewer_notes: Optional[str]

    model_config = ConfigDict(from_attributes=True)


class WebsiteChangeTimelineOut(BaseModel):
    target_id: str
    target_domain: str
    total_snapshots: int
    total_change_events: int
    snapshots: List[WebsiteSnapshotOut]
    change_events: List[WebsiteChangeEventOut]


# ---------------------------------------------------------------------------
# Workstream E: Organization Intelligence Dossier
# ---------------------------------------------------------------------------
class OrganizationContactItem(BaseModel):
    contact_id: Optional[str] = None
    contact_type: str
    destination: str
    is_primary: bool
    is_verified: bool
    source_url: Optional[str] = None
    verification_source: str
    discovery_date: Optional[datetime] = None
    reporting_instructions: Optional[str] = None
    pgp_key_url: Optional[str] = None


class OrganizationDossierOut(BaseModel):
    target_id: str
    organization_name: str
    domain: str
    website_title: Optional[str] = None
    category: Optional[str] = None
    has_security_txt: bool
    security_txt_url: Optional[str] = None
    has_vdp_policy: bool
    policy_url: Optional[str] = None
    safe_harbor: bool
    bounty_offered: bool
    hall_of_fame: bool
    response_sla_days: int
    contacts: List[OrganizationContactItem]
    verified_contacts_count: int
    total_contacts_count: int


# ---------------------------------------------------------------------------
# Workstream F & G: Analytics & Outcomes
# ---------------------------------------------------------------------------
class OutcomeMetricBreakdown(BaseModel):
    total_disclosures: int
    draft_count: int
    pending_approval_count: int
    submitted_count: int
    acknowledged_count: int
    in_remediation_count: int
    fixed_count: int
    closed_count: int
    acknowledgement_rate_pct: float
    confirmed_remediation_rate_pct: float
    average_days_to_acknowledgement: float
    average_days_to_resolution: float


class InvestigationAnalyticsOut(BaseModel):
    total_targets: int
    investigated_targets: int
    total_findings: int
    verified_findings: int
    inconclusive_findings: int
    stale_findings: int
    false_positives: int
    evidence_completeness_pct: float
    total_evidence_records: int
    average_investigation_duration_sec: float
    outcomes: OutcomeMetricBreakdown
    findings_by_severity: Dict[str, int]
    findings_by_audit_type: Dict[str, int]
