"""Standardized Finding, Evidence, Validation, Severity, and Duplicate Models."""
import hashlib
from datetime import datetime, timezone
from sqlalchemy import (
    Column,
    String,
    Text,
    Float,
    Integer,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    UniqueConstraint,
    event,
)
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin
from app.models.enums import (
    AuditType,
    FindingSeverity,
    FindingStatus,
    ValidationStatus,
    DuplicateRelationType,
)


class Finding(Base, UUIDMixin, TimestampMixin):
    """
    Standardized Finding entity shared across all investigation modules:
    Security, Functional, Accessibility, SEO, and Performance.
    """

    __tablename__ = "findings"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True, index=True)
    audit_job_id = Column(String(36), ForeignKey("audit_jobs.id", ondelete="SET NULL"), nullable=True, index=True)
    canonical_defect_id = Column(
        String(36),
        ForeignKey("canonical_defects.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    project_id = Column(
        String(36),
        ForeignKey("research_projects.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Core Classification
    audit_type = Column(String(50), default=AuditType.SECURITY.value, nullable=False, index=True)
    category = Column(String(100), nullable=False, index=True)
    title = Column(String(255), nullable=False, index=True)
    description = Column(Text, nullable=False)
    severity = Column(String(50), default=FindingSeverity.MEDIUM.value, nullable=False, index=True)
    status = Column(String(50), default=FindingStatus.DRAFT.value, nullable=False, index=True)

    # Location & Scope
    affected_url = Column(String(1000), nullable=False, index=True)
    component_selector = Column(String(500), nullable=True)  # DOM selector, HTTP endpoint, or param

    # Scoring & Analysis
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(150), nullable=True)
    cvss4_score = Column(Float, nullable=True)
    cvss4_vector = Column(String(150), nullable=True)
    cwe_id = Column(String(50), nullable=True, index=True)
    cwe_name = Column(String(255), nullable=True)
    correlation_group_id = Column(String(36), nullable=True, index=True)
    correlation_type = Column(String(50), nullable=True)
    reproducibility_score = Column(Float, default=1.0, nullable=True)
    reproduction_steps = Column(Text, nullable=True)  # JSON or Markdown steps
    remediation_guidance = Column(Text, nullable=True)
    impact_analysis = Column(Text, nullable=True)
    raw_details = Column(Text, nullable=True)  # JSON-encoded raw engine output

    # Phase R: Verification Lifecycle & Human Audit Trail
    execution_id = Column(String(36), nullable=True, index=True)
    first_detected_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=True)
    last_observed_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=True)
    last_verified_at = Column(DateTime(timezone=True), nullable=True)
    verification_method = Column(String(50), default="STATIC_HTTP", nullable=True)
    verification_status = Column(String(50), default="UNTESTED", nullable=True, index=True)
    confidence_score = Column(Float, default=0.70, nullable=True)
    reviewer_decision = Column(String(50), default="PENDING", nullable=True, index=True)
    reviewer_notes = Column(Text, nullable=True)
    remediation_status = Column(String(50), default="OPEN", nullable=True, index=True)
    disclosure_eligible = Column(Boolean, default=False, nullable=False, index=True)

    # Phase X: Strict Category Separation & Mandatory Human Confirmation
    assessment_domain = Column(String(40), default="WEBSITE_QUALITY", nullable=False, index=True)
    assessment_mode = Column(String(40), default="PASSIVE", nullable=False, index=True)
    human_verified_by = Column(String(120), nullable=True)
    verification_rationale = Column(Text, nullable=True)
    expected_behavior = Column(Text, nullable=True)
    actual_behavior = Column(Text, nullable=True)
    limitations_notes = Column(Text, nullable=True)

    # Phase Y: Empirical Verification Distinction & Evidence Completeness
    verification_stage = Column(String(40), default="OBSERVED", nullable=False, index=True)
    evidence_completeness_score = Column(Float, default=0.0, nullable=False)

    # Phase AA: External Engagement Linkage, Severity Justification & Scope Confirmation
    engagement_id = Column(String(36), ForeignKey("external_engagements.id", ondelete="SET NULL"), nullable=True, index=True)
    severity_justification = Column(Text, nullable=True)
    scope_confirmed = Column(Boolean, default=False, nullable=False, index=True)

    # Phase AB: Finding Classification, Mandatory Manual Review & Retest Tracking
    manual_review_status = Column(String(60), default="NOT_REQUIRED", nullable=True, index=True)
    manual_review_decision = Column(String(60), nullable=True)
    manual_review_by = Column(String(120), nullable=True)
    manual_review_at = Column(DateTime(timezone=True), nullable=True)
    finding_classification = Column(String(60), default="CONFIRMED_VULNERABILITY", nullable=True, index=True)
    retest_status = Column(String(60), default="NOT_RETESTED", nullable=True, index=True)
    claimed_remediation_date = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    target = relationship("Target", back_populates="findings")
    engagement = relationship("ExternalEngagement", backref="findings")
    investigation = relationship("Investigation", back_populates="findings")
    audit_job = relationship("AuditJob", back_populates="findings")
    canonical_defect = relationship(
        "CanonicalDefect",
        back_populates="findings",
        foreign_keys=[canonical_defect_id],
    )

    evidence = relationship(
        "FindingEvidence",
        back_populates="finding",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    validation_results = relationship(
        "ValidationResult",
        back_populates="finding",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    severity_assessments = relationship(
        "SeverityAssessment",
        back_populates="finding",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    duplicate_of_relations = relationship(
        "DuplicateRelationship",
        foreign_keys="DuplicateRelationship.duplicate_finding_id",
        back_populates="duplicate_finding",
        cascade="all, delete-orphan",
    )
    source_for_duplicates = relationship(
        "DuplicateRelationship",
        foreign_keys="DuplicateRelationship.source_finding_id",
        back_populates="source_finding",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        Index("idx_findings_target_audit_status", "target_id", "audit_type", "status"),
        Index("idx_findings_severity_status", "severity", "status"),
    )


@event.listens_for(Finding, "before_insert")
def auto_assign_finding_domain_and_mode(mapper, connection, target):
    """Enforces Category A/B separation and local-lab vs passive mode defaults on insert."""
    audit_val = (target.audit_type or "").upper()
    if audit_val == AuditType.SECURITY.value:
        if not target.assessment_domain or target.assessment_domain == "WEBSITE_QUALITY":
            target.assessment_domain = "SECURITY_RESEARCH"
    else:
        target.assessment_domain = "WEBSITE_QUALITY"

    url_lower = (target.affected_url or "").lower()
    if (
        not target.assessment_mode
        or target.assessment_mode == "PASSIVE"
    ) and ("127.0.0.1" in url_lower or "localhost" in url_lower):
        target.assessment_mode = "CONTROLLED_LAB"


class FindingEvidence(Base, UUIDMixin, TimestampMixin):
    """Evidence artifact attached to a Finding or Target (Screenshot, HAR, HTTP request/response, DOM, Log)."""

    __tablename__ = "finding_evidence"

    finding_id = Column(String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=True, index=True)
    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=True, index=True)
    evidence_type = Column(String(50), nullable=False, index=True)  # SCREENSHOT, FULLPAGE_SCREENSHOT, etc.
    file_path = Column(String(500), nullable=True)
    file_size_bytes = Column(Integer, nullable=True)
    content_type = Column(String(100), nullable=True)
    payload_data = Column(Text, nullable=True)  # Raw body/headers or DOM snapshot
    caption = Column(String(255), nullable=True)
    sha256_hash = Column(String(64), nullable=True)
    integrity_status = Column(String(50), default="INTACT", nullable=False)  # INTACT, CORRUPTED, MISSING
    is_missing = Column(Boolean, default=False, nullable=False)
    last_verified_at = Column(DateTime(timezone=True), nullable=True)

    # Phase X: Evidence Classification, Physical Provenance & Stub Detection
    evidence_class = Column(String(50), default="DATABASE_PAYLOAD", nullable=False, index=True)
    captured_url = Column(String(1000), nullable=True)
    captured_at = Column(DateTime(timezone=True), nullable=True)
    provenance_json = Column(Text, nullable=True)
    artifact_readable = Column(Boolean, default=True, nullable=False)
    is_metadata_stub = Column(Boolean, default=False, nullable=False, index=True)

    # Phase Y: 7-Tier Forensic Classification, Recovery Lineage & Redaction State
    evidence_classification = Column(String(50), default="VERIFIED_ARTIFACT", nullable=False, index=True)
    recovery_source_path = Column(String(500), nullable=True)
    recovery_status = Column(String(50), nullable=True)
    contains_sensitive_data = Column(Boolean, default=False, nullable=False)
    redacted_before_export = Column(Boolean, default=False, nullable=False)

    finding = relationship("Finding", back_populates="evidence")
    target = relationship("Target", backref="evidence")

    __table_args__ = (
        Index("idx_evidence_finding_type", "finding_id", "evidence_type"),
        Index("idx_evidence_target_type", "target_id", "evidence_type"),
    )


@event.listens_for(FindingEvidence, "before_insert")
@event.listens_for(FindingEvidence, "before_update")
def auto_compute_evidence_sha256(mapper, connection, target):
    """Enforces 100% cryptographic SHA-256 evidence integrity and metadata-stub classification."""
    import json as _json
    from pathlib import Path as _Path

    if not target.sha256_hash and target.payload_data:
        target.sha256_hash = hashlib.sha256(target.payload_data.encode("utf-8")).hexdigest()
        if not target.integrity_status or target.integrity_status == "INTACT":
            target.integrity_status = "VERIFIED"

    # Classify evidence provenance class & metadata-stub honesty automatically
    if target.file_path:
        ev_type_upper = (target.evidence_type or "").upper()
        if not target.evidence_class or target.evidence_class == "DATABASE_PAYLOAD":
            target.evidence_class = "PHYSICAL_SCREENSHOT" if "SCREENSHOT" in ev_type_upper else "BROWSER_RENDERED"
        p = _Path(target.file_path)
        target.artifact_readable = p.exists() and p.is_file() and p.stat().st_size > 0
        target.is_metadata_stub = False
    elif target.payload_data:
        ev_type_upper = (target.evidence_type or "").upper()
        if not target.evidence_class or target.evidence_class == "DATABASE_PAYLOAD":
            if "HTTP" in ev_type_upper:
                target.evidence_class = "HTTP_RESPONSE"
            else:
                target.evidence_class = "DATABASE_PAYLOAD"
        is_stub = False
        try:
            parsed = _json.loads(target.payload_data)
            if isinstance(parsed, dict) and parsed and set(parsed.keys()).issubset({"detection_method", "confidence_score", "engine"}):
                is_stub = True
        except Exception:
            pass
        target.is_metadata_stub = is_stub
        target.artifact_readable = not is_stub


class ValidationResult(Base, UUIDMixin, TimestampMixin):
    """Reproducibility and verification result for a Finding."""

    __tablename__ = "validation_results"

    finding_id = Column(String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String(50), default=ValidationStatus.UNTESTED.value, nullable=False, index=True)
    automated_reproduction = Column(Boolean, default=False, nullable=False)
    reproduction_output = Column(Text, nullable=True)
    tested_at = Column(DateTime, nullable=True)
    duration_ms = Column(Integer, nullable=True)
    error_details = Column(Text, nullable=True)

    finding = relationship("Finding", back_populates="validation_results")


class DuplicateRelationship(Base, UUIDMixin, TimestampMixin):
    """Tracks deduplication, clustering, and duplicate links between Findings."""

    __tablename__ = "duplicate_relationships"

    source_finding_id = Column(String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    duplicate_finding_id = Column(String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    relation_type = Column(String(50), default=DuplicateRelationType.DUPLICATE_OF.value, nullable=False)
    similarity_score = Column(Float, default=1.0, nullable=False)
    notes = Column(Text, nullable=True)

    source_finding = relationship("Finding", foreign_keys=[source_finding_id], back_populates="source_for_duplicates")
    duplicate_finding = relationship("Finding", foreign_keys=[duplicate_finding_id], back_populates="duplicate_of_relations")

    __table_args__ = (
        UniqueConstraint("source_finding_id", "duplicate_finding_id", name="uq_duplicate_pair"),
        Index("idx_duplicate_relation_type", "relation_type"),
    )


class SeverityAssessment(Base, UUIDMixin, TimestampMixin):
    """Detailed severity calculation and business impact rating for a Finding."""

    __tablename__ = "severity_assessments"

    finding_id = Column(String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    assessed_severity = Column(String(50), nullable=False, index=True)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(150), nullable=True)
    justification = Column(Text, nullable=True)
    business_impact = Column(Text, nullable=True)
    assessed_by = Column(String(100), default="system", nullable=False)

    finding = relationship("Finding", back_populates="severity_assessments")

