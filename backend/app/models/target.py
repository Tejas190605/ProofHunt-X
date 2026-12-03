"""Target Management and Contact Intelligence Database Models."""
from sqlalchemy import Column, String, Text, Boolean, Integer, Float, ForeignKey, Index, DateTime
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin
from app.models.enums import TargetStatus, TargetPriority, ScopeType, ContactType


class Target(Base, UUIDMixin, TimestampMixin):
    """Target organization or domain under research."""

    __tablename__ = "targets"

    name = Column(String(255), nullable=False, index=True)
    domain = Column(String(255), nullable=False, unique=True, index=True)
    url = Column(String(500), nullable=True)
    website_title = Column(String(255), nullable=True)
    cms = Column(String(100), nullable=True)
    category = Column(String(100), nullable=True, index=True)
    tags = Column(String(255), nullable=True)
    priority = Column(String(20), default=TargetPriority.MEDIUM.value, nullable=False, index=True)
    organization = Column(String(255), nullable=True)
    status = Column(String(50), default=TargetStatus.ACTIVE.value, nullable=False, index=True)
    description = Column(Text, nullable=True)
    notes = Column(Text, nullable=True)
    scope_type = Column(String(50), default=ScopeType.IN_SCOPE.value, nullable=False)
    scope_rules = Column(Text, nullable=True)
    rate_limit_per_min = Column(Integer, default=60, nullable=False)
    last_investigated_at = Column(DateTime(timezone=True), nullable=True)
    custom_headers = Column(Text, nullable=True)  # JSON-encoded dictionary
    metadata_json = Column(Text, nullable=True)   # JSON-encoded dictionary

    # Phase S: Authorization Governance & Scope Management
    authorization_status = Column(String(50), default="UNAUTHORIZED_PASSIVE_ONLY", nullable=False, index=True)
    in_scope_paths = Column(Text, nullable=True)
    out_of_scope_paths = Column(Text, nullable=True)
    allowed_ports = Column(String(255), default="80,443", nullable=True)
    permitted_methods = Column(Text, nullable=True)   # JSON list
    prohibited_actions = Column(Text, nullable=True)  # JSON list
    authorized_from = Column(DateTime(timezone=True), nullable=True)
    authorized_until = Column(DateTime(timezone=True), nullable=True)
    operator_approval_status = Column(String(50), default="PENDING_REVIEW", nullable=False, index=True)
    operator_notes = Column(Text, nullable=True)

    # Phase X: Human-Reviewed Engagement Approval & Governance Sign-off
    authorization_checklist_json = Column(Text, nullable=True)
    human_approved_by = Column(String(120), nullable=True)
    human_approved_at = Column(DateTime(timezone=True), nullable=True)
    written_authorization_ref = Column(String(255), nullable=True)
    emergency_stop_contact = Column(String(255), nullable=True)
    default_engagement_class = Column(String(40), default="WEBSITE_QUALITY", nullable=False)

    # Phase Y: Granular 7-Tier Authorization Readiness & Policy Change Monitoring
    authorization_classification = Column(
        String(60), default="PASSIVE_ASSESSMENT_ALLOWED", nullable=False, index=True
    )
    policy_verified_at = Column(DateTime(timezone=True), nullable=True)
    policy_content_hash = Column(String(64), nullable=True)
    policy_change_detected = Column(Boolean, default=False, nullable=False)
    permitted_testing_methods_json = Column(Text, nullable=True)
    prohibited_testing_methods_json = Column(Text, nullable=True)
    safe_harbor_excerpt = Column(Text, nullable=True)
    authorization_evidence_path = Column(String(500), nullable=True)

    # Company Disclosure & Outreach Manager
    company_id = Column(String(36), ForeignKey("company_profiles.id", ondelete="SET NULL"), nullable=True, index=True)

    # Relationships
    company = relationship("CompanyProfile", back_populates="targets")
    technologies = relationship(
        "TargetTechnology",
        back_populates="target",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    investigations = relationship(
        "Investigation",
        back_populates="target",
        cascade="all, delete-orphan",
    )
    findings = relationship(
        "Finding",
        back_populates="target",
        cascade="all, delete-orphan",
    )
    opportunities = relationship(
        "Opportunity",
        back_populates="target",
        cascade="all, delete-orphan",
    )
    contact_channels = relationship(
        "ContactChannel",
        back_populates="target",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    disclosure_policies = relationship(
        "DisclosurePolicy",
        back_populates="target",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    reports = relationship(
        "Report",
        back_populates="target",
        cascade="all, delete-orphan",
    )
    submissions = relationship(
        "Submission",
        back_populates="target",
        cascade="all, delete-orphan",
    )
    activity_history = relationship(
        "ActivityHistory",
        back_populates="target",
        cascade="all, delete-orphan",
    )
    canonical_defects = relationship(
        "CanonicalDefect",
        back_populates="target",
        cascade="all, delete-orphan",
    )
    operator_workflow_state = relationship(
        "OperatorWorkflowState",
        back_populates="target",
        uselist=False,
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        Index("idx_targets_domain_status", "domain", "status"),
        Index("idx_targets_category_priority", "category", "priority"),
    )


class TargetTechnology(Base, UUIDMixin, TimestampMixin):
    """Detected technologies, frameworks, and servers on a Target."""

    __tablename__ = "target_technologies"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(100), nullable=False, index=True)
    category = Column(String(100), nullable=True)  # e.g., Web Server, CMS, CDN, JS Framework
    version = Column(String(50), nullable=True)
    confidence_score = Column(Float, default=1.0, nullable=False)
    detection_source = Column(String(100), nullable=True)  # e.g., Header, Sitemaps, DOM Inspection
    raw_metadata = Column(Text, nullable=True)  # JSON-encoded string

    target = relationship("Target", back_populates="technologies")

    __table_args__ = (
        Index("idx_target_tech_name", "target_id", "name"),
    )


class DisclosurePolicy(Base, UUIDMixin, TimestampMixin):
    """Vulnerability Disclosure Policy (VDP) and Safe Harbor guidelines."""

    __tablename__ = "disclosure_policies"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    policy_url = Column(String(500), nullable=True)
    security_txt_url = Column(String(500), nullable=True)
    safe_harbor = Column(Boolean, default=False, nullable=False)
    bounty_offered = Column(Boolean, default=False, nullable=False)
    hall_of_fame = Column(Boolean, default=False, nullable=False)
    guidelines = Column(Text, nullable=True)
    out_of_scope_text = Column(Text, nullable=True)
    response_sla_days = Column(Integer, default=30, nullable=False)
    # Phase Y: Structured Asset Scope, Methods & Policy Hash Monitoring
    in_scope_assets_json = Column(Text, nullable=True)
    out_of_scope_assets_json = Column(Text, nullable=True)
    permitted_methods_json = Column(Text, nullable=True)
    prohibited_methods_json = Column(Text, nullable=True)
    policy_content_hash = Column(String(64), nullable=True)
    policy_verified_at = Column(DateTime(timezone=True), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    policy_change_detected = Column(Boolean, default=False, nullable=False)

    target = relationship("Target", back_populates="disclosure_policies")


class ContactChannel(Base, UUIDMixin, TimestampMixin):
    """Verified communication and disclosure channels for a Target."""

    __tablename__ = "contact_channels"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    contact_type = Column(String(50), default=ContactType.EMAIL.value, nullable=False)
    destination = Column(String(255), nullable=False)  # email, form URL, platform link
    pgp_key_url = Column(String(500), nullable=True)
    is_primary = Column(Boolean, default=False, nullable=False)
    source_url = Column(String(500), nullable=True)  # Public URL where contact was discovered
    is_verified = Column(Boolean, default=False, nullable=False)  # Verified existence
    verification_notes = Column(Text, nullable=True)  # Verification method & evidence
    last_verified_at = Column(DateTime, nullable=True)
    notes = Column(Text, nullable=True)

    target = relationship("Target", back_populates="contact_channels")

    __table_args__ = (
        Index("idx_contact_target_type", "target_id", "contact_type"),
    )

