"""Company Disclosure & Outreach Manager Database Models."""
from datetime import datetime, timezone
from sqlalchemy import (
    Column,
    String,
    Text,
    Boolean,
    Integer,
    Float,
    ForeignKey,
    Index,
    DateTime,
)
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin


class CompanyProfile(Base, UUIDMixin, TimestampMixin):
    """Structured company profile representing the organization responsible for targets."""

    __tablename__ = "company_profiles"

    name = Column(String(255), nullable=False, index=True)
    domain = Column(String(255), nullable=False, unique=True, index=True)
    website_url = Column(String(500), nullable=True)
    industry = Column(String(100), nullable=True, index=True)
    country = Column(String(100), nullable=True)
    description = Column(Text, nullable=True)
    classification = Column(String(50), default="GENERAL_BUSINESS", nullable=False, index=True)

    # Verification & Public Links
    official_contact_url = Column(String(500), nullable=True)
    security_policy_url = Column(String(500), nullable=True)
    security_txt_url = Column(String(500), nullable=True)
    bounty_platform_url = Column(String(500), nullable=True)
    privacy_policy_url = Column(String(500), nullable=True)
    accessibility_statement_url = Column(String(500), nullable=True)

    # Research Lifecycle Status
    research_status = Column(String(50), default="DISCOVERED", nullable=False, index=True)
    is_verified = Column(Boolean, default=False, nullable=False)
    verification_source = Column(String(255), nullable=True)
    last_verified_at = Column(DateTime(timezone=True), nullable=True)
    notes = Column(Text, nullable=True)

    # Relationships
    targets = relationship("Target", back_populates="company")
    contacts = relationship("CompanyContact", back_populates="company", cascade="all, delete-orphan", lazy="selectin")
    campaigns = relationship("OutreachCampaign", back_populates="company", cascade="all, delete-orphan")
    reports = relationship("OutreachReport", back_populates="company", cascade="all, delete-orphan")
    recognitions = relationship("OutreachRecognitionRecord", back_populates="company", cascade="all, delete-orphan")
    rewards = relationship("OutreachRewardRecord", back_populates="company", cascade="all, delete-orphan")


class CompanyContact(Base, UUIDMixin, TimestampMixin):
    """Discovered or verified contact points for a Company."""

    __tablename__ = "company_contacts"

    company_id = Column(String(36), ForeignKey("company_profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(255), nullable=True)
    email_or_url = Column(String(255), nullable=False)
    department = Column(String(100), nullable=True)
    contact_type = Column(String(50), default="SECURITY_TEAM", nullable=False, index=True)
    source_url = Column(String(500), nullable=True)
    discovery_date = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    last_verified_at = Column(DateTime(timezone=True), nullable=True)
    verification_status = Column(String(50), default="UNVERIFIED", nullable=False, index=True)
    confidence_level = Column(String(20), default="MEDIUM", nullable=False)  # HIGH, MEDIUM, LOW
    disclosure_restrictions = Column(Text, nullable=True)
    is_primary = Column(Boolean, default=False, nullable=False)

    company = relationship("CompanyProfile", back_populates="contacts")
    drafts = relationship("OutreachDraft", back_populates="recipient_contact")


class OutreachCampaign(Base, UUIDMixin, TimestampMixin):
    """Orchestrated campaign connecting target findings to company disclosure."""

    __tablename__ = "outreach_campaigns"

    name = Column(String(255), nullable=False)
    company_id = Column(String(36), ForeignKey("company_profiles.id", ondelete="SET NULL"), nullable=True, index=True)
    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    campaign_type = Column(String(50), default="COMBINED", nullable=False, index=True)
    status = Column(String(50), default="DRAFT", nullable=False, index=True)
    current_step = Column(Integer, default=1, nullable=False)
    notes = Column(Text, nullable=True)

    company = relationship("CompanyProfile", back_populates="campaigns")
    target = relationship("Target")
    finding_groups = relationship("CompanyFindingGroup", back_populates="campaign", cascade="all, delete-orphan", lazy="selectin")
    evidence_packages = relationship("EvidencePackage", back_populates="campaign", cascade="all, delete-orphan", lazy="selectin")
    reports = relationship("OutreachReport", back_populates="campaign", cascade="all, delete-orphan", lazy="selectin")
    drafts = relationship("OutreachDraft", back_populates="campaign", cascade="all, delete-orphan", lazy="selectin")
    approval = relationship("OutreachApproval", back_populates="campaign", uselist=False, cascade="all, delete-orphan")
    events = relationship("CommunicationEvent", back_populates="campaign", cascade="all, delete-orphan", lazy="selectin")
    reminders = relationship("FollowUpReminder", back_populates="campaign", cascade="all, delete-orphan", lazy="selectin")


class CompanyFindingGroup(Base, UUIDMixin, TimestampMixin):
    """Groups findings by canonical defect or shared-template for batch reporting."""

    __tablename__ = "company_finding_groups"

    campaign_id = Column(String(36), ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    canonical_defect_id = Column(String(36), ForeignKey("canonical_defects.id", ondelete="SET NULL"), nullable=True, index=True)
    group_label = Column(String(255), nullable=True)
    is_shared_template = Column(Boolean, default=False, nullable=False)
    affected_instances_count = Column(Integer, default=1, nullable=False)
    verification_status = Column(String(50), default="AWAITING_REVIEW", nullable=False, index=True)
    included_in_report = Column(Boolean, default=True, nullable=False)
    exclusion_reason = Column(Text, nullable=True)

    campaign = relationship("OutreachCampaign", back_populates="finding_groups")
    finding = relationship("Finding")
    canonical_defect = relationship("CanonicalDefect")


class EvidencePackage(Base, UUIDMixin, TimestampMixin):
    """Sanitized evidence collection bundled for external disclosure."""

    __tablename__ = "evidence_packages"

    campaign_id = Column(String(36), ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    package_dir = Column(String(500), nullable=True)
    zip_path = Column(String(500), nullable=True)
    manifest_sha256 = Column(String(64), nullable=True)
    total_items = Column(Integer, default=0, nullable=False)
    total_bytes = Column(Integer, default=0, nullable=False)
    is_sanitized = Column(Boolean, default=True, nullable=False)
    redaction_summary = Column(Text, nullable=True)

    campaign = relationship("OutreachCampaign", back_populates="evidence_packages")
    items = relationship("EvidencePackageItem", back_populates="package", cascade="all, delete-orphan", lazy="selectin")


class EvidencePackageItem(Base, UUIDMixin, TimestampMixin):
    """Individual evidence item linked to original artifact and sanitized export."""

    __tablename__ = "evidence_package_items"

    package_id = Column(String(36), ForeignKey("evidence_packages.id", ondelete="CASCADE"), nullable=False, index=True)
    original_evidence_id = Column(String(36), ForeignKey("finding_evidence.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    item_type = Column(String(50), nullable=False)
    original_sha256 = Column(String(64), nullable=False)
    sanitized_sha256 = Column(String(64), nullable=False)
    sanitized_path = Column(String(500), nullable=True)
    is_redacted = Column(Boolean, default=False, nullable=False)
    redaction_notes = Column(Text, nullable=True)

    package = relationship("EvidencePackage", back_populates="items")
    original_evidence = relationship("FindingEvidence")
    finding = relationship("Finding")


class OutreachReport(Base, UUIDMixin, TimestampMixin):
    """Company-specific disclosure report document."""

    __tablename__ = "outreach_reports"

    campaign_id = Column(String(36), ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False, index=True)
    company_id = Column(String(36), ForeignKey("company_profiles.id", ondelete="SET NULL"), nullable=True, index=True)
    report_id = Column(String(36), ForeignKey("reports.id", ondelete="SET NULL"), nullable=True, index=True)
    report_type = Column(String(50), default="COMBINED", nullable=False, index=True)
    title = Column(String(255), nullable=False)
    pdf_path = Column(String(500), nullable=True)
    html_path = Column(String(500), nullable=True)
    markdown_path = Column(String(500), nullable=True)
    total_findings = Column(Integer, default=0, nullable=False)
    report_completeness_score = Column(Float, default=100.0, nullable=False)
    generated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    campaign = relationship("OutreachCampaign", back_populates="reports")
    company = relationship("CompanyProfile", back_populates="reports")
    underlying_report = relationship("Report")


class OutreachDraft(Base, UUIDMixin, TimestampMixin):
    """Draft message for vendor notification."""

    __tablename__ = "outreach_drafts"

    campaign_id = Column(String(36), ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False, index=True)
    recipient_contact_id = Column(String(36), ForeignKey("company_contacts.id", ondelete="SET NULL"), nullable=True, index=True)
    recipient_email = Column(String(255), nullable=False)
    subject = Column(String(500), nullable=False)
    body_text = Column(Text, nullable=False)
    body_html = Column(Text, nullable=True)
    template_name = Column(String(100), default="INITIAL_OUTREACH", nullable=False)
    attachments_json = Column(Text, nullable=True)  # JSON array of attached filenames/sizes

    campaign = relationship("OutreachCampaign", back_populates="drafts")
    recipient_contact = relationship("CompanyContact", back_populates="drafts")


class OutreachApproval(Base, UUIDMixin, TimestampMixin):
    """Cryptographic and procedural human approval gate."""

    __tablename__ = "outreach_approvals"

    campaign_id = Column(String(36), ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    approved_by = Column(String(120), nullable=False)
    approved_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    target_authorization_verified = Column(Boolean, default=True, nullable=False)
    scope_bounds_verified = Column(Boolean, default=True, nullable=False)
    evidence_sanitization_verified = Column(Boolean, default=True, nullable=False)
    approval_notes = Column(Text, nullable=True)

    campaign = relationship("OutreachCampaign", back_populates="approval")


class CommunicationEvent(Base, UUIDMixin, TimestampMixin):
    """Event log tracking dispatch, vendor responses, fixes, and inquiries."""

    __tablename__ = "communication_events"

    campaign_id = Column(String(36), ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False, index=True)
    submission_id = Column(String(36), ForeignKey("submissions.id", ondelete="SET NULL"), nullable=True, index=True)
    event_type = Column(String(50), nullable=False, index=True)  # DISPATCH_SIMULATED, ACKNOWLEDGED, RESOLVED, etc.
    channel = Column(String(50), default="EMAIL", nullable=False)
    summary = Column(Text, nullable=False)
    event_date = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    reference_code = Column(String(100), nullable=True)
    details_json = Column(Text, nullable=True)

    campaign = relationship("OutreachCampaign", back_populates="events")
    submission = relationship("Submission")


class FollowUpReminder(Base, UUIDMixin, TimestampMixin):
    """Configurable reminder for vendor response deadlines."""

    __tablename__ = "follow_up_reminders"

    campaign_id = Column(String(36), ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False, index=True)
    reminder_tier = Column(String(20), default="7D", nullable=False)  # 7D, 14D, 30D, CUSTOM
    due_date = Column(DateTime(timezone=True), nullable=False, index=True)
    is_dismissed = Column(Boolean, default=False, nullable=False)
    dismissed_at = Column(DateTime(timezone=True), nullable=True)
    notes = Column(Text, nullable=True)

    campaign = relationship("OutreachCampaign", back_populates="reminders")


class OutreachRecognitionRecord(Base, UUIDMixin, TimestampMixin):
    """Records public and private vendor acknowledgments."""

    __tablename__ = "outreach_recognition_records"

    company_id = Column(String(36), ForeignKey("company_profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    campaign_id = Column(String(36), ForeignKey("outreach_campaigns.id", ondelete="SET NULL"), nullable=True, index=True)
    recognition_type = Column(String(50), default="HALL_OF_FAME", nullable=False, index=True)
    title = Column(String(255), nullable=False)
    public_url = Column(String(500), nullable=True)
    awarded_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    notes = Column(Text, nullable=True)

    company = relationship("CompanyProfile", back_populates="recognitions")


class OutreachRewardRecord(Base, UUIDMixin, TimestampMixin):
    """Records monetary reward information adhering strictly to the verified remittance rule."""

    __tablename__ = "outreach_reward_records"

    company_id = Column(String(36), ForeignKey("company_profiles.id", ondelete="CASCADE"), nullable=False, index=True)
    campaign_id = Column(String(36), ForeignKey("outreach_campaigns.id", ondelete="SET NULL"), nullable=True, index=True)
    program_name = Column(String(255), nullable=False)
    reward_status = Column(String(50), default="NOT_REQUESTED", nullable=False, index=True)
    offered_amount = Column(Float, default=0.0, nullable=False)
    confirmed_amount_paid = Column(Float, default=0.0, nullable=False)
    currency = Column(String(10), default="INR", nullable=False)
    payment_date = Column(DateTime(timezone=True), nullable=True)
    documentary_proof_reference = Column(String(255), nullable=True)
    is_confirmed = Column(Boolean, default=False, nullable=False)
    notes = Column(Text, nullable=True)

    company = relationship("CompanyProfile", back_populates="rewards")

