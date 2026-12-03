"""Opportunity Intelligence Database Model."""
from sqlalchemy import Column, String, Text, Float, Boolean, DateTime, ForeignKey, Index
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin
from app.models.enums import OpportunityStatus, OpportunityCategory, OpportunityRewardType


class Opportunity(Base, UUIDMixin, TimestampMixin):
    """
    Opportunity Intelligence entity tracking reporting, disclosure, and recognition channels:
    Bug bounties, VDPs, responsible disclosure, Hall of Fame, feedback, and open source channels.
    """

    __tablename__ = "opportunities"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(36), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True, index=True)

    title = Column(String(255), nullable=False, index=True)
    program_name = Column(String(255), nullable=True, index=True)
    official_url = Column(String(500), nullable=True)
    program_operator = Column(String(100), default="Direct", nullable=False, index=True)
    category = Column(String(50), default=OpportunityCategory.RESPONSIBLE_DISCLOSURE.value, nullable=False, index=True)
    reward_type = Column(String(50), default=OpportunityRewardType.UNKNOWN.value, nullable=False, index=True)

    status = Column(String(50), default=OpportunityStatus.IDENTIFIED.value, nullable=False, index=True)
    score = Column(Float, default=0.0, nullable=False, index=True)  # Priority score 0.0 - 100.0

    # Rewards & Recognition
    reward_availability = Column(Boolean, default=False, nullable=False)
    estimated_reward_min = Column(Float, default=0.0, nullable=False)
    estimated_reward_max = Column(Float, default=0.0, nullable=False)
    reward_conditions = Column(Text, nullable=True)
    recognition_availability = Column(Boolean, default=False, nullable=False)

    # Policy & Requirements
    eligibility_requirements = Column(Text, nullable=True)
    scope_description = Column(Text, nullable=True)
    accepted_categories = Column(Text, nullable=True)  # JSON-encoded array or text
    disclosure_requirements = Column(Text, nullable=True)
    submission_procedure = Column(Text, nullable=True)
    contact_channel = Column(String(255), nullable=True)

    # Verification & Evidence
    source_evidence = Column(Text, nullable=True)  # JSON-encoded supporting evidence and quotes
    last_verified_at = Column(DateTime(timezone=True), nullable=True)
    is_verified = Column(Boolean, default=False, nullable=False)

    # Phase Y: External Organization Engagement & Eligibility Taxonomy
    permitted_vuln_categories = Column(Text, nullable=True)
    excluded_vuln_categories = Column(Text, nullable=True)
    safe_harbor_summary = Column(Text, nullable=True)
    reporting_instructions = Column(Text, nullable=True)
    program_eligibility_class = Column(
        String(80), default="Unknown eligibility", nullable=False, index=True
    )
    policy_verified_date = Column(DateTime(timezone=True), nullable=True)

    # Phase AD: Opportunity Intelligence & Transparent Scoring
    asset_types_json = Column(Text, nullable=True)
    published_min_bounty = Column(Float, default=0.0, nullable=False)
    published_max_bounty = Column(Float, default=0.0, nullable=False)
    bounty_currency = Column(String(10), default="USD", nullable=False)
    safe_harbor_type = Column(String(60), default="NONE", nullable=False)  # GOLD_STANDARD, DISCLOSE_IO, PARTIAL, NONE
    policy_hash = Column(String(64), nullable=True)
    policy_last_checked = Column(DateTime(timezone=True), nullable=True)
    policy_change_detected = Column(Boolean, default=False, nullable=False)
    accepting_reports = Column(Boolean, default=True, nullable=False)
    accepting_new_researchers = Column(Boolean, default=True, nullable=False)
    is_expired = Column(Boolean, default=False, nullable=False)
    source_type = Column(String(60), default="PUBLIC_DISCOVERY", nullable=False)  # HACKERONE, BUGCROWD, INTIGRITI, DIRECT_VDP
    source_url = Column(String(500), nullable=True)
    retrieved_at = Column(DateTime(timezone=True), nullable=True)
    score_breakdown_json = Column(Text, nullable=True)

    rationale = Column(Text, nullable=True)
    recommended_audits = Column(Text, nullable=True)  # JSON-encoded array of recommended audit types

    target = relationship("Target", back_populates="opportunities")
    finding = relationship("Finding", backref="opportunities")

    __table_args__ = (
        Index("idx_opportunity_target_score", "target_id", "score"),
        Index("idx_opportunity_reward_category", "reward_type", "category"),
    )


