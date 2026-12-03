"""Submission Tracker, Response History, and Rewards Database Models."""
from sqlalchemy import Column, String, Text, Float, Boolean, DateTime, ForeignKey, Index
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin
from app.models.enums import SubmissionStatus, RewardType, SubmissionMethod, PaymentStatus


class Submission(Base, UUIDMixin, TimestampMixin):
    """Ethical disclosure submission tracker."""

    __tablename__ = "submissions"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(36), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True, index=True)
    report_id = Column(String(36), ForeignKey("reports.id", ondelete="SET NULL"), nullable=True, index=True)
    channel_id = Column(String(36), ForeignKey("contact_channels.id", ondelete="SET NULL"), nullable=True)

    reference_code = Column(String(100), nullable=True, index=True)  # Program report ID / ticket #
    destination = Column(String(255), nullable=True)  # e.g., security@target.com or platform URL
    submission_method = Column(String(50), default=SubmissionMethod.EMAIL.value, nullable=False)
    program_reference = Column(String(255), nullable=True)  # Name of VDP / Bug Bounty program

    status = Column(String(50), default=SubmissionStatus.DRAFT.value, nullable=False, index=True)
    proposal_type = Column(String(50), default="SECURITY_DISCLOSURE", nullable=False, index=True)  # SECURITY_DISCLOSURE or BUSINESS_PROPOSAL
    proposal_status = Column(String(50), nullable=True, index=True)
    offered_services = Column(Text, nullable=True)
    proposed_amount = Column(Float, default=0.0, nullable=False)
    currency = Column(String(10), default="INR", nullable=False)
    negotiated_amount = Column(Float, nullable=True)
    client_response_summary = Column(Text, nullable=True)
    submitted_at = Column(DateTime, nullable=True)
    follow_up_date = Column(DateTime, nullable=True, index=True)

    is_acknowledged = Column(Boolean, default=False, nullable=False)
    acknowledged_at = Column(DateTime, nullable=True)

    is_resolved = Column(Boolean, default=False, nullable=False)
    resolved_at = Column(DateTime, nullable=True)

    notes = Column(Text, nullable=True)

    # Phase X: Manual-Only Outreach Approval Guard
    manual_approval_by = Column(String(120), nullable=True)
    manual_approval_at = Column(DateTime(timezone=True), nullable=True)
    outreach_guard_passed = Column(Boolean, default=False, nullable=False)

    # Phase Y: Guided Delivery, Remediation Deadline & Retest Lineage
    delivery_channel = Column(String(60), nullable=True)  # PORTAL_HACKERONE, PORTAL_BUGCROWD, EMAIL, WEB_FORM, OTHER
    email_draft_path = Column(String(500), nullable=True)
    remediation_deadline = Column(DateTime(timezone=True), nullable=True)
    retest_evidence_id = Column(String(36), nullable=True)
    portal_submission_notes = Column(Text, nullable=True)

    # Phase AA: Explicit Submission ID, URL, Delivery Receipt & Evidence Link
    engagement_id = Column(String(36), ForeignKey("external_engagements.id", ondelete="SET NULL"), nullable=True, index=True)
    official_submission_id = Column(String(120), nullable=True, index=True)
    submission_url = Column(String(500), nullable=True)
    confirmation_receipt = Column(Text, nullable=True)
    evidence_package_path = Column(String(500), nullable=True)
    report_version = Column(String(40), default="1.0", nullable=True)

    # Relationships
    target = relationship("Target", back_populates="submissions")
    engagement = relationship("ExternalEngagement", backref="submissions")
    report = relationship("Report", back_populates="submissions")
    finding = relationship("Finding", backref="submissions")
    responses = relationship(
        "SubmissionResponse",
        back_populates="submission",
        cascade="all, delete-orphan",
        lazy="selectin",
        order_by="SubmissionResponse.response_date.desc()",
    )
    rewards = relationship(
        "RewardRecognition",
        back_populates="submission",
        cascade="all, delete-orphan",
        lazy="selectin",
    )

    __table_args__ = (
        Index("idx_submission_target_status", "target_id", "status"),
        Index("idx_submission_follow_up", "follow_up_date"),
    )


class SubmissionResponse(Base, UUIDMixin, TimestampMixin):
    """Correspondence log from program maintainers or security triage teams."""

    __tablename__ = "submission_responses"

    submission_id = Column(String(36), ForeignKey("submissions.id", ondelete="CASCADE"), nullable=False, index=True)
    responder_name = Column(String(100), nullable=True)
    response_date = Column(DateTime, nullable=False)
    message = Column(Text, nullable=False)
    status_update = Column(String(50), nullable=True)
    attachment_path = Column(String(500), nullable=True)
    follow_up_due_at = Column(DateTime(timezone=True), nullable=True)

    # Phase AA: Response Timeline Stage, Remediation Notes & Evidence Digest
    response_stage = Column(String(60), nullable=True, index=True)
    remediation_notes = Column(Text, nullable=True)
    evidence_hash = Column(String(64), nullable=True)

    # Phase AB: 13-Event Response Lifecycle, Channel Tracking & Verified Proof
    event_type = Column(String(80), nullable=True, index=True)
    communication_channel = Column(String(80), nullable=True)
    contact_identifier = Column(String(200), nullable=True)
    attachment_sha256 = Column(String(64), nullable=True)
    operator_notes = Column(Text, nullable=True)
    verified_by_operator = Column(Boolean, default=False, nullable=False, index=True)

    submission = relationship("Submission", back_populates="responses")


class RewardRecognition(Base, UUIDMixin, TimestampMixin):
    """Rewards, bounties, Hall of Fame entries, and swag earned."""

    __tablename__ = "rewards_recognition"

    submission_id = Column(String(36), ForeignKey("submissions.id", ondelete="CASCADE"), nullable=False, index=True)
    reward_type = Column(String(50), default=RewardType.NONE.value, nullable=False, index=True)
    monetary_amount = Column(Float, default=0.0, nullable=False)
    currency = Column(String(10), default="USD", nullable=False)
    payment_status = Column(String(50), default=PaymentStatus.PENDING.value, nullable=False)
    is_confirmed = Column(Boolean, default=False, nullable=False, index=True)  # Only count confirmed rewards as earnings

    swag_details = Column(Text, nullable=True)
    hall_of_fame_url = Column(String(500), nullable=True)
    certificate_path = Column(String(500), nullable=True)
    recognition_details = Column(Text, nullable=True)
    acknowledgement_details = Column(Text, nullable=True)
    awarded_at = Column(DateTime, nullable=True)

    # Phase Y: Strict Stage Accounting (EXPECTED / OFFERED / CONFIRMED / RECEIVED)
    reward_stage = Column(String(40), default="EXPECTED", nullable=False, index=True)
    published_reward_range = Column(String(120), nullable=True)
    payment_date = Column(DateTime(timezone=True), nullable=True)
    transaction_reference = Column(String(150), nullable=True)
    public_credit_url = Column(String(500), nullable=True)

    # Phase AA: CVE Attribution, Public Advisory & Payment Evidence Verification
    cve_id = Column(String(50), nullable=True, index=True)
    advisory_url = Column(String(500), nullable=True)
    payment_evidence_path = Column(String(500), nullable=True)
    payment_evidence_sha256 = Column(String(64), nullable=True)

    submission = relationship("Submission", back_populates="rewards")

    __table_args__ = (
        Index("idx_rewards_confirmed_status", "is_confirmed", "payment_status"),
    )
