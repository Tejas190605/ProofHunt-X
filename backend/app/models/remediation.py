"""Phase AB Remediation Verification and Before/After Retest Database Model."""
from sqlalchemy import Column, String, Text, Integer, Boolean, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin


class RemediationRetestRecord(Base, UUIDMixin, TimestampMixin):
    """
    Phase AB Workstream G: Empirical Before/After Remediation Retest Record.
    Captures authorized retest execution, HTTP response comparison, SHA-256 evidence diffs,
    and human sign-off before closing a vulnerability finding.
    """

    __tablename__ = "remediation_retest_records"

    finding_id = Column(
        String(36),
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    submission_id = Column(
        String(36),
        ForeignKey("submissions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    engagement_id = Column(
        String(36),
        ForeignKey("external_engagements.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    retest_code = Column(String(100), nullable=False, unique=True, index=True)
    target_domain = Column(String(255), nullable=False, index=True)
    affected_url = Column(String(1000), nullable=False)

    claimed_fix_date = Column(DateTime(timezone=True), nullable=True)
    claimed_fix_notes = Column(Text, nullable=True)

    retest_executed_at = Column(DateTime(timezone=True), nullable=False)
    retest_tool_version = Column(String(120), nullable=True)
    retest_outcome = Column(String(60), nullable=False, index=True)  # FIXED, PARTIALLY_FIXED, UNCHANGED, REGRESSED

    before_evidence_sha256 = Column(String(64), nullable=True)
    after_evidence_sha256 = Column(String(64), nullable=True)
    http_status_before = Column(Integer, nullable=True)
    http_status_after = Column(Integer, nullable=True)
    response_diff_summary = Column(Text, nullable=True)

    human_signoff = Column(Boolean, default=False, nullable=False, index=True)
    signed_off_by = Column(String(120), nullable=True)
    signed_off_at = Column(DateTime(timezone=True), nullable=True)
    notes = Column(Text, nullable=True)

    # Relationships
    finding = relationship("Finding", backref="retest_records")
    submission = relationship("Submission", backref="retest_records")
    engagement = relationship("ExternalEngagement", backref="retest_records")

