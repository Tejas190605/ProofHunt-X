"""Phase Y Governance & Forensic Audit Log Database Models."""
from sqlalchemy import Column, String, Text, Integer, Boolean, DateTime, ForeignKey
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin


class AuthorizationApprovalLog(Base, UUIDMixin, TimestampMixin):
    """Immutable audit log of authorization onboarding, classification, expiry, and policy changes."""

    __tablename__ = "authorization_approval_logs"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    actor = Column(String(120), nullable=False)
    action = Column(String(80), nullable=False, index=True)  # ONBOARDED, REVOKED, POLICY_HASH_CHANGED, etc.
    previous_status = Column(String(60), nullable=True)
    new_status = Column(String(60), nullable=True)
    authorization_classification = Column(String(60), nullable=True)
    scope_summary = Column(Text, nullable=True)
    policy_url = Column(String(500), nullable=True)
    policy_content_hash = Column(String(64), nullable=True)
    notes = Column(Text, nullable=True)
    recorded_at = Column(DateTime(timezone=True), nullable=False)


class EvidenceRecoveryLog(Base, UUIDMixin, TimestampMixin):
    """Forensic audit & recovery log tracking legacy vault classification and non-destructive recoveries."""

    __tablename__ = "evidence_recovery_logs"

    evidence_id = Column(String(36), ForeignKey("finding_evidence.id", ondelete="SET NULL"), nullable=True, index=True)
    target_id = Column(String(36), ForeignKey("targets.id", ondelete="SET NULL"), nullable=True, index=True)
    evidence_classification = Column(String(50), nullable=False, index=True)
    action = Column(String(80), nullable=False)  # CLASSIFIED, RECOVERED, MISSING_CONFIRMED, HASH_MISMATCH, REDACTED
    source_path = Column(String(500), nullable=True)
    expected_sha256 = Column(String(64), nullable=True)
    recovered_sha256 = Column(String(64), nullable=True)
    recovered_bytes = Column(Integer, nullable=True)
    success = Column(Boolean, default=False, nullable=False)
    notes = Column(Text, nullable=True)
    recorded_at = Column(DateTime(timezone=True), nullable=False)


class ProgramAuthorizationDossier(Base, UUIDMixin, TimestampMixin):
    """
    Phase Z Workstream A & B: Researched Vulnerability Disclosure / Bug Bounty
    Program and 10-point Authorization Verification Dossier.
    Strictly isolated from historical 96-target passive table rows until explicit human onboarding.
    """

    __tablename__ = "program_authorization_dossiers"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="SET NULL"), nullable=True, index=True)
    organization_name = Column(String(200), nullable=False, index=True)
    official_domain = Column(String(255), nullable=False, index=True)
    program_name = Column(String(255), nullable=False)
    platform = Column(String(80), default="Direct VDP", nullable=False, index=True)
    program_type = Column(String(80), default="VDP", nullable=False)
    program_url = Column(String(500), nullable=False)
    policy_url = Column(String(500), nullable=True)
    security_txt_url = Column(String(500), nullable=True)
    reporting_channel = Column(String(500), nullable=True)

    # Exact 10-point Phase Z Authorization Verification Fields
    in_scope_assets = Column(Text, nullable=True)
    out_of_scope_assets = Column(Text, nullable=True)
    permitted_testing_methods = Column(Text, nullable=True)
    prohibited_activities = Column(Text, nullable=True)
    rate_limit_spec = Column(String(200), nullable=True)
    data_handling_restrictions = Column(Text, nullable=True)
    safe_harbor_conditions = Column(Text, nullable=True)
    safe_harbor_verified = Column(Boolean, default=False, nullable=False)

    reward_eligibility = Column(String(200), nullable=True)
    reward_range_summary = Column(String(200), nullable=True)
    recognition_opportunities = Column(String(255), nullable=True)
    response_expectations = Column(String(255), nullable=True)

    policy_sha256 = Column(String(64), nullable=True)
    security_txt_sha256 = Column(String(64), nullable=True)
    ambiguous_policy_wording = Column(Boolean, default=False, nullable=False)
    clarification_notes = Column(Text, nullable=True)

    # 8-state ProgramAuthorizationStatus
    authorization_status = Column(String(60), default="POLICY_UNVERIFIED", nullable=False, index=True)
    human_operator_approved = Column(Boolean, default=False, nullable=False, index=True)
    human_approved_by = Column(String(120), nullable=True)
    human_approved_at = Column(DateTime(timezone=True), nullable=True)

    # Phase AA: 10-Point Activation Checklist & Approved Asset Tracking
    activation_checklist_json = Column(Text, nullable=True)
    activated_asset = Column(String(255), nullable=True)
    activation_confirmed_at = Column(DateTime(timezone=True), nullable=True)
    activation_notes = Column(Text, nullable=True)

    # Phase AB: Explicit Authorization Categories & Continuous Policy Revalidation
    authorization_type = Column(String(80), default="PUBLIC_VDP", nullable=False, index=True)
    policy_valid_until = Column(DateTime(timezone=True), nullable=True)
    policy_last_revalidated_at = Column(DateTime(timezone=True), nullable=True)
    policy_revalidation_notes = Column(Text, nullable=True)
    policy_change_detected = Column(Boolean, default=False, nullable=False, index=True)

    is_controlled_lab = Column(Boolean, default=False, nullable=False, index=True)
    last_verified_at = Column(DateTime(timezone=True), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    notes = Column(Text, nullable=True)


class ExternalEngagement(Base, UUIDMixin, TimestampMixin):
    """
    Phase Z Workstreams C & K: Legitimate external pilot & real-world assessment record
    explicitly separated from Controlled Laboratory benchmarks.
    """

    __tablename__ = "external_engagements"

    dossier_id = Column(
        String(36),
        ForeignKey("program_authorization_dossiers.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_id = Column(String(36), ForeignKey("targets.id", ondelete="SET NULL"), nullable=True, index=True)
    engagement_code = Column(String(80), nullable=False, unique=True, index=True)
    official_domain = Column(String(255), nullable=False, index=True)
    engagement_mode = Column(String(50), default="PASSIVE_ONLY", nullable=False, index=True)
    authorization_status_at_start = Column(String(60), nullable=False)
    pilot_outcome = Column(String(80), default="IN_PROGRESS", nullable=False, index=True)
    is_controlled_lab = Column(Boolean, default=False, nullable=False, index=True)

    assets_inspected_count = Column(Integer, default=0, nullable=False)
    raw_observations_count = Column(Integer, default=0, nullable=False)
    verified_findings_count = Column(Integer, default=0, nullable=False)
    reportable_vulnerabilities_count = Column(Integer, default=0, nullable=False)

    evidence_artifact_path = Column(String(500), nullable=True)
    evidence_sha256 = Column(String(64), nullable=True)
    report_path = Column(String(500), nullable=True)
    operator_actor = Column(String(120), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    summary = Column(Text, nullable=True)

    # Phase AA: Authorized Low-Impact Checks & Explicit Closure Tracking
    authorized_asset = Column(String(255), nullable=True)
    checks_performed_json = Column(Text, nullable=True)
    rate_limit_observed = Column(String(120), nullable=True)
    closure_reason = Column(String(120), nullable=True)

    # Phase AB: Real-World Assessment Engine Tooling & Request Budget Tracking
    tool_versions_json = Column(Text, nullable=True)
    assessment_config_json = Column(Text, nullable=True)
    request_budget_max = Column(Integer, default=50, nullable=False)
    requests_executed_count = Column(Integer, default=0, nullable=False)
    rate_limit_enforced = Column(String(120), default="<= 1 req/sec", nullable=True)


class BackupAuditRecord(Base, UUIDMixin, TimestampMixin):
    """
    Phase Z Workstream L: Pre-engagement, post-engagement, and restore-verified
    SQLite database backup ledger and export authorization log.
    """

    __tablename__ = "backup_audit_records"

    engagement_id = Column(String(36), nullable=True, index=True)
    backup_phase = Column(String(60), nullable=False, index=True)  # PRE_ENGAGEMENT, POST_ENGAGEMENT, MANUAL
    file_path = Column(String(500), nullable=False)
    file_sha256 = Column(String(64), nullable=False)
    file_size_bytes = Column(Integer, default=0, nullable=False)
    integrity_check_result = Column(String(80), default="ok", nullable=False)
    restore_verified = Column(Boolean, default=False, nullable=False)
    restore_verified_at = Column(DateTime(timezone=True), nullable=True)
    row_counts_json = Column(Text, nullable=True)
    export_authorized_by = Column(String(120), nullable=True)
    notes = Column(Text, nullable=True)
    recorded_at = Column(DateTime(timezone=True), nullable=False)


