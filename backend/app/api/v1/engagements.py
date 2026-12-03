"""
ProofHunt X — Phase Z API Router:
Program Authorization Dossiers (Workstream B), External Pilots (Workstream C),
Real-World Operational Analytics (Workstream K) & Backup/Privacy Verification (Workstream L).
"""
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models.governance import (
    BackupAuditRecord,
    ExternalEngagement,
    ProgramAuthorizationDossier,
)
from app.schemas.common import ResponseEnvelope
from app.services.external_engagement_service import ExternalEngagementService
from app.services.program_authorization_service import ProgramAuthorizationService

router = APIRouter(prefix="/engagements")


class ProgramDossierPayload(BaseModel):
    organization_name: str = Field(..., min_length=2, max_length=200)
    official_domain: str = Field(..., min_length=3, max_length=255)
    program_name: Optional[str] = None
    platform: str = "Direct VDP"
    program_type: str = "VDP"
    program_url: str = Field(..., min_length=8, max_length=500)
    policy_url: Optional[str] = None
    security_txt_url: Optional[str] = None
    reporting_channel: Optional[str] = None
    in_scope_assets: Optional[str] = None
    out_of_scope_assets: Optional[str] = None
    permitted_testing_methods: Optional[str] = None
    prohibited_activities: Optional[str] = None
    rate_limit_spec: Optional[str] = None
    data_handling_restrictions: Optional[str] = None
    safe_harbor_conditions: Optional[str] = None
    safe_harbor_verified: bool = False
    reward_eligibility: Optional[str] = None
    reward_range_summary: Optional[str] = None
    recognition_opportunities: Optional[str] = None
    response_expectations: Optional[str] = None
    policy_sha256: Optional[str] = None
    security_txt_sha256: Optional[str] = None
    ambiguous_policy_wording: bool = False
    clarification_notes: Optional[str] = None
    authorization_status: str = "POLICY_UNVERIFIED"
    human_operator_approved: bool = False
    human_approved_by: Optional[str] = None
    expires_at: Optional[datetime] = None
    notes: Optional[str] = None


class DossierTransitionRequest(BaseModel):
    new_status: str
    actor: str = Field(..., min_length=2, max_length=120)
    human_operator_approved: Optional[bool] = None
    ambiguous_policy_wording: Optional[bool] = None
    clarification_notes: Optional[str] = None


class ProgramActivationPayload(BaseModel):
    operator_name: str = Field(..., min_length=2, max_length=120)
    target_asset: str = Field(..., min_length=3, max_length=255)
    checklist_data: Dict[str, bool]
    notes: Optional[str] = None


class ExternalPilotPayload(BaseModel):
    dossier_id: str
    engagement_mode: str = "PASSIVE_ONLY"
    pilot_outcome: str = "CLEAN_PASSIVE_BASELINE"
    assets_inspected_count: int = 1
    raw_observations_count: int = 0
    verified_findings_count: int = 0
    reportable_vulnerabilities_count: int = 0
    evidence_artifact_path: Optional[str] = None
    report_path: Optional[str] = None
    operator_actor: str = "human_operator"
    summary: Optional[str] = None
    authorized_asset: Optional[str] = None
    checks_performed: Optional[List[Dict[str, Any]]] = None
    rate_limit_observed: Optional[str] = None
    closure_reason: Optional[str] = None


class BackupCreatePayload(BaseModel):
    backup_phase: str = "MANUAL"
    engagement_id: Optional[str] = None
    export_authorized_by: str = "human_operator"
    notes: Optional[str] = None


@router.get("/programs", response_model=ResponseEnvelope[List[Dict[str, Any]]], summary="List External Program Authorization Dossiers")
def list_program_dossiers(db: Session = Depends(get_db)):
    dossiers = (
        db.query(ProgramAuthorizationDossier)
        .filter(ProgramAuthorizationDossier.is_controlled_lab == False)  # noqa: E712
        .order_by(ProgramAuthorizationDossier.organization_name.asc())
        .all()
    )
    return ResponseEnvelope(
        data=[
            {
                **ProgramAuthorizationService.evaluate_dossier(d),
                "platform": d.platform,
                "program_type": d.program_type,
                "program_url": d.program_url,
                "policy_url": d.policy_url,
                "security_txt_url": d.security_txt_url,
                "reporting_channel": d.reporting_channel,
                "in_scope_assets": d.in_scope_assets,
                "reward_range_summary": d.reward_range_summary,
                "response_expectations": d.response_expectations,
            }
            for d in dossiers
        ]
    )


@router.post("/programs", response_model=ResponseEnvelope[Dict[str, Any]], status_code=status.HTTP_201_CREATED, summary="Create or Update Program Authorization Dossier")
def upsert_program_dossier(payload: ProgramDossierPayload, db: Session = Depends(get_db)):
    try:
        dossier = ProgramAuthorizationService.create_or_update_dossier(db, payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return ResponseEnvelope(data=ProgramAuthorizationService.evaluate_dossier(dossier))


@router.post("/programs/{dossier_id}/transition", response_model=ResponseEnvelope[Dict[str, Any]], summary="Transition Program Authorization Status")
def transition_program_status(dossier_id: str, payload: DossierTransitionRequest, db: Session = Depends(get_db)):
    try:
        res = ProgramAuthorizationService.transition_status(
            db=db,
            dossier_id=dossier_id,
            new_status=payload.new_status,
            actor=payload.actor,
            human_operator_approved=payload.human_operator_approved,
            ambiguous_policy_wording=payload.ambiguous_policy_wording,
            clarification_notes=payload.clarification_notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return ResponseEnvelope(data=res)


@router.get("/programs/{dossier_id}/activation-checklist", response_model=ResponseEnvelope[Dict[str, Any]], summary="Get 10-Point Activation Checklist")
def get_activation_checklist(dossier_id: str, db: Session = Depends(get_db)):
    try:
        data = ProgramAuthorizationService.get_activation_checklist(db, dossier_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return ResponseEnvelope(data=data)


@router.post("/programs/{dossier_id}/activate", response_model=ResponseEnvelope[Dict[str, Any]], summary="Activate Program Authorization via 10-Point Checklist")
def activate_program_authorization(dossier_id: str, payload: ProgramActivationPayload, db: Session = Depends(get_db)):
    try:
        res = ProgramAuthorizationService.submit_activation_checklist(
            db=db,
            dossier_id=dossier_id,
            operator_name=payload.operator_name,
            target_asset=payload.target_asset,
            checklist_data=payload.checklist_data,
            notes=payload.notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return ResponseEnvelope(data=res)


@router.get("/pilots", response_model=ResponseEnvelope[List[Dict[str, Any]]], summary="List External Pilot Engagements")
def list_external_pilots(db: Session = Depends(get_db)):
    rows = (
        db.query(ExternalEngagement)
        .filter(ExternalEngagement.is_controlled_lab == False)  # noqa: E712
        .order_by(ExternalEngagement.started_at.desc())
        .all()
    )
    return ResponseEnvelope(
        data=[
            {
                "id": g.id,
                "dossier_id": g.dossier_id,
                "engagement_code": g.engagement_code,
                "official_domain": g.official_domain,
                "engagement_mode": g.engagement_mode,
                "authorization_status_at_start": g.authorization_status_at_start,
                "pilot_outcome": g.pilot_outcome,
                "assets_inspected_count": g.assets_inspected_count,
                "raw_observations_count": g.raw_observations_count,
                "verified_findings_count": g.verified_findings_count,
                "reportable_vulnerabilities_count": g.reportable_vulnerabilities_count,
                "evidence_artifact_path": g.evidence_artifact_path,
                "evidence_sha256": g.evidence_sha256,
                "summary": g.summary,
                "started_at": g.started_at.isoformat() if g.started_at else None,
            }
            for g in rows
        ]
    )


@router.post("/pilots", response_model=ResponseEnvelope[Dict[str, Any]], status_code=status.HTTP_201_CREATED, summary="Record External Pilot Engagement")
def record_external_pilot(payload: ExternalPilotPayload, db: Session = Depends(get_db)):
    try:
        eng = ExternalEngagementService.record_engagement(db, **payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return ResponseEnvelope(
        data={
            "id": eng.id,
            "engagement_code": eng.engagement_code,
            "official_domain": eng.official_domain,
            "engagement_mode": eng.engagement_mode,
            "pilot_outcome": eng.pilot_outcome,
            "evidence_sha256": eng.evidence_sha256,
        }
    )


@router.get("/analytics", response_model=ResponseEnvelope[Dict[str, Any]], summary="Real-World External Operational Analytics")
def get_external_analytics(db: Session = Depends(get_db)):
    return ResponseEnvelope(data=ExternalEngagementService.compute_external_operational_analytics(db))


@router.get("/backups", response_model=ResponseEnvelope[Dict[str, Any]], summary="Backup Ledger & Security/Privacy Audit")
def list_backups_and_privacy_audit(db: Session = Depends(get_db)):
    records = db.query(BackupAuditRecord).order_by(BackupAuditRecord.recorded_at.desc()).all()
    privacy = ExternalEngagementService.security_privacy_audit(db)
    return ResponseEnvelope(
        data={
            "security_privacy_audit": privacy,
            "backups": [
                {
                    "id": b.id,
                    "backup_phase": b.backup_phase,
                    "file_path": b.file_path,
                    "file_sha256": b.file_sha256,
                    "file_size_bytes": b.file_size_bytes,
                    "integrity_check_result": b.integrity_check_result,
                    "restore_verified": b.restore_verified,
                    "export_authorized_by": b.export_authorized_by,
                    "recorded_at": b.recorded_at.isoformat() if b.recorded_at else None,
                }
                for b in records
            ],
        }
    )


@router.post("/backups/create", response_model=ResponseEnvelope[Dict[str, Any]], status_code=status.HTTP_201_CREATED, summary="Create Verified SQLite Engagement Backup")
def create_engagement_backup(payload: BackupCreatePayload, db: Session = Depends(get_db)):
    db_path_str = settings.DATABASE_URL.replace("sqlite:///", "")
    rec = ExternalEngagementService.create_verified_backup(
        db=db,
        db_file_path=Path(db_path_str),
        backup_phase=payload.backup_phase,
        engagement_id=payload.engagement_id,
        export_authorized_by=payload.export_authorized_by,
        notes=payload.notes,
    )
    return ResponseEnvelope(
        data={
            "id": rec.id,
            "backup_phase": rec.backup_phase,
            "file_path": rec.file_path,
            "file_sha256": rec.file_sha256,
            "integrity_check_result": rec.integrity_check_result,
        }
    )


@router.post("/backups/{backup_id}/verify-restore", response_model=ResponseEnvelope[Dict[str, Any]], summary="Verify Backup Restore Integrity")
def verify_backup_restore_endpoint(backup_id: str, db: Session = Depends(get_db)):
    try:
        res = ExternalEngagementService.verify_backup_restore(
            db=db,
            record_id=backup_id,
            temp_restore_dir=Path("backups/restore_checks"),
        )
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return ResponseEnvelope(data=res)


class PolicyRevalidatePayload(BaseModel):
    operator_actor: str = "human_operator"
    policy_text: Optional[str] = None
    policy_url: Optional[str] = None


@router.post("/programs/{dossier_id}/revalidate-policy", response_model=ResponseEnvelope[Dict[str, Any]], summary="Revalidate Program Policy and Scope")
def revalidate_policy_endpoint(
    dossier_id: str,
    payload: PolicyRevalidatePayload,
    db: Session = Depends(get_db),
):
    """
    Phase AB Workstream A: Revalidates policy hash, expiration, and scope before engagement.
    """
    try:
        res = ProgramAuthorizationService.revalidate_program_policy(
            db=db,
            dossier_id=dossier_id,
            operator_actor=payload.operator_actor,
            policy_text=payload.policy_text,
            policy_url=payload.policy_url,
        )
        return ResponseEnvelope(data=res)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


class RetestExecutePayload(BaseModel):
    finding_id: str
    claimed_fix_date: Optional[datetime] = None
    claimed_fix_notes: Optional[str] = None
    probe_response_status: Optional[int] = 200
    probe_response_headers: Optional[Dict[str, str]] = None
    probe_response_body: Optional[str] = None
    retest_tool_version: str = "ProofHuntX-RetestEngine v2.6.0"
    operator_notes: Optional[str] = None
    submission_id: Optional[str] = None
    engagement_id: Optional[str] = None


@router.post("/retest", response_model=ResponseEnvelope[Dict[str, Any]], status_code=status.HTTP_201_CREATED, summary="Execute Remediation Retest Probe")
def execute_retest_endpoint(
    payload: RetestExecutePayload,
    db: Session = Depends(get_db),
):
    """
    Phase AB Workstream G: Captures empirical before/after remediation probe and classifies outcome.
    """
    from app.services.remediation_verification_service import RemediationVerificationService
    try:
        rec = RemediationVerificationService.execute_retest_and_compare(
            db=db,
            finding_id=payload.finding_id,
            claimed_fix_date=payload.claimed_fix_date,
            claimed_fix_notes=payload.claimed_fix_notes,
            probe_response_status=payload.probe_response_status,
            probe_response_headers=payload.probe_response_headers,
            probe_response_body=payload.probe_response_body,
            retest_tool_version=payload.retest_tool_version,
            operator_notes=payload.operator_notes,
            submission_id=payload.submission_id,
            engagement_id=payload.engagement_id,
        )
        return ResponseEnvelope(
            data={
                "id": rec.id,
                "retest_code": rec.retest_code,
                "target_domain": rec.target_domain,
                "affected_url": rec.affected_url,
                "retest_outcome": rec.retest_outcome,
                "http_status_before": rec.http_status_before,
                "http_status_after": rec.http_status_after,
                "response_diff_summary": rec.response_diff_summary,
                "human_signoff": rec.human_signoff,
            }
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


class RetestSignoffPayload(BaseModel):
    operator_name: str = Field(..., min_length=2)
    close_finding: bool = True
    signoff_notes: Optional[str] = None


@router.post("/retest/{record_id}/signoff", response_model=ResponseEnvelope[Dict[str, Any]], summary="Sign-off Remediation Retest")
def signoff_retest_endpoint(
    record_id: str,
    payload: RetestSignoffPayload,
    db: Session = Depends(get_db),
):
    """
    Phase AB Workstream G: Human operator sign-off to close or confirm retested finding.
    """
    from app.services.remediation_verification_service import RemediationVerificationService
    try:
        res = RemediationVerificationService.sign_off_remediation(
            db=db,
            retest_record_id=record_id,
            operator_name=payload.operator_name,
            close_finding=payload.close_finding,
            signoff_notes=payload.signoff_notes,
        )
        return ResponseEnvelope(data=res)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/retest", response_model=ResponseEnvelope[List[Dict[str, Any]]], summary="List Remediation Retest Records")
def list_retests_endpoint(db: Session = Depends(get_db)):
    from app.models.remediation import RemediationRetestRecord
    records = db.query(RemediationRetestRecord).order_by(RemediationRetestRecord.created_at.desc()).all()
    return ResponseEnvelope(
        data=[
            {
                "id": r.id,
                "finding_id": r.finding_id,
                "retest_code": r.retest_code,
                "target_domain": r.target_domain,
                "affected_url": r.affected_url,
                "retest_outcome": r.retest_outcome,
                "http_status_before": r.http_status_before,
                "http_status_after": r.http_status_after,
                "response_diff_summary": r.response_diff_summary,
                "human_signoff": r.human_signoff,
                "signed_off_by": r.signed_off_by,
                "retest_executed_at": r.retest_executed_at.isoformat() if r.retest_executed_at else None,
            }
            for r in records
        ]
    )


class DossierPackagePayload(BaseModel):
    finding_id: Optional[str] = None
    target_id: Optional[str] = None
    engagement_id: Optional[str] = None
    operator_actor: str = "human_operator"


@router.post("/dossier/package", response_model=ResponseEnvelope[Dict[str, Any]], summary="Generate Evidence ZIP Dossier Package")
def generate_dossier_package_endpoint(
    payload: DossierPackagePayload,
    db: Session = Depends(get_db),
):
    """
    Phase AB Workstream D: Generates a complete forensic ZIP dossier with original/derived separation,
    redacted payloads, and SHA-256 verification manifest.
    """
    from app.services.evidence_vault import EvidenceVaultService
    try:
        res = EvidenceVaultService.generate_dossier_package(
            db=db,
            finding_id=payload.finding_id,
            target_id=payload.target_id,
            engagement_id=payload.engagement_id,
            operator_actor=payload.operator_actor,
        )
        return ResponseEnvelope(data=res)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


