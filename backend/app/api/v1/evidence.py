"""
Module 12: Evidence Vault CRUD & Verification API Router.
"""
import base64
from typing import Optional, List
from pathlib import Path
from fastapi import APIRouter, Depends, Query, status, HTTPException
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Finding, FindingEvidence, Target
from app.schemas.finding import FindingEvidenceCreate, FindingEvidenceResponse
from app.schemas.common import ResponseEnvelope, PaginatedResponse
from app.exceptions import EntityNotFoundException
from app.utils.query_builder import apply_sorting, paginate_query
from app.services.evidence_vault import EvidenceVaultService

router = APIRouter()


class EvidenceExportRequest(BaseModel):
    target_id: Optional[str] = None
    finding_id: Optional[str] = None


class EvidenceVerifyBatchRequest(BaseModel):
    target_id: Optional[str] = None


@router.get("/evidence", response_model=ResponseEnvelope[PaginatedResponse[FindingEvidenceResponse]], summary="List Evidence Artifacts")
def list_evidence(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    target_id: Optional[str] = Query(None, description="Filter by target UUID"),
    finding_id: Optional[str] = Query(None, description="Filter by finding UUID"),
    evidence_type: Optional[str] = Query(None, description="Filter by evidence type"),
    integrity_status: Optional[str] = Query(None, description="Filter by integrity status (INTACT, CORRUPTED, MISSING)"),
    sort_by: Optional[str] = Query("created_at"),
    sort_order: Optional[str] = Query("desc"),
    db: Session = Depends(get_db),
):
    """List paginated evidence artifacts across findings and targets."""
    query = db.query(FindingEvidence)

    if target_id:
        query = query.filter(FindingEvidence.target_id == target_id)
    if finding_id:
        query = query.filter(FindingEvidence.finding_id == finding_id)
    if evidence_type:
        query = query.filter(FindingEvidence.evidence_type == evidence_type.upper())
    if integrity_status:
        query = query.filter(FindingEvidence.integrity_status == integrity_status.upper())

    query = apply_sorting(query, FindingEvidence, sort_by, sort_order)
    items, total, pages = paginate_query(query, page, page_size)

    return ResponseEnvelope(
        data=PaginatedResponse(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            pages=pages,
        )
    )


@router.post("/evidence", response_model=ResponseEnvelope[FindingEvidenceResponse], status_code=status.HTTP_201_CREATED, summary="Create / Attach Evidence")
def create_evidence(payload: FindingEvidenceCreate, db: Session = Depends(get_db)):
    """
    Manually attach an evidence artifact to a finding or target:
    - Calculates SHA-256 hash.
    - Sanitizes sensitive authentication credentials, passwords, and tokens.
    - Prevents accidental overwriting.
    """
    if payload.target_id:
        t = db.query(Target).filter(Target.id == payload.target_id).first()
        if not t:
            raise EntityNotFoundException("Target", payload.target_id)
    if payload.finding_id:
        f = db.query(Finding).filter(Finding.id == payload.finding_id).first()
        if not f:
            raise EntityNotFoundException("Finding", payload.finding_id)
        if not payload.target_id:
            payload.target_id = f.target_id

    # If payload contains raw text or JSON, store sanitized version
    clean_payload = None
    if payload.payload_data:
        clean_payload = EvidenceVaultService.sanitize_payload(payload.payload_data)
        if isinstance(clean_payload, (dict, list)):
            import json
            clean_payload = json.dumps(clean_payload, indent=2)

    # Compute hash if missing
    calculated_hash = payload.sha256_hash
    if not calculated_hash and clean_payload:
        calculated_hash = EvidenceVaultService.calculate_sha256(clean_payload.encode("utf-8"))

    evidence = FindingEvidence(
        target_id=payload.target_id,
        finding_id=payload.finding_id,
        evidence_type=payload.evidence_type.upper(),
        file_path=payload.file_path,
        file_size_bytes=payload.file_size_bytes or (len(clean_payload.encode("utf-8")) if clean_payload else 0),
        content_type=payload.content_type or "text/plain",
        payload_data=clean_payload,
        caption=payload.caption or f"{payload.evidence_type} Evidence",
        sha256_hash=calculated_hash,
        integrity_status="INTACT",
    )
    db.add(evidence)
    db.commit()
    db.refresh(evidence)

    EvidenceVaultService.update_evidence_index(db)
    return ResponseEnvelope(message="Evidence artifact created successfully", data=evidence)


@router.post("/findings/{finding_id}/evidence", response_model=ResponseEnvelope[FindingEvidenceResponse], status_code=status.HTTP_201_CREATED, summary="Attach Evidence to Finding")
def attach_finding_evidence(finding_id: str, payload: FindingEvidenceCreate, db: Session = Depends(get_db)):
    """Attach evidence artifact to a specific finding."""
    payload.finding_id = finding_id
    return create_evidence(payload, db)


@router.post("/targets/{target_id}/evidence", response_model=ResponseEnvelope[FindingEvidenceResponse], status_code=status.HTTP_201_CREATED, summary="Attach Evidence to Target")
def attach_target_evidence(target_id: str, payload: FindingEvidenceCreate, db: Session = Depends(get_db)):
    """Attach evidence artifact directly to a target scope."""
    payload.target_id = target_id
    return create_evidence(payload, db)


@router.get("/evidence/reconciliation", response_model=ResponseEnvelope[dict], summary="Reconcile Evidence Database vs Physical Disk")
def reconcile_evidence_vault(db: Session = Depends(get_db)):
    """
    Reconciles SQLite FindingEvidence records against physical files under data/evidence/.
    Explicitly separates inline DB payload SHA-256 verification from physical disk artifact coverage,
    quarantined test stubs, and historical Phase N/O validation exports.
    """
    report = EvidenceVaultService.reconcile_database_and_disk(db)
    return ResponseEnvelope(
        message=report.get("honest_assessment", "Evidence reconciliation complete."),
        data=report,
    )


@router.get("/evidence/forensic-audit", response_model=ResponseEnvelope[dict], summary="7-Tier Forensic Evidence Audit")
def get_evidence_forensic_audit(
    persist: bool = Query(default=False, description="Persist classification and recovery audit logs"),
    db: Session = Depends(get_db),
):
    """Classifies all vault artifacts across the 7 Phase Y forensic classes and checks backup availability."""
    from app.services.evidence_recovery_service import EvidenceRecoveryService
    res = EvidenceRecoveryService.run_forensic_audit(db, persist_classifications=persist)
    return ResponseEnvelope(data=res)


@router.get("/evidence/findings-needing-evidence", response_model=ResponseEnvelope[list], summary="List Findings Needing Substantive Evidence")
def list_findings_needing_evidence(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)):
    """Identifies findings lacking real screenshots or full HTTP captures."""
    from app.services.evidence_recovery_service import EvidenceRecoveryService
    return ResponseEnvelope(data=EvidenceRecoveryService.get_findings_needing_evidence(db, limit=limit))


@router.post("/evidence/{evidence_id}/recover", response_model=ResponseEnvelope[dict], summary="Attempt Non-Destructive Backup Recovery")
def recover_evidence_from_backup(evidence_id: str, db: Session = Depends(get_db)):
    """Recovers a missing or corrupted evidence artifact from matching SHA-256 backup archives only."""
    from app.services.evidence_recovery_service import EvidenceRecoveryService
    try:
        res = EvidenceRecoveryService.recover_evidence_item(db, evidence_id)
        return ResponseEnvelope(data=res)
    except ValueError:
        raise EntityNotFoundException("FindingEvidence", evidence_id)


@router.post("/evidence/scan-secrets", response_model=ResponseEnvelope[dict], summary="Pre-Export Secret & PII Check")
def scan_payload_for_secrets(payload: dict):
    """Scans arbitrary text/JSON payload for unredacted secrets, tokens, private keys, or credentials before export."""
    from app.services.evidence_intelligence_service import SensitiveDataRedactor
    text = str(payload.get("content") or "")
    hits = SensitiveDataRedactor.scan_for_secrets(text)
    return ResponseEnvelope(data={
        "has_sensitive_data": len(hits) > 0,
        "hits_count": len(hits),
        "hits": hits,
        "redacted_preview": SensitiveDataRedactor.redact(text)[:1000] if hits else None,
    })


@router.post("/evidence/capture-browser", response_model=ResponseEnvelope[dict], summary="Capture Rich Playwright Evidence")
async def capture_browser_evidence_endpoint(payload: dict, db: Session = Depends(get_db)):
    """Captures desktop full-page PNG, mobile PNG, optional element PNG, redirect chain, and console errors."""
    from app.services.evidence_intelligence_service import EvidenceIntelligenceService
    from app.services.authorization_governance_service import AuthorizationGovernanceService
    target_id = payload.get("target_id")
    url = payload.get("url")
    if not target_id or not url:
        raise HTTPException(status_code=400, detail="target_id and url are required")
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)
    # Only allow local lab or authorized targets for active Playwright navigation
    if not AuthorizationGovernanceService.is_local_lab_domain(target.domain):
        auth_eval = AuthorizationGovernanceService.evaluate_authorization(target)
        if not auth_eval.get("active_scan_allowed"):
            raise HTTPException(status_code=403, detail="Target is restricted to passive inspection; complete authorization checklist first.")
    res = await EvidenceIntelligenceService.capture_rich_browser_evidence(
        db=db,
        target_id=target_id,
        url=url,
        finding_id=payload.get("finding_id"),
        element_selector=payload.get("element_selector"),
        capture_mobile=bool(payload.get("capture_mobile", True)),
    )
    return ResponseEnvelope(message="Browser evidence captured successfully", data=res)


@router.get("/evidence/vault/index", response_model=ResponseEnvelope[dict], summary="Get Evidence Vault Index")
def get_vault_index(db: Session = Depends(get_db)):
    """Retrieves live evidence vault index."""
    idx_path = EvidenceVaultService.update_evidence_index(db)
    import json
    with open(idx_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return ResponseEnvelope(data=data)


@router.get("/evidence/{evidence_id}", response_model=ResponseEnvelope[FindingEvidenceResponse], summary="Get Evidence Artifact")
def get_evidence(evidence_id: str, db: Session = Depends(get_db)):
    """Retrieve an evidence artifact by ID."""
    evidence = db.query(FindingEvidence).filter(FindingEvidence.id == evidence_id).first()
    if not evidence:
        raise EntityNotFoundException("FindingEvidence", evidence_id)
    return ResponseEnvelope(data=evidence)


@router.post("/evidence/{evidence_id}/verify", response_model=ResponseEnvelope[dict], summary="Verify Evidence Integrity")
def verify_single_evidence(evidence_id: str, db: Session = Depends(get_db)):
    """Performs cryptographic SHA-256 verification of an evidence artifact on disk."""
    res = EvidenceVaultService.verify_evidence_integrity(db, evidence_id)
    if not res.get("success", True) and "error" in res:
        raise EntityNotFoundException("FindingEvidence", evidence_id)
    return ResponseEnvelope(message=f"Evidence integrity status: {res.get('status')}", data=res)


@router.post("/evidence/verify-all", response_model=ResponseEnvelope[dict], summary="Audit Vault Integrity")
def verify_all_vault_evidence(payload: Optional[EvidenceVerifyBatchRequest] = None, db: Session = Depends(get_db)):
    """Audits entire evidence vault or target-scoped evidence for missing or corrupted files."""
    t_id = payload.target_id if payload else None
    report = EvidenceVaultService.verify_all_evidence(db, target_id=t_id)
    return ResponseEnvelope(
        message=f"Vault audit complete: {report['intact_count']} intact, {report['corrupted_count']} corrupted, {report['missing_count']} missing.",
        data=report,
    )


@router.get("/evidence/{evidence_id}/preview", response_model=ResponseEnvelope[dict], summary="Preview Evidence Content")
def preview_evidence(evidence_id: str, db: Session = Depends(get_db)):
    """Returns preview payload (base64 for images, parsed text/JSON for logs)."""
    evidence = db.query(FindingEvidence).filter(FindingEvidence.id == evidence_id).first()
    if not evidence:
        raise EntityNotFoundException("FindingEvidence", evidence_id)

    raw_bytes, c_type, size = EvidenceVaultService.get_evidence_file_content(evidence)
    if raw_bytes is None:
        return ResponseEnvelope(
            success=False,
            message="Evidence file not found on disk",
            data={"status": "MISSING", "id": evidence.id},
        )

    is_image = "image" in c_type.lower()
    preview_data = ""
    if is_image:
        preview_data = f"data:{c_type};base64,{base64.b64encode(raw_bytes).decode('ascii')}"
    else:
        try:
            preview_data = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            preview_data = f"<binary data: {size} bytes>"

    return ResponseEnvelope(
        data={
            "id": evidence.id,
            "evidence_type": evidence.evidence_type,
            "content_type": c_type,
            "file_size_bytes": size,
            "is_image": is_image,
            "preview_data": preview_data,
            "sha256_hash": evidence.sha256_hash,
            "integrity_status": evidence.integrity_status,
        }
    )


@router.get("/evidence/{evidence_id}/download", summary="Download Evidence File")
def download_evidence(evidence_id: str, db: Session = Depends(get_db)):
    """Downloads the physical evidence file from the local vault."""
    evidence = db.query(FindingEvidence).filter(FindingEvidence.id == evidence_id).first()
    if not evidence:
        raise EntityNotFoundException("FindingEvidence", evidence_id)

    if evidence.file_path and Path(evidence.file_path).exists():
        return FileResponse(
            path=evidence.file_path,
            media_type=evidence.content_type or "application/octet-stream",
            filename=Path(evidence.file_path).name,
        )

    if evidence.payload_data:
        return Response(
            content=evidence.payload_data,
            media_type=evidence.content_type or "text/plain",
            headers={"Content-Disposition": f"attachment; filename=evidence_{evidence.id}.txt"},
        )

    raise HTTPException(status_code=404, detail="Evidence file missing on disk")


@router.post("/evidence/export", response_model=ResponseEnvelope[dict], summary="Export Evidence Package")
def export_evidence(payload: Optional[EvidenceExportRequest] = None, db: Session = Depends(get_db)):
    """
    Exports evidence into a secure .zip archive with manifest.json and CHECKSUMS.sha256.
    """
    t_id = payload.target_id if payload else None
    f_id = payload.finding_id if payload else None

    zip_path = EvidenceVaultService.export_evidence_package(db, target_id=t_id, finding_id=f_id)
    return ResponseEnvelope(
        message="Evidence package exported successfully",
        data={
            "package_path": zip_path,
            "package_filename": Path(zip_path).name,
            "size_bytes": Path(zip_path).stat().st_size,
        },
    )


@router.delete("/evidence/{evidence_id}", response_model=ResponseEnvelope[dict], summary="Delete Evidence Artifact")
def delete_evidence(evidence_id: str, db: Session = Depends(get_db)):
    """Delete an evidence artifact and its physical file from disk."""
    evidence = db.query(FindingEvidence).filter(FindingEvidence.id == evidence_id).first()
    if not evidence:
        raise EntityNotFoundException("FindingEvidence", evidence_id)

    # Remove physical file if in vault
    if evidence.file_path and Path(evidence.file_path).exists():
        try:
            Path(evidence.file_path).unlink()
        except Exception:
            pass

    db.delete(evidence)
    db.commit()
    EvidenceVaultService.update_evidence_index(db)
    return ResponseEnvelope(message="Evidence artifact deleted successfully", data={"id": evidence_id})
