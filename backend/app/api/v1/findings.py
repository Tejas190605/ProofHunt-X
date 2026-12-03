"""Module 10: Finding Management CRUD API Router."""
import json
from datetime import datetime, timezone
from typing import Optional, List
from fastapi import APIRouter, Depends, Query, status, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Finding, Target, ActivityHistory, ActivityAction
from app.models.canonical_defect import CanonicalDefect, CanonicalDefectAuditLog
from app.schemas.finding import (
    FindingCreate,
    FindingUpdate,
    FindingReviewUpdate,
    FindingResponse,
    FindingDetailResponse,
)
from app.schemas.common import ResponseEnvelope, PaginatedResponse
from app.exceptions import EntityNotFoundException
from app.utils.query_builder import apply_search, apply_sorting, paginate_query
from app.services.canonical_finding_service import CanonicalFindingService

router = APIRouter()


class CanonicalMergeRequest(BaseModel):
    source_defect_ids: List[str]
    target_defect_id: str
    reason: str = Field(..., min_length=3)
    operator_name: str = "operator"


class CanonicalSplitRequest(BaseModel):
    finding_ids: List[str]
    new_title: Optional[str] = None
    defect_scope: Optional[str] = None
    reason: str = Field(..., min_length=3)
    operator_name: str = "operator"


class ReassignFindingRequest(BaseModel):
    target_defect_id: Optional[str] = None
    new_title: Optional[str] = None
    defect_scope: Optional[str] = None
    reason: str = Field(default="Operator reassignment", min_length=3)
    operator_name: str = "operator"


@router.get("/findings", response_model=ResponseEnvelope[PaginatedResponse[FindingResponse]], summary="List Findings")
def list_findings(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    target_id: Optional[str] = Query(None, description="Filter by target UUID"),
    audit_type: Optional[str] = Query(None, description="Filter by audit type"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    status: Optional[str] = Query(None, description="Filter by status"),
    search: Optional[str] = Query(None, description="Search title, category, description, or URL"),
    sort_by: Optional[str] = Query("created_at"),
    sort_order: Optional[str] = Query("desc"),
    db: Session = Depends(get_db),
):
    """List and filter standardized findings across any or all audit types."""
    query = db.query(Finding)

    if target_id:
        query = query.filter(Finding.target_id == target_id)
    if audit_type:
        query = query.filter(Finding.audit_type == audit_type.upper())
    if severity:
        query = query.filter(Finding.severity == severity.upper())
    if status:
        query = query.filter(Finding.status == status.upper())

    query = apply_search(query, Finding, search, ["title", "category", "description", "affected_url"])
    query = apply_sorting(query, Finding, sort_by, sort_order)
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


@router.post("/findings", response_model=ResponseEnvelope[FindingResponse], status_code=status.HTTP_201_CREATED, summary="Create Standardized Finding")
def create_finding(payload: FindingCreate, db: Session = Depends(get_db)):
    """Create a standardized finding (Security, Functional, Accessibility, SEO, or Performance)."""
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise EntityNotFoundException("Target", payload.target_id)

    finding_data = payload.model_dump()
    if isinstance(finding_data.get("reproduction_steps"), list):
        finding_data["reproduction_steps"] = json.dumps(finding_data["reproduction_steps"])
    if isinstance(finding_data.get("raw_details"), dict):
        finding_data["raw_details"] = json.dumps(finding_data["raw_details"])

    if hasattr(finding_data["audit_type"], "value"):
        finding_data["audit_type"] = finding_data["audit_type"].value
    if hasattr(finding_data["severity"], "value"):
        finding_data["severity"] = finding_data["severity"].value
    if hasattr(finding_data["status"], "value"):
        finding_data["status"] = finding_data["status"].value

    from app.services.assessment_category_service import AssessmentCategoryService, DomainSeparationError
    try:
        finding_data["assessment_domain"] = AssessmentCategoryService.assert_finding_domain_consistent(
            finding_data["audit_type"],
            finding_data.get("assessment_domain"),
        )
    except DomainSeparationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    finding = Finding(**finding_data)
    db.add(finding)
    db.commit()
    db.refresh(finding)

    # Activity log
    log = ActivityHistory(
        target_id=target.id,
        action=ActivityAction.CREATE.value,
        entity_type="Finding",
        entity_id=finding.id,
        details=json.dumps({"title": finding.title, "audit_type": finding.audit_type, "severity": finding.severity}),
    )
    db.add(log)
    db.commit()

    return ResponseEnvelope(
        message="Standardized finding created successfully",
        data=finding,
    )


@router.get("/findings/canonical", response_model=ResponseEnvelope[dict], summary="List Canonical Defects & Raw Mapping Summary")
def list_canonical_defects(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    target_id: Optional[str] = Query(None),
    defect_scope: Optional[str] = Query(None),
    audit_type: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """Lists canonical deduplicated defects alongside raw observation summary and target metadata."""
    query = db.query(CanonicalDefect).filter(CanonicalDefect.status == "ACTIVE")
    if target_id:
        query = query.filter(CanonicalDefect.target_id == target_id)
    if defect_scope:
        query = query.filter(CanonicalDefect.defect_scope == defect_scope.upper())
    if audit_type:
        query = query.filter(CanonicalDefect.audit_type == audit_type.upper())
    if severity:
        query = query.filter(CanonicalDefect.severity == severity.upper())
    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            (CanonicalDefect.title.ilike(term))
            | (CanonicalDefect.category.ilike(term))
        )

    total = query.count()
    pages = max(1, (total + page_size - 1) // page_size)
    rows = (
        query.order_by(CanonicalDefect.raw_observation_count.desc(), CanonicalDefect.updated_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    target_domains = {t.id: t.domain for t in db.query(Target.id, Target.domain).all()}
    items = [
        {
            "id": d.id,
            "target_id": d.target_id,
            "target_domain": target_domains.get(d.target_id, ""),
            "canonical_key": d.canonical_key,
            "title": d.title,
            "audit_type": d.audit_type,
            "category": d.category,
            "severity": d.severity,
            "defect_scope": d.defect_scope,
            "representative_finding_id": d.representative_finding_id,
            "raw_observation_count": d.raw_observation_count,
            "status": d.status,
            "notes": d.notes,
            "affected_urls_count": len({f.affected_url for f in d.findings if f.affected_url}),
            "distinct_engines": sorted({f.audit_type for f in d.findings if f.audit_type}),
            "created_at": d.created_at.isoformat() if d.created_at else None,
            "updated_at": d.updated_at.isoformat() if d.updated_at else None,
        }
        for d in rows
    ]
    summary = CanonicalFindingService.get_canonical_summary(db, target_id=target_id)
    return ResponseEnvelope(
        data={
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "pages": pages,
            "summary": summary,
        }
    )


@router.post("/findings/canonical/cluster", response_model=ResponseEnvelope[dict], summary="Run Canonical Defect Clustering")
def cluster_canonical_defects(
    target_id: Optional[str] = Query(None),
    operator_name: str = Query("operator"),
    db: Session = Depends(get_db),
):
    """Non-destructively clusters raw observations into CanonicalDefect records."""
    res = CanonicalFindingService.cluster_findings(db, target_id=target_id, operator_name=operator_name)
    return ResponseEnvelope(
        message=f"Canonical clustering complete: {res['canonical_defects_count']} canonical defects from {res['raw_observations_count']} raw observations.",
        data=res,
    )


@router.post("/findings/canonical/merge", response_model=ResponseEnvelope[dict], summary="Merge Canonical Defects")
def merge_canonical_defects(payload: CanonicalMergeRequest, db: Session = Depends(get_db)):
    try:
        merged = CanonicalFindingService.merge_canonical_defects(
            db,
            source_defect_ids=payload.source_defect_ids,
            target_defect_id=payload.target_defect_id,
            reason=payload.reason,
            operator_name=payload.operator_name,
        )
        return ResponseEnvelope(
            message="Canonical defects merged successfully",
            data={
                "id": merged.id,
                "title": merged.title,
                "raw_observation_count": merged.raw_observation_count,
                "defect_scope": merged.defect_scope,
            },
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get("/findings/canonical/{defect_id}", response_model=ResponseEnvelope[dict], summary="Get Canonical Defect Cluster Details")
def get_canonical_defect_detail(defect_id: str, db: Session = Depends(get_db)):
    defect = db.query(CanonicalDefect).filter(CanonicalDefect.id == defect_id).first()
    if not defect:
        raise EntityNotFoundException("CanonicalDefect", defect_id)

    logs = (
        db.query(CanonicalDefectAuditLog)
        .filter(CanonicalDefectAuditLog.canonical_defect_id == defect_id)
        .order_by(CanonicalDefectAuditLog.created_at.desc())
        .all()
    )
    return ResponseEnvelope(
        data={
            "id": defect.id,
            "target_id": defect.target_id,
            "canonical_key": defect.canonical_key,
            "title": defect.title,
            "audit_type": defect.audit_type,
            "category": defect.category,
            "severity": defect.severity,
            "defect_scope": defect.defect_scope,
            "representative_finding_id": defect.representative_finding_id,
            "raw_observation_count": defect.raw_observation_count,
            "status": defect.status,
            "notes": defect.notes,
            "raw_findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "audit_type": f.audit_type,
                    "severity": f.severity,
                    "affected_url": f.affected_url,
                    "verification_status": f.verification_status,
                    "confidence_score": f.confidence_score,
                }
                for f in defect.findings
            ],
            "audit_logs": [
                {
                    "id": lg.id,
                    "action": lg.action,
                    "affected_finding_ids": lg.affected_finding_ids,
                    "previous_defect_id": lg.previous_defect_id,
                    "new_defect_id": lg.new_defect_id,
                    "reason": lg.reason,
                    "operator_name": lg.operator_name,
                    "created_at": lg.created_at.isoformat() if lg.created_at else None,
                }
                for lg in logs
            ],
        }
    )


@router.post("/findings/canonical/{defect_id}/split", response_model=ResponseEnvelope[dict], summary="Split Canonical Defect Cluster")
def split_canonical_defect(defect_id: str, payload: CanonicalSplitRequest, db: Session = Depends(get_db)):
    try:
        new_defect = CanonicalFindingService.split_canonical_defect(
            db,
            source_defect_id=defect_id,
            finding_ids=payload.finding_ids,
            new_title=payload.new_title,
            defect_scope=payload.defect_scope,
            reason=payload.reason,
            operator_name=payload.operator_name,
        )
        return ResponseEnvelope(
            message="Canonical defect split into new cluster successfully",
            data={
                "new_defect_id": new_defect.id,
                "title": new_defect.title,
                "raw_observation_count": new_defect.raw_observation_count,
                "defect_scope": new_defect.defect_scope,
            },
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.post("/findings/{finding_id}/reassign-canonical", response_model=ResponseEnvelope[dict], summary="Reassign Finding Canonical Cluster")
def reassign_finding_canonical(finding_id: str, payload: ReassignFindingRequest, db: Session = Depends(get_db)):
    try:
        dest = CanonicalFindingService.reassign_finding(
            db,
            finding_id=finding_id,
            target_defect_id=payload.target_defect_id,
            new_title=payload.new_title,
            defect_scope=payload.defect_scope,
            reason=payload.reason,
            operator_name=payload.operator_name,
        )
        return ResponseEnvelope(
            message="Finding reassigned to canonical cluster",
            data={
                "finding_id": finding_id,
                "canonical_defect_id": dest.id,
                "canonical_title": dest.title,
                "defect_scope": dest.defect_scope,
                "raw_observation_count": dest.raw_observation_count,
            },
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get("/findings/{finding_id}", response_model=ResponseEnvelope[FindingDetailResponse], summary="Get Finding Details")
def get_finding_detail(finding_id: str, db: Session = Depends(get_db)):
    """Retrieve full details of a finding including evidence, validation history, and assessments."""
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise EntityNotFoundException("Finding", finding_id)
    return ResponseEnvelope(data=finding)


@router.put("/findings/{finding_id}", response_model=ResponseEnvelope[FindingResponse], summary="Update Finding")
def update_finding(finding_id: str, payload: FindingUpdate, db: Session = Depends(get_db)):
    """Update finding attributes, triage status, or remediation advice."""
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise EntityNotFoundException("Finding", finding_id)

    update_dict = payload.model_dump(exclude_unset=True)
    if "reproduction_steps" in update_dict and isinstance(update_dict["reproduction_steps"], list):
        update_dict["reproduction_steps"] = json.dumps(update_dict["reproduction_steps"])
    if "raw_details" in update_dict and isinstance(update_dict["raw_details"], dict):
        update_dict["raw_details"] = json.dumps(update_dict["raw_details"])

    for k in ["severity", "status"]:
        if k in update_dict and hasattr(update_dict[k], "value"):
            update_dict[k] = update_dict[k].value

    for field, value in update_dict.items():
        setattr(finding, field, value)

    db.commit()
    db.refresh(finding)

    return ResponseEnvelope(
        message="Finding updated successfully",
        data=finding,
    )


@router.delete("/findings/{finding_id}", response_model=ResponseEnvelope[dict], summary="Delete Finding")
def delete_finding(finding_id: str, db: Session = Depends(get_db)):
    """Delete a finding and all associated evidence cascades."""
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise EntityNotFoundException("Finding", finding_id)

    db.delete(finding)
    db.commit()
    return ResponseEnvelope(message="Finding deleted successfully", data={"id": finding_id})


@router.post("/findings/detect-duplicates", response_model=ResponseEnvelope[list], summary="Detect Duplicate Findings")
def detect_duplicates(
    target_id: Optional[str] = Query(None, description="Optional target UUID filter"),
    threshold: float = Query(0.80, ge=0.5, le=1.0, description="Similarity threshold (0.5 - 1.0)"),
    db: Session = Depends(get_db),
):
    """Scan and establish duplicate/related relationships across findings."""
    from app.services.duplicate_service import DuplicateService
    links = DuplicateService.detect_duplicates(db, target_id=target_id, similarity_threshold=threshold)
    return ResponseEnvelope(
        message=f"Deduplication scan complete: {len(links)} duplicate pair(s) detected.",
        data=links,
    )


@router.get("/findings/{finding_id}/duplicates", response_model=ResponseEnvelope[list], summary="Get Finding Duplicates")
def get_finding_duplicates(finding_id: str, db: Session = Depends(get_db)):
    """List duplicate and related relationships for a specific finding."""
    from app.services.duplicate_service import DuplicateService
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise EntityNotFoundException("Finding", finding_id)

    duplicates = DuplicateService.get_finding_duplicates(db, finding_id)
    return ResponseEnvelope(data=duplicates)


@router.post("/findings/{finding_id}/mark-duplicate", response_model=ResponseEnvelope[dict], summary="Mark Finding As Duplicate")
def mark_finding_as_duplicate(
    finding_id: str,
    canonical_id: str = Query(..., description="Canonical finding UUID to link to"),
    notes: Optional[str] = Query(None, description="Researcher notes on duplicate relationship"),
    db: Session = Depends(get_db),
):
    """Mark a finding as duplicate of an existing canonical finding."""
    from app.services.duplicate_service import DuplicateService
    try:
        rel = DuplicateService.mark_duplicate(db, duplicate_id=finding_id, canonical_id=canonical_id, notes=notes)
        return ResponseEnvelope(
            message="Finding marked as duplicate and suppressed.",
            data={"relationship_id": rel.id, "canonical_id": canonical_id, "duplicate_id": finding_id},
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.patch("/findings/{finding_id}/review", response_model=ResponseEnvelope[FindingDetailResponse], summary="Review Finding & Update Lifecycle")
def review_finding(
    finding_id: str,
    payload: FindingReviewUpdate,
    db: Session = Depends(get_db),
):
    """
    Operator review endpoint enforcing mandatory human rationale, expected/actual
    behavior, and signer identity when confirming VERIFIED or FALSE_POSITIVE.
    """
    from app.services.finding_verification_service import FindingVerificationService
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise EntityNotFoundException("Finding", finding_id)

    try:
        FindingVerificationService.confirm_human_verification(
            db=db,
            finding=finding,
            verification_status=payload.verification_status or finding.verification_status or "OBSERVED",
            human_verified_by=payload.human_verified_by,
            verification_rationale=payload.verification_rationale,
            expected_behavior=payload.expected_behavior,
            actual_behavior=payload.actual_behavior,
            reproduction_steps=payload.reproduction_steps,
            limitations_notes=payload.limitations_notes,
            reviewer_decision=payload.reviewer_decision,
            reviewer_notes=payload.reviewer_notes,
            confidence_score=payload.confidence_score,
            remediation_status=payload.remediation_status,
            disclosure_eligible=payload.disclosure_eligible,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    log = ActivityHistory(
        target_id=finding.target_id,
        entity_type="Finding",
        entity_id=finding.id,
        action=ActivityAction.UPDATE.value,
        details=(
            f"Human operator ({finding.human_verified_by or 'operator'}) reviewed finding '{finding.title}': "
            f"Status={finding.verification_status}, Decision={finding.reviewer_decision}, Eligible={finding.disclosure_eligible}"
        ),
    )
    db.add(log)
    db.commit()
    db.refresh(finding)

    return ResponseEnvelope(message="Finding review updated successfully", data=finding)


@router.post("/findings/{finding_id}/human-verify", response_model=ResponseEnvelope[FindingDetailResponse], summary="Human Confirmation Transition")
def human_verify_finding(
    finding_id: str,
    payload: FindingReviewUpdate,
    db: Session = Depends(get_db),
):
    """Dedicated explicit Phase X human verification transition endpoint."""
    return review_finding(finding_id=finding_id, payload=payload, db=db)


@router.post("/findings/{finding_id}/render-browser", response_model=ResponseEnvelope[dict], summary="Execute Playwright Browser Rendering")
def render_finding_in_browser(
    finding_id: str,
    timeout_ms: int = Query(15000, ge=3000, le=60000),
    capture_screenshot: bool = Query(True),
    db: Session = Depends(get_db),
):
    """
    Executes controlled Playwright browser rendering on finding's affected URL.
    Captures rendered DOM, full-page screenshot, and differential analysis.
    """
    from app.services.browser_rendering_service import BrowserRenderingService, BrowserSecurityViolation
    from app.models.finding import FindingEvidence
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise EntityNotFoundException("Finding", finding_id)

    target_domain = finding.target.domain if finding.target else None
    try:
        render_result = BrowserRenderingService.render_page(
            url=finding.affected_url,
            target_domain=target_domain,
            timeout_ms=timeout_ms,
            capture_screenshot=capture_screenshot,
        )

        # Attach screenshot to evidence if generated
        if render_result.get("screenshot_path") and render_result.get("screenshot_sha256"):
            from pathlib import Path as _Path
            from app.models.enums import EvidenceClass
            ss_path = render_result["screenshot_path"]
            f_size = _Path(ss_path).stat().st_size if _Path(ss_path).exists() else None
            ev = FindingEvidence(
                finding_id=finding.id,
                target_id=finding.target_id,
                evidence_type="SCREENSHOT",
                evidence_class=EvidenceClass.PHYSICAL_SCREENSHOT.value,
                file_path=ss_path,
                file_size_bytes=f_size,
                content_type="image/png",
                sha256_hash=render_result["screenshot_sha256"],
                integrity_status="VERIFIED",
                captured_url=finding.affected_url,
                captured_at=datetime.now(timezone.utc),
                artifact_readable=bool(f_size and f_size > 0),
                is_metadata_stub=False,
                caption=f"Playwright Rendered Full-Page Screenshot ({render_result['page_title']})",
            )
            db.add(ev)

        # Compare with raw static details if present
        diff = BrowserRenderingService.compare_static_vs_rendered(
            static_html="",
            rendered_html=render_result.get("rendered_html", ""),
        )

        finding.verification_method = "PLAYWRIGHT_RENDER"
        finding.last_verified_at = datetime.now(timezone.utc)
        db.commit()

        return ResponseEnvelope(
            message="Browser rendering completed successfully",
            data={
                "finding_id": finding.id,
                "affected_url": finding.affected_url,
                "page_title": render_result.get("page_title"),
                "status_code": render_result.get("status_code"),
                "duration_ms": render_result.get("duration_ms"),
                "screenshot_path": render_result.get("screenshot_path"),
                "screenshot_sha256": render_result.get("screenshot_sha256"),
                "rendered_elements_count": diff.get("rendered_element_count"),
                "is_client_side_rendered": diff.get("is_client_side_rendered"),
                "limitations_detected": diff.get("limitations_detected"),
            },
        )
    except BrowserSecurityViolation as bsv:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(bsv))
    except Exception as ex:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Browser rendering failed: {ex}")


@router.post("/findings/{finding_id}/verify", response_model=ResponseEnvelope[dict], summary="Execute Empirical Real-World Verification")
async def verify_finding_empirically(
    finding_id: str,
    allow_browser_fallback: bool = Query(True),
    db: Session = Depends(get_db),
):
    """
    Executes real-world multi-step verification probing the affected URL with polite retries,
    HTTP status classification, Playwright browser recovery, and lifecycle calibration.
    """
    from app.services.real_world_verification_service import RealWorldVerificationService
    try:
        res = await RealWorldVerificationService.verify_finding(
            db=db,
            finding_id=finding_id,
            allow_browser_fallback=allow_browser_fallback,
        )
        return ResponseEnvelope(
            message="Empirical finding verification completed",
            data={
                "finding_id": res.finding_id,
                "verification_status": res.verification_status,
                "confidence_score": res.confidence_score,
                "http_status": res.http_status,
                "response_time_ms": res.response_time_ms,
                "is_reproducible": res.is_reproducible,
                "notes": res.notes,
                "browser_recovery_used": res.browser_recovery_used,
                "screenshot_path": res.screenshot_path,
            },
        )
    except ValueError as ve:
        raise EntityNotFoundException("Finding", finding_id)
    except Exception as ex:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Verification failed: {ex}")


class ManualReviewPayload(BaseModel):
    decision: str = Field(..., description="MANUAL_REVIEW_APPROVED or MANUAL_REVIEW_REJECTED")
    operator_name: str = Field(..., min_length=2)
    rationale: str = Field(..., min_length=5)


@router.post("/findings/{finding_id}/manual-review", response_model=ResponseEnvelope[FindingResponse], summary="Submit Manual Review Sign-Off")
def review_finding_manual_gate_endpoint(
    finding_id: str,
    payload: ManualReviewPayload,
    db: Session = Depends(get_db),
):
    """
    Phase AB Workstream C: Human operator review gate for high-impact or uncertain findings.
    """
    from app.services.finding_verification_service import FindingVerificationService
    try:
        updated = FindingVerificationService.review_finding_manual_gate(
            db=db,
            finding_id=finding_id,
            decision=payload.decision,
            operator_name=payload.operator_name,
            rationale=payload.rationale,
        )
        return ResponseEnvelope(
            message=f"Manual review completed with decision: {payload.decision}",
            data=updated,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))


class CVSS4CalculatorRequest(BaseModel):
    av: str = "N"
    ac: str = "L"
    at: str = "N"
    pr: str = "N"
    ui: str = "N"
    vc: str = "H"
    vi: str = "H"
    va: str = "N"
    sc: str = "N"
    si: str = "N"
    sa: str = "N"


@router.post("/findings/cvss4-calculator", response_model=ResponseEnvelope[dict], summary="Calculate FIRST CVSS v4.0 Score")
def calculate_cvss4_endpoint(payload: CVSS4CalculatorRequest):
    """Calculates official FIRST CVSS v4.0 base score and macrovector."""
    from app.services.finding_intelligence_service import FindingIntelligenceService
    res = FindingIntelligenceService.calculate_cvss4_base_score(
        av=payload.av,
        ac=payload.ac,
        at=payload.at,
        pr=payload.pr,
        ui=payload.ui,
        vc=payload.vc,
        vi=payload.vi,
        va=payload.va,
        sc=payload.sc,
        si=payload.si,
        sa=payload.sa,
    )
    return ResponseEnvelope(data=res)


@router.post("/findings/{finding_id}/enrich-intelligence", response_model=ResponseEnvelope[dict], summary="Enrich Finding with CVSS v4.0, CWE, and Completeness")
def enrich_finding_endpoint(finding_id: str, db: Session = Depends(get_db)):
    """Enriches finding with CVSS v4.0, CWE taxonomy, and evidence completeness scoring."""
    from app.services.finding_intelligence_service import FindingIntelligenceService
    try:
        enriched = FindingIntelligenceService.enrich_finding_intelligence(db=db, finding_id=finding_id)
        return ResponseEnvelope(
            data={
                "finding_id": enriched.id,
                "title": enriched.title,
                "cwe_id": enriched.cwe_id,
                "cwe_name": enriched.cwe_name,
                "cvss4_score": enriched.cvss4_score,
                "cvss4_vector": enriched.cvss4_vector,
                "evidence_completeness_score": enriched.evidence_completeness_score,
            }
        )
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve))

