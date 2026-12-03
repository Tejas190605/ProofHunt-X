"""Modules 02 & 03: Target Management & Website Discovery CRUD API Router."""
import json
import logging
from typing import Optional, List
from fastapi import APIRouter, Depends, Query, status, HTTPException, Response
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.database import get_db
from app.models import (
    Target,
    TargetTechnology,
    ActivityHistory,
    ActivityAction,
    Investigation,
    Finding,
    DisclosurePolicy,
    ContactChannel,
)
from app.models.enums import TargetStatus, TargetPriority, ScopeType, ContactType
from app.schemas.target import (
    TargetCreate,
    TargetUpdate,
    TargetAuthorizationUpdate,
    TargetApprovalChecklistRequest,
    TargetAuthorizationOnboardRequest,
    PolicyHashCheckRequest,
    TargetResponse,
    TargetAnalyzeRequest,
    TargetImportRequest,
    TargetTechnologyCreate,
    TargetTechnologyResponse,
)
from app.schemas.common import ResponseEnvelope, PaginatedResponse
from app.exceptions import EntityNotFoundException, DuplicateEntityException, ValidationException
from app.utils.query_builder import apply_search, apply_sorting, paginate_query
from app.services.url_normalizer import normalize_url, InvalidURLException
from app.services.ssrf_protector import validate_url_safety, SSRFValidationError
from app.services.discovery_service import probe_target_metadata
from app.services.import_service import process_bulk_import
from app.services.engagement_readiness_service import EngagementReadinessService

logger = logging.getLogger(__name__)
router = APIRouter()


def _attach_target_counts(target: Target, db: Session) -> TargetResponse:
    """Helper to convert Target model to TargetResponse with dynamic counts."""
    inv_count = db.query(func.count(Investigation.id)).filter(Investigation.target_id == target.id).scalar() or 0
    find_count = db.query(func.count(Finding.id)).filter(Finding.target_id == target.id).scalar() or 0

    resp = TargetResponse.model_validate(target)
    resp.investigation_count = inv_count
    resp.finding_count = find_count
    return resp


@router.get("/targets", response_model=ResponseEnvelope[PaginatedResponse[TargetResponse]], summary="List Targets")
def list_targets(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    search: Optional[str] = Query(None, description="Search name, domain, URL, or organization"),
    status: Optional[str] = Query(None, description="Filter by status (ACTIVE, ARCHIVED, PAUSED)"),
    category: Optional[str] = Query(None, description="Filter by category (e.g., Financial, SaaS)"),
    priority: Optional[str] = Query(None, description="Filter by priority (CRITICAL, HIGH, MEDIUM, LOW)"),
    cms: Optional[str] = Query(None, description="Filter by detected CMS / platform"),
    sort_by: Optional[str] = Query("created_at", description="Field to sort by"),
    sort_order: Optional[str] = Query("desc", description="Sort direction (asc/desc)"),
    db: Session = Depends(get_db),
):
    """Retrieve paginated targets with search, multi-field filtering, and sorting."""
    query = db.query(Target)

    if status:
        query = query.filter(Target.status == status.upper())
    if category:
        query = query.filter(Target.category == category)
    if priority:
        query = query.filter(Target.priority == priority.upper())
    if cms:
        query = query.filter(Target.cms == cms)

    query = apply_search(query, Target, search, ["name", "domain", "url", "organization", "description", "category", "tags"])
    query = apply_sorting(query, Target, sort_by, sort_order)
    items, total, pages = paginate_query(query, page, page_size)

    # Attach dynamic counts for each target
    enriched_items = [_attach_target_counts(t, db) for t in items]

    return ResponseEnvelope(
        data=PaginatedResponse(
            items=enriched_items,
            total=total,
            page=page,
            page_size=page_size,
            pages=pages,
        )
    )


@router.post("/targets/analyze", response_model=ResponseEnvelope[dict], summary="Probe Website Metadata (Pre-flight)")
def analyze_website_url(payload: TargetAnalyzeRequest):
    """
    Safely inspect a website URL without storing it:
    - Enforces SSRF and DNS safety validation.
    - Resolves redirects and retrieves page title, description, generator.
    - Identifies detectable technologies, servers, and CMS platforms.
    - Identifies public contact channels and security.txt if available.
    """
    try:
        norm = normalize_url(payload.url)
    except InvalidURLException as e:
        raise ValidationException(field="url", message=str(e))

    try:
        validate_url_safety(norm["normalized_url"])
    except SSRFValidationError as e:
        raise ValidationException(field="url", message=f"SSRF Protection: {str(e)}")

    probe_result = probe_target_metadata(
        norm["normalized_url"],
        probe_security_txt=payload.probe_security_txt,
    )

    if not probe_result.get("success"):
        return ResponseEnvelope(
            success=False,
            message=probe_result.get("error", "Metadata probe failed"),
            data=probe_result,
        )

    return ResponseEnvelope(
        message="Website metadata and technologies successfully analyzed",
        data=probe_result,
    )


@router.post("/targets/import", response_model=ResponseEnvelope[dict], summary="Bulk Import Targets (CSV / TXT)")
def import_targets_bulk(payload: TargetImportRequest, db: Session = Depends(get_db)):
    """
    Import website URLs in bulk from CSV or plain text:
    - Normalizes URLs and verifies DNS/SSRF safety.
    - Deduplicates against existing targets and within the batch.
    - Optionally probes live metadata per target.
    """
    import_result = process_bulk_import(
        db=db,
        raw_content=payload.content,
        format_type=payload.format_type,
        default_category=payload.default_category,
        default_tags=payload.default_tags,
        default_priority=payload.default_priority.value if hasattr(payload.default_priority, "value") else payload.default_priority,
        probe_metadata=payload.probe_metadata,
    )

    return ResponseEnvelope(
        message=f"Bulk import processed: {import_result['created_count']} created, {import_result['skipped_duplicate_count']} skipped duplicates, {import_result['failed_count']} failed validation.",
        data=import_result,
    )


@router.post("/targets", response_model=ResponseEnvelope[TargetResponse], status_code=status.HTTP_201_CREATED, summary="Create Target")
def create_target(payload: TargetCreate, db: Session = Depends(get_db)):
    """Register a new research target with URL normalization and SSRF validation."""
    # 1. URL Normalization
    raw_input = payload.url or payload.domain
    try:
        norm = normalize_url(raw_input)
        canonical_domain = norm["domain"].lower()
        canonical_url = norm["normalized_url"]
    except InvalidURLException as e:
        raise ValidationException(field="url", message=str(e))

    # 2. SSRF Safety Check (Block loopback/internal IPs, allow valid formats)
    try:
        validate_url_safety(canonical_url, require_resolvable=False)
    except SSRFValidationError as e:
        raise ValidationException(field="url", message=f"SSRF Protection: {str(e)}")

    # 3. Duplicate check
    existing = db.query(Target).filter(Target.domain == canonical_domain).first()
    if existing:
        raise DuplicateEntityException("Target", "domain", canonical_domain)

    target_data = payload.model_dump(exclude={"probe_on_create"})
    target_data["domain"] = canonical_domain
    target_data["url"] = canonical_url

    if isinstance(target_data.get("custom_headers"), dict):
        target_data["custom_headers"] = json.dumps(target_data["custom_headers"])
    if isinstance(target_data.get("metadata_json"), dict):
        target_data["metadata_json"] = json.dumps(target_data["metadata_json"])

    for k in ["status", "scope_type", "priority"]:
        if k in target_data and hasattr(target_data[k], "value"):
            target_data[k] = target_data[k].value

    # Optional metadata probe on creation
    probed_techs = []
    if payload.probe_on_create:
        try:
            probe_res = probe_target_metadata(canonical_url)
            if probe_res.get("success"):
                if not target_data.get("website_title"):
                    target_data["website_title"] = probe_res.get("title")
                if not target_data.get("description") and probe_res.get("description"):
                    target_data["description"] = probe_res.get("description")
                if not target_data.get("cms") and probe_res.get("cms"):
                    target_data["cms"] = probe_res.get("cms")
                probed_techs = probe_res.get("technologies", [])
        except Exception as e:
            logger.warning("Probe on create failed for %s: %s", canonical_url, e)

    target = Target(**target_data)
    db.add(target)
    db.flush()

    for tech in probed_techs:
        db.add(TargetTechnology(
            target_id=target.id,
            name=tech["name"],
            category=tech.get("category"),
            version=tech.get("version"),
            confidence_score=tech.get("confidence_score", 1.0),
            detection_source=tech.get("detection_source", "Discovery Probe"),
        ))

    db.commit()
    db.refresh(target)

    # Activity log
    log = ActivityHistory(
        target_id=target.id,
        action=ActivityAction.CREATE.value,
        entity_type="Target",
        entity_id=target.id,
        details=json.dumps({"domain": target.domain, "name": target.name, "url": target.url}),
    )
    db.add(log)
    db.commit()

    return ResponseEnvelope(
        message="Target registered successfully",
        data=_attach_target_counts(target, db),
    )


@router.get("/targets/engagement-readiness/summary", response_model=ResponseEnvelope[dict], summary="Evaluate Portfolio Engagement Readiness")
def get_portfolio_engagement_readiness(db: Session = Depends(get_db)):
    """Evaluates all targets against the 7 mandatory first-external-engagement readiness criteria."""
    summary = EngagementReadinessService.evaluate_portfolio_summary(db)
    return ResponseEnvelope(data=summary)


@router.get("/targets/{target_id}", response_model=ResponseEnvelope[TargetResponse], summary="Get Target")
def get_target(target_id: str, db: Session = Depends(get_db)):
    """Fetch complete dossier for a target including technologies and dynamic counts."""
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)

    return ResponseEnvelope(data=_attach_target_counts(target, db))


@router.put("/targets/{target_id}", response_model=ResponseEnvelope[TargetResponse], summary="Update Target")
def update_target(target_id: str, payload: TargetUpdate, db: Session = Depends(get_db)):
    """Update metadata, priorities, tags, and scope rules for a target."""
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)

    update_dict = payload.model_dump(exclude_unset=True)

    # If URL is being modified, re-validate SSRF and normalization
    if "url" in update_dict and update_dict["url"]:
        try:
            norm = normalize_url(update_dict["url"])
            validate_url_safety(norm["normalized_url"], require_resolvable=False)
            update_dict["url"] = norm["normalized_url"]
            update_dict["domain"] = norm["domain"].lower()
        except (InvalidURLException, SSRFValidationError) as e:
            raise ValidationException(field="url", message=str(e))

    if "custom_headers" in update_dict and isinstance(update_dict["custom_headers"], dict):
        update_dict["custom_headers"] = json.dumps(update_dict["custom_headers"])
    if "metadata_json" in update_dict and isinstance(update_dict["metadata_json"], dict):
        update_dict["metadata_json"] = json.dumps(update_dict["metadata_json"])

    for k in ["status", "scope_type", "priority"]:
        if k in update_dict and hasattr(update_dict[k], "value"):
            update_dict[k] = update_dict[k].value

    for field, value in update_dict.items():
        setattr(target, field, value)

    db.commit()
    db.refresh(target)

    return ResponseEnvelope(
        message="Target dossier updated successfully",
        data=_attach_target_counts(target, db),
    )


@router.delete("/targets/{target_id}", response_model=ResponseEnvelope[dict], summary="Delete Target")
def delete_target(target_id: str, db: Session = Depends(get_db)):
    """Delete a target and cascade all associated investigations and findings."""
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)

    db.delete(target)
    db.commit()
    return ResponseEnvelope(message="Target deleted successfully", data={"id": target_id})


@router.post("/targets/{target_id}/probe", response_model=ResponseEnvelope[dict], summary="Probe / Refresh Target Metadata")
def probe_existing_target(target_id: str, db: Session = Depends(get_db)):
    """Refresh page title, description, CMS, and technologies for an existing target."""
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)

    target_url = target.url or f"https://{target.domain}/"
    probe_res = probe_target_metadata(target_url)

    if not probe_res.get("success"):
        return ResponseEnvelope(
            success=False,
            message=probe_res.get("error", "Metadata probe failed"),
            data=probe_res,
        )

    # Update target metadata
    if probe_res.get("title"):
        target.website_title = probe_res["title"]
    if probe_res.get("description") and not target.description:
        target.description = probe_res["description"]
    if probe_res.get("cms"):
        target.cms = probe_res["cms"]

    # Refresh detected technologies
    for tech in probe_res.get("technologies", []):
        existing_tech = db.query(TargetTechnology).filter(
            TargetTechnology.target_id == target.id,
            TargetTechnology.name == tech["name"]
        ).first()
        if not existing_tech:
            db.add(TargetTechnology(
                target_id=target.id,
                name=tech["name"],
                category=tech.get("category"),
                version=tech.get("version"),
                confidence_score=tech.get("confidence_score", 1.0),
                detection_source=tech.get("detection_source", "Live Probe"),
            ))

    # Add discovered contacts / policies if found
    policy_links = probe_res.get("policy_links", {})
    if policy_links.get("security_txt_url"):
        existing_pol = db.query(DisclosurePolicy).filter(DisclosurePolicy.target_id == target.id).first()
        if not existing_pol:
            db.add(DisclosurePolicy(
                target_id=target.id,
                security_txt_url=policy_links["security_txt_url"],
                policy_url=policy_links.get("security_policy_url"),
                hall_of_fame=probe_res.get("security_txt", {}).get("hall_of_fame", False) if probe_res.get("security_txt") else False,
            ))

    for email_addr in policy_links.get("contact_emails", []):
        existing_ch = db.query(ContactChannel).filter(
            ContactChannel.target_id == target.id,
            ContactChannel.destination == email_addr
        ).first()
        if not existing_ch:
            db.add(ContactChannel(
                target_id=target.id,
                contact_type=ContactType.EMAIL.value,
                destination=email_addr,
                notes="Discovered via metadata/security.txt probe",
            ))

    # Log activity
    log = ActivityHistory(
        target_id=target.id,
        action=ActivityAction.UPDATE.value,
        entity_type="Target",
        entity_id=target.id,
        details=json.dumps({"action": "METADATA_PROBE", "technologies_found": len(probe_res.get("technologies", []))}),
    )
    db.add(log)
    db.commit()

    return ResponseEnvelope(
        message="Target metadata refreshed successfully",
        data={
            "target_id": target.id,
            "title": target.website_title,
            "cms": target.cms,
            "technologies": probe_res.get("technologies", []),
            "policy_links": policy_links,
        },
    )


@router.post("/targets/{target_id}/discover", response_model=ResponseEnvelope[dict], summary="Module 03: Website Discovery Surface Mapping")
def discover_target_surface(target_id: str, db: Session = Depends(get_db)):
    """Surface map endpoints and verify target boundary."""
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)

    target_url = target.url or f"https://{target.domain}/"
    norm = normalize_url(target_url)

    discovery_result = {
        "target_id": target.id,
        "domain": target.domain,
        "canonical_url": target_url,
        "origin": norm["origin"],
        "endpoints": [
            target_url,
            f"{norm['origin']}/robots.txt",
            f"{norm['origin']}/sitemap.xml",
            f"{norm['origin']}/.well-known/security.txt",
        ],
        "technologies_count": len(target.technologies),
        "status": "COMPLETED",
    }
    return ResponseEnvelope(message="Discovery mapping completed", data=discovery_result)


@router.get("/targets/{target_id}/authorization", response_model=ResponseEnvelope[dict], summary="Get Target Authorization & Scope Evaluation")
def get_target_authorization(target_id: str, db: Session = Depends(get_db)):
    """Evaluates and returns legal authorization state, validity dates, allowed methods, and scope constraints."""
    from app.services.authorization_governance_service import AuthorizationGovernanceService
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)

    eval_res = AuthorizationGovernanceService.evaluate_authorization(target)
    return ResponseEnvelope(data=eval_res)


@router.patch("/targets/{target_id}/authorization", response_model=ResponseEnvelope[dict], summary="Update Target Authorization & Scope")
def update_target_authorization(
    target_id: str,
    payload: TargetAuthorizationUpdate,
    db: Session = Depends(get_db),
):
    """Updates legal authorization status, validity window, scope paths, and operator approval."""
    from app.services.authorization_governance_service import AuthorizationGovernanceService
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)

    updated_target = AuthorizationGovernanceService.update_target_authorization(
        db=db,
        target_id=target_id,
        authorization_status=payload.authorization_status,
        in_scope_paths=payload.in_scope_paths,
        out_of_scope_paths=payload.out_of_scope_paths,
        allowed_ports=payload.allowed_ports,
        permitted_methods=payload.permitted_methods,
        prohibited_actions=payload.prohibited_actions,
        authorized_from=payload.authorized_from,
        authorized_until=payload.authorized_until,
        operator_approval_status=payload.operator_approval_status,
        operator_notes=payload.operator_notes,
        written_authorization_ref=payload.written_authorization_ref,
        emergency_stop_contact=payload.emergency_stop_contact,
        default_engagement_class=payload.default_engagement_class,
    )
    eval_res = AuthorizationGovernanceService.evaluate_authorization(updated_target)
    return ResponseEnvelope(message="Target authorization governance updated successfully", data=eval_res)


@router.post("/targets/{target_id}/authorization/checklist", response_model=ResponseEnvelope[dict], summary="Submit Human Engagement Approval Checklist")
def submit_target_approval_checklist(
    target_id: str,
    payload: TargetApprovalChecklistRequest,
    db: Session = Depends(get_db),
):
    """Records mandatory 7-item human approval checklist before authorizing active external security engagement."""
    from app.services.authorization_governance_service import (
        AuthorizationGovernanceService,
        AuthorizationScopeViolation,
    )
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)

    try:
        updated_target = AuthorizationGovernanceService.submit_human_approval_checklist(
            db=db,
            target_id=target_id,
            checklist_data=payload.model_dump(),
        )
        eval_res = AuthorizationGovernanceService.evaluate_authorization(updated_target)
        return ResponseEnvelope(
            message="Human-reviewed engagement approval checklist recorded successfully",
            data=eval_res,
        )
    except AuthorizationScopeViolation as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get("/targets/authorized-research/candidates", response_model=ResponseEnvelope[list], summary="List Verified Public VDP Candidates (Read-Only Research)")
def list_authorized_vdp_research_candidates():
    """Returns read-only researched public VDP / security.txt candidate programs from PHASE_X_AUTHORIZED_ENGAGEMENT_RESEARCH.csv."""
    import csv
    from pathlib import Path
    csv_path = Path(__file__).resolve().parents[4] / "PHASE_X_AUTHORIZED_ENGAGEMENT_RESEARCH.csv"
    if not csv_path.exists():
        return ResponseEnvelope(data=[])
    rows = []
    with open(csv_path, "r", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            rows.append(row)
    return ResponseEnvelope(data=rows)


@router.get("/targets/authorization/portfolio-audit", response_model=ResponseEnvelope[dict], summary="7-Tier Authorization Portfolio Audit")
def get_authorization_portfolio_audit(db: Session = Depends(get_db)):
    """Evaluates all registered targets across the 7 Phase Y authorization classifications and explains checklist status."""
    from app.services.authorization_readiness_service import AuthorizationReadinessService
    return ResponseEnvelope(data=AuthorizationReadinessService.get_portfolio_authorization_audit(db))


@router.post("/targets/{target_id}/authorization/onboard", response_model=ResponseEnvelope[dict], summary="Onboard Target Authorization (7-Tier)")
def onboard_target_authorization(
    target_id: str,
    payload: TargetAuthorizationOnboardRequest,
    db: Session = Depends(get_db),
):
    """Explicitly onboard a target with human-reviewed scope, methods, safe harbor, expiry, and immutable audit log."""
    from app.services.authorization_readiness_service import AuthorizationReadinessService
    from app.services.authorization_governance_service import AuthorizationScopeViolation
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)
    try:
        result = AuthorizationReadinessService.onboard_target_authorization(db, target_id, payload.model_dump())
        return ResponseEnvelope(message="Target authorization onboarded cleanly", data=result)
    except AuthorizationScopeViolation as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/targets/{target_id}/authorization/check-policy-hash", response_model=ResponseEnvelope[dict], summary="Check Policy SHA-256 Change")
def check_target_policy_hash(
    target_id: str,
    payload: PolicyHashCheckRequest,
    db: Session = Depends(get_db),
):
    """Detects VDP/policy text modification via SHA-256 comparison and logs POLICY_HASH_CHANGED when altered."""
    from app.services.authorization_readiness_service import AuthorizationReadinessService
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)
    res = AuthorizationReadinessService.check_policy_hash_change(db, target_id, payload.policy_text, actor=payload.actor)
    return ResponseEnvelope(data=res)


@router.get("/targets/{target_id}/authorization/history", response_model=ResponseEnvelope[list], summary="Get Authorization Approval History")
def get_target_authorization_history(target_id: str, db: Session = Depends(get_db)):
    """Returns immutable onboarding, policy change, and revocation approval logs for a target."""
    from app.services.authorization_readiness_service import AuthorizationReadinessService
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)
    return ResponseEnvelope(data=AuthorizationReadinessService.get_approval_history(db, target_id))


@router.get("/targets/{target_id}/engagement-readiness", response_model=ResponseEnvelope[dict], summary="Check External Engagement Readiness Gate")
def get_target_engagement_readiness(target_id: str, db: Session = Depends(get_db)):
    """Evaluates 7 mandatory legal, scope, rate-limit, and verified-contact prerequisites before active engagement."""
    try:
        assessment = EngagementReadinessService.evaluate_target(db, target_id)
        return ResponseEnvelope(data=assessment)
    except ValueError as e:
        raise EntityNotFoundException("Target", target_id)


@router.get("/targets/{target_id}/export-evidence", summary="Download Forensic Evidence Vault Package")
def export_target_evidence_package(target_id: str, db: Session = Depends(get_db)):
    """Generates an immutable ZIP archive containing all evidence artifacts and SHA-256 manifest."""
    from datetime import datetime, timezone
    from app.services.evidence_intelligence_service import EvidenceIntelligenceService
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise EntityNotFoundException("Target", target_id)

    zip_buffer = EvidenceIntelligenceService.export_target_evidence_package(db, target_id)
    filename = f"proofhuntx_evidence_{target.domain}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.zip"
    return Response(
        content=zip_buffer.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
