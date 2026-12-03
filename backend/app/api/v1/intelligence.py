"""
ProofHunt X — Phase T: Investigation Intelligence & Outcomes API Router.
Exposes endpoints for:
1. Operational 7-lane priority queue & root-cause clustering
2. Finding correlation and false positive suppression
3. Website change tracking & snapshot deltas
4. Organization contact dossiers & RFC 9116 security.txt discovery
5. 14-section multi-format professional reporting (MD, HTML, CSV)
6. 12-state CVD disclosure tracking with SLA monitoring & human approval
7. Empirical investigation analytics & CSV export
"""
import logging
from datetime import datetime
from typing import Optional, Dict, Any
from fastapi import APIRouter, Depends, Query, HTTPException, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.common import ResponseEnvelope
from app.schemas.intelligence import (
    InvestigationQueueOut,
    RootCauseClustersOut,
    WebsiteChangeTimelineOut,
    WebsiteSnapshotOut,
    OrganizationDossierOut,
    InvestigationAnalyticsOut,
)
from app.services.investigation_intelligence_service import InvestigationIntelligenceService
from app.services.website_change_monitoring_service import WebsiteChangeMonitoringService
from app.services.professional_report_generator import ProfessionalReportGenerator
from app.services.organization_intelligence_service import OrganizationIntelligenceService
from app.services.disclosure_tracking_service import DisclosureTrackingService
from app.services.investigation_analytics_service import InvestigationAnalyticsService
from app.services.operator_workflow_service import OperatorWorkflowService

logger = logging.getLogger("proofhuntx.api.intelligence")

router = APIRouter(prefix="/intelligence")


class SuppressFPRequest(BaseModel):
    reason: str
    notes: Optional[str] = None


class CaptureSnapshotRequest(BaseModel):
    url: Optional[str] = None
    notes: Optional[str] = None


class DisclosureStageUpdateRequest(BaseModel):
    target_stage: str
    notes: Optional[str] = None
    manual_operator_approval: bool = False


class CompleteWorkflowStepRequest(BaseModel):
    operator_name: str = "Local Operator"
    notes: Optional[str] = None
    manual_signoff: bool = False
    enforce_sequential: bool = True


# ---------------------------------------------------------------------------
# 1. Operational 7-Lane Queue & Root-Cause Clustering
# ---------------------------------------------------------------------------
@router.get("/queue", response_model=ResponseEnvelope[InvestigationQueueOut], summary="Investigation Queue")
def get_investigation_queue(
    limit_per_lane: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    """Returns the 7-lane operational investigation queue with multi-factor priority scoring."""
    queue = InvestigationIntelligenceService.build_investigation_queue(db, limit_per_lane=limit_per_lane)
    return ResponseEnvelope(data=queue)


@router.get("/root-causes", response_model=ResponseEnvelope[RootCauseClustersOut], summary="Root Cause Clusters")
def get_root_cause_clusters(db: Session = Depends(get_db)):
    """Clusters active findings across all targets into systemic root causes with remediation guidance."""
    clusters = InvestigationIntelligenceService.cluster_root_causes(db)
    return ResponseEnvelope(data=clusters)


@router.get("/findings/{finding_id}/related", response_model=ResponseEnvelope[Dict[str, Any]], summary="Related Findings")
def get_related_findings(finding_id: str, db: Session = Depends(get_db)):
    """Discovers cross-engine and same-host related findings with shared root causes."""
    related = InvestigationIntelligenceService.get_related_findings(db, finding_id)
    return ResponseEnvelope(data=related)


@router.post("/findings/{finding_id}/suppress-fp", response_model=ResponseEnvelope[Dict[str, Any]], summary="Suppress False Positive")
def suppress_false_positive(
    finding_id: str,
    payload: SuppressFPRequest,
    db: Session = Depends(get_db),
):
    """Suppresses a false positive with an audit trail and activity log."""
    try:
        finding = InvestigationIntelligenceService.suppress_false_positive(
            db, finding_id, reason=payload.reason, operator_notes=payload.notes
        )
        return ResponseEnvelope(
            data={"finding_id": finding.id, "remediation_status": finding.remediation_status, "suppressed": True},
            message="Finding successfully marked as false positive.",
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


# ---------------------------------------------------------------------------
# 2. Website Change Tracking & Snapshots
# ---------------------------------------------------------------------------
@router.get("/targets/{target_id}/timeline", response_model=ResponseEnvelope[WebsiteChangeTimelineOut], summary="Website Change Timeline")
def get_website_change_timeline(target_id: str, db: Session = Depends(get_db)):
    """Retrieves all snapshots and change events for a target website."""
    try:
        timeline = WebsiteChangeMonitoringService.get_change_timeline(db, target_id)
        return ResponseEnvelope(data=timeline)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.post("/targets/{target_id}/capture-snapshot", response_model=ResponseEnvelope[Dict[str, Any]], summary="Capture Website Snapshot")
def capture_website_snapshot(
    target_id: str,
    payload: Optional[CaptureSnapshotRequest] = None,
    db: Session = Depends(get_db),
):
    """Captures an authentic snapshot and computes cryptographic deltas against the previous snapshot."""
    url = payload.url if payload else None
    notes = payload.notes if payload else None
    try:
        snapshot, events = WebsiteChangeMonitoringService.capture_snapshot(
            db, target_id, url=url, notes=notes
        )
        return ResponseEnvelope(
            data={
                "snapshot_id": snapshot.id,
                "http_status": snapshot.http_status,
                "events_detected": len(events),
                "event_types": [e.event_type for e in events],
            },
            message=f"Captured snapshot with {len(events)} change events detected.",
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


# ---------------------------------------------------------------------------
# 3. Organization Intelligence & Dossier
# ---------------------------------------------------------------------------
@router.get("/targets/{target_id}/dossier", response_model=ResponseEnvelope[OrganizationDossierOut], summary="Organization Dossier")
def get_organization_dossier(target_id: str, db: Session = Depends(get_db)):
    """Retrieves comprehensive organization profile including security.txt, policy, and verified contacts."""
    try:
        dossier = OrganizationIntelligenceService.get_or_build_dossier(db, target_id)
        return ResponseEnvelope(data=dossier)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.post("/targets/{target_id}/discover-contacts", response_model=ResponseEnvelope[Dict[str, Any]], summary="Discover Organization Contacts")
def discover_organization_contacts(target_id: str, db: Session = Depends(get_db)):
    """Parses RFC 9116 security.txt and public security contact pages without guessing or scraping private emails."""
    try:
        contacts = OrganizationIntelligenceService.discover_contacts(db, target_id)
        return ResponseEnvelope(
            data={
                "target_id": target_id,
                "contacts_discovered": len(contacts),
                "contacts": [{"type": c.contact_type, "destination": c.destination} for c in contacts],
            },
            message=f"Discovered {len(contacts)} verified contact points.",
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.post("/targets/{target_id}/classify-engagement", response_model=ResponseEnvelope[Dict[str, Any]], summary="Classify External Organization Program & Scope")
def classify_target_engagement(
    target_id: str,
    payload: Dict[str, Any],
    db: Session = Depends(get_db),
):
    """Classifies external organization across the 6 Phase Y program tiers while separating security vs commercial prospects."""
    try:
        res = OrganizationIntelligenceService.build_engagement_profile(db, target_id, payload)
        return ResponseEnvelope(message="Organization engagement profile classified", data=res)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


# ---------------------------------------------------------------------------
# 4. Multi-Format Professional Report Generation
# ---------------------------------------------------------------------------
@router.get("/reports/{investigation_id}/export", summary="Export Professional Report")
def export_professional_report(
    investigation_id: str,
    format: str = Query(default="md", pattern="^(md|html|csv)$"),
    db: Session = Depends(get_db),
):
    """Generates an authentic 14-section report in Markdown, responsive print-ready HTML, or CSV."""
    try:
        content = ProfessionalReportGenerator.generate_report(
            db, investigation_id=investigation_id, report_format=format
        )
        media_types = {
            "md": "text/markdown; charset=utf-8",
            "html": "text/html; charset=utf-8",
            "csv": "text/csv; charset=utf-8",
        }
        filenames = {
            "md": f"ProofHuntX_Report_{investigation_id[:8]}.md",
            "html": f"ProofHuntX_Report_{investigation_id[:8]}.html",
            "csv": f"ProofHuntX_Findings_{investigation_id[:8]}.csv",
        }
        return Response(
            content=content,
            media_type=media_types[format],
            headers={"Content-Disposition": f'attachment; filename="{filenames[format]}"'},
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


# ---------------------------------------------------------------------------
# 5. CVD Disclosure Tracking & Outcome Management
# ---------------------------------------------------------------------------
@router.get("/disclosures/dashboard", response_model=ResponseEnvelope[Dict[str, Any]], summary="CVD Disclosure Dashboard")
def get_disclosure_dashboard(db: Session = Depends(get_db)):
    """Returns the 12-state CVD disclosure pipeline with overdue response SLA monitoring."""
    dashboard = DisclosureTrackingService.get_disclosure_dashboard(db)
    return ResponseEnvelope(data=dashboard)


@router.patch("/disclosures/{submission_id}/stage", response_model=ResponseEnvelope[Dict[str, Any]], summary="Advance Disclosure Stage")
def advance_disclosure_stage(
    submission_id: str,
    payload: DisclosureStageUpdateRequest,
    db: Session = Depends(get_db),
):
    """Transitions a disclosure across the 12-state CVD lifecycle with human operator confirmation."""
    try:
        sub = DisclosureTrackingService.update_disclosure_status(
            db=db,
            submission_id=submission_id,
            new_status=payload.target_stage,
            operator_notes=payload.notes,
            manual_approval_confirmed=payload.manual_operator_approval,
        )
        return ResponseEnvelope(
            data={
                "submission_id": sub.id,
                "status": sub.status,
                "is_acknowledged": sub.is_acknowledged,
                "is_resolved": sub.is_resolved,
            },
            message=f"Disclosure stage updated to {sub.status}.",
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


# ---------------------------------------------------------------------------
# 6. Empirical Analytics & CSV Export
# ---------------------------------------------------------------------------
@router.get("/analytics", response_model=ResponseEnvelope[InvestigationAnalyticsOut], summary="Investigation Analytics")
def get_investigation_analytics(
    start_date: Optional[str] = Query(None, description="ISO format start date"),
    end_date: Optional[str] = Query(None, description="ISO format end date"),
    db: Session = Depends(get_db),
):
    """Computes empirical metrics across investigations, findings, evidence completeness, and outcomes."""
    dt_start = datetime.fromisoformat(start_date) if start_date else None
    dt_end = datetime.fromisoformat(end_date) if end_date else None
    analytics = InvestigationAnalyticsService.compute_metrics(db, start_date=dt_start, end_date=dt_end)
    return ResponseEnvelope(data=analytics)


@router.get("/analytics/export", summary="Export Analytics CSV")
def export_analytics_csv(
    start_date: Optional[str] = Query(None, description="ISO format start date"),
    end_date: Optional[str] = Query(None, description="ISO format end date"),
    db: Session = Depends(get_db),
):
    """Exports authentic platform metrics to CSV."""
    dt_start = datetime.fromisoformat(start_date) if start_date else None
    dt_end = datetime.fromisoformat(end_date) if end_date else None
    csv_content = InvestigationAnalyticsService.export_metrics_csv(db, start_date=dt_start, end_date=dt_end)
    return Response(
        content=csv_content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="ProofHuntX_Analytics.csv"'},
    )


# ---------------------------------------------------------------------------
# 7. Workstream F: Persistent 10-Step Operator Investigation Workflow
# ---------------------------------------------------------------------------
@router.get("/targets/{target_id}/workflow", response_model=ResponseEnvelope[Dict[str, Any]], summary="Get Operator Workflow State")
def get_target_operator_workflow(target_id: str, db: Session = Depends(get_db)):
    """Retrieves the 10-step operator investigation workflow checklist and live target telemetry."""
    try:
        workflow = OperatorWorkflowService.get_or_init_workflow(db, target_id)
        return ResponseEnvelope(data=workflow)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.post("/targets/{target_id}/workflow/steps/{step_number}", response_model=ResponseEnvelope[Dict[str, Any]], summary="Complete Operator Workflow Step")
def complete_target_workflow_step(
    target_id: str,
    step_number: int,
    payload: Optional[CompleteWorkflowStepRequest] = None,
    db: Session = Depends(get_db),
):
    """Advances a sequential 10-step investigation workflow step with ActivityHistory logging and manual sign-off enforcement."""
    req = payload or CompleteWorkflowStepRequest()
    try:
        workflow = OperatorWorkflowService.complete_step(
            db=db,
            target_id=target_id,
            step_number=step_number,
            operator_name=req.operator_name,
            notes=req.notes,
            manual_signoff=req.manual_signoff,
            enforce_sequential=req.enforce_sequential,
        )
        return ResponseEnvelope(
            data=workflow,
            message=f"Workflow Step {step_number} recorded and logged to ActivityHistory.",
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.post("/targets/{target_id}/workflow/reset", response_model=ResponseEnvelope[Dict[str, Any]], summary="Reset Operator Workflow")
def reset_target_operator_workflow(target_id: str, db: Session = Depends(get_db)):
    """Resets the 10-step operator investigation workflow for a target with audit log provenance."""
    try:
        workflow = OperatorWorkflowService.reset_workflow(db, target_id)
        return ResponseEnvelope(data=workflow, message="Operator workflow reset to Step 1.")
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
