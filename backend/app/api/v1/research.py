"""
ProofHunt X — Phase AE API Router: Advanced Vulnerability Research, Discovery & Validation.

Endpoints:
- Vulnerability Taxonomy Explorer & Search
- 13-Stage Research Workflows (Create, Record, Promote)
- Controlled Execution Guardrails & Session Simulation
- Access Control Research Matrix (BOLA, BFLA, BOPLA)
- API Research Workspace (OpenAPI Import, Inventory, Diffing)
- Business Logic Scenarios (Workflow Bypass, Numerical Tampering)
- Intelligent Finding Correlation & Grouping
- Research Prioritization Engine
"""
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, Depends, Query, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.common import ResponseEnvelope
from app.services.vulnerability_taxonomy_service import VulnerabilityTaxonomyService
from app.services.research_methodology_service import ResearchMethodologyService
from app.services.controlled_execution_service import ControlledExecutionService
from app.services.access_control_research_service import AccessControlResearchService
from app.services.api_research_service import ApiResearchService
from app.services.business_logic_analysis_service import BusinessLogicAnalysisService
from app.services.finding_correlation_service import FindingCorrelationService
from app.services.research_prioritization_service import ResearchPrioritizationService
from app.models.vulnerability_research import (
    ResearchWorkflow,
    ApiEndpointInventory,
    AccessControlTestMatrix,
    BusinessLogicScenario,
)

router = APIRouter(prefix="/research", tags=["Vulnerability Research & Discovery Engine"])


# =============================================================================
# Request Schemas
# =============================================================================

class CreateWorkflowRequest(BaseModel):
    target_id: str
    title: str
    category: str
    research_objective: str
    project_id: Optional[str] = None
    asset_identifier: Optional[str] = None
    methodology_type: str = "OWASP_WSTG"
    preconditions: Optional[List[str]] = None
    test_methodology: Optional[str] = None
    safe_test_procedure: Optional[str] = None


class RecordWorkflowStageRequest(BaseModel):
    authorization_verified: bool
    scope_confirmed: bool
    actual_behavior: str
    human_validated: bool
    human_validator_notes: Optional[str] = None
    final_classification: str = "CONFIRMED_VULNERABILITY"


class ValidateExecutionRequest(BaseModel):
    target_id: str
    endpoint_url: str
    execution_mode: str = "PASSIVE"
    operator_approved: bool = False
    requests_budget: int = 50


class RecordAccessTestRequest(BaseModel):
    target_id: str
    endpoint_path: str
    test_type: str
    account_a_role: str
    account_b_role: str
    test_object_id: str
    account_a_status: int
    account_b_status: int
    account_b_response_data: Optional[Dict[str, Any]] = None
    notes: Optional[str] = None


class ImportOpenApiRequest(BaseModel):
    target_id: str
    spec_content: str  # JSON string
    version_tag: str = "v1"


class CreateBusinessLogicScenarioRequest(BaseModel):
    target_id: str
    scenario_type: str
    title: str
    workflow_steps: List[str]
    state_machine: Optional[Dict[str, List[str]]] = None
    bypass_attempt_step: Optional[int] = None
    synthetic_data_used: bool = True


class EvaluateCorrelationRequest(BaseModel):
    finding_a_id: str
    finding_b_id: str


# =============================================================================
# 1. Vulnerability Taxonomy Endpoints
# =============================================================================

@router.get("/taxonomy", summary="List Vulnerability Taxonomy Categories")
def list_taxonomy_categories(
    domain: Optional[str] = Query(None, description="Filter by domain: WEB, API, ADVANCED"),
    query: Optional[str] = Query(None, description="Search keyword in taxonomy"),
):
    """Returns extensive vulnerability research taxonomy definitions with CWE and OWASP mappings."""
    if query:
        data = VulnerabilityTaxonomyService.search_taxonomy(query)
    else:
        data = VulnerabilityTaxonomyService.list_categories(domain)
    return ResponseEnvelope(message="Vulnerability taxonomy retrieved successfully", data=data)


@router.get("/taxonomy/{key}", summary="Get Detailed Taxonomy Guidance")
def get_taxonomy_detail(key: str):
    """Retrieves full methodology, validation steps, required evidence, and remediation for a specific vulnerability."""
    detail = VulnerabilityTaxonomyService.get_category_detail(key)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Taxonomy category not found: {key}")
    return ResponseEnvelope(message="Taxonomy detail retrieved", data=detail)


# =============================================================================
# 2. 13-Stage Research Workflows
# =============================================================================

@router.post("/workflows", status_code=status.HTTP_201_CREATED, summary="Create 13-Stage Research Workflow")
def create_workflow(payload: CreateWorkflowRequest, db: Session = Depends(get_db)):
    """Initializes a structured 13-stage vulnerability research workflow."""
    try:
        wf = ResearchMethodologyService.create_workflow(
            db=db,
            target_id=payload.target_id,
            title=payload.title,
            category=payload.category,
            research_objective=payload.research_objective,
            project_id=payload.project_id,
            asset_identifier=payload.asset_identifier,
            methodology_type=payload.methodology_type,
            preconditions=payload.preconditions,
            test_methodology=payload.test_methodology,
            safe_test_procedure=payload.safe_test_procedure,
        )
        return ResponseEnvelope(message="Research workflow created successfully", data={"id": wf.id, "title": wf.title, "status": wf.status})
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.put("/workflows/{workflow_id}/stage", summary="Record Workflow Execution & Human Validation")
def record_workflow_stage(workflow_id: str, payload: RecordWorkflowStageRequest, db: Session = Depends(get_db)):
    """Records actual test results, human validation, and final classification for a research workflow."""
    try:
        wf = ResearchMethodologyService.record_stage_execution(
            db=db,
            workflow_id=workflow_id,
            authorization_verified=payload.authorization_verified,
            scope_confirmed=payload.scope_confirmed,
            actual_behavior=payload.actual_behavior,
            human_validated=payload.human_validated,
            human_validator_notes=payload.human_validator_notes,
            final_classification=payload.final_classification,
        )
        return ResponseEnvelope(message="Workflow stage execution recorded", data={"id": wf.id, "status": wf.status, "classification": wf.final_classification})
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/workflows/{workflow_id}/promote", summary="Promote Validated Workflow to Confirmed Finding")
def promote_workflow(workflow_id: str, severity: str = "HIGH", db: Session = Depends(get_db)):
    """Promotes a human-validated completed research workflow into an official finding."""
    try:
        finding = ResearchMethodologyService.promote_workflow_to_finding(db=db, workflow_id=workflow_id, severity=severity)
        return ResponseEnvelope(message="Workflow successfully promoted to finding", data={"finding_id": finding.id, "title": finding.title, "severity": finding.severity})
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


# =============================================================================
# 3. Controlled Execution Guardrails
# =============================================================================

@router.post("/validate-execution", summary="Validate Controlled Execution Guardrails")
def validate_execution(payload: ValidateExecutionRequest, db: Session = Depends(get_db)):
    """Pre-execution validation verifying domain scope, authorization status, budget, and safety."""
    result = ControlledExecutionService.validate_execution_guardrails(
        db=db,
        target_id=payload.target_id,
        endpoint_url=payload.endpoint_url,
        execution_mode=payload.execution_mode,
        operator_approved=payload.operator_approved,
        requests_budget=payload.requests_budget,
    )
    return ResponseEnvelope(message="Guardrails evaluation complete", data=result)


# =============================================================================
# 4. Access Control Research Matrix
# =============================================================================

@router.post("/access-control/test", status_code=status.HTTP_201_CREATED, summary="Record Access Control Test")
def record_access_control_test(payload: RecordAccessTestRequest, db: Session = Depends(get_db)):
    """Records a two-account comparative access control check (BOLA, BFLA, BOPLA, Tenant isolation)."""
    try:
        entry = AccessControlResearchService.record_access_test(
            db=db,
            target_id=payload.target_id,
            endpoint_path=payload.endpoint_path,
            test_type=payload.test_type,
            account_a_role=payload.account_a_role,
            account_b_role=payload.account_b_role,
            test_object_id=payload.test_object_id,
            account_a_status=payload.account_a_status,
            account_b_status=payload.account_b_status,
            account_b_response_data=payload.account_b_response_data,
            notes=payload.notes,
        )
        return ResponseEnvelope(message="Access control test recorded", data={
            "id": entry.id,
            "unauthorized_access_detected": entry.unauthorized_access_detected,
            "evidence_summary": entry.evidence_summary,
        })
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/access-control/matrix", summary="Get Target Access Control Matrix Summary")
def get_access_matrix(target_id: str, db: Session = Depends(get_db)):
    """Returns access control testing summary and detected violations for target."""
    data = AccessControlResearchService.get_target_access_matrix_summary(db, target_id)
    return ResponseEnvelope(data=data)


# =============================================================================
# 5. API Research Workspace
# =============================================================================

@router.post("/api/import-spec", summary="Import OpenAPI Specification")
def import_openapi_spec(payload: ImportOpenApiRequest, db: Session = Depends(get_db)):
    """Parses an OpenAPI 3.0 or Swagger 2.0 JSON specification and populates endpoint inventory."""
    try:
        endpoints = ApiResearchService.parse_openapi_spec(
            db=db,
            target_id=payload.target_id,
            spec_content=payload.spec_content,
            version_tag=payload.version_tag,
        )
        return ResponseEnvelope(message=f"Parsed {len(endpoints)} API endpoints successfully", data={"imported_count": len(endpoints)})
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/api/endpoints", summary="List API Endpoint Inventory")
def list_api_endpoints(target_id: str, db: Session = Depends(get_db)):
    """Lists inventoried API endpoints for a target."""
    endpoints = db.query(ApiEndpointInventory).filter(ApiEndpointInventory.target_id == target_id).all()
    return ResponseEnvelope(data=[
        {
            "id": ep.id,
            "path": ep.path,
            "method": ep.http_method,
            "summary": ep.summary,
            "auth_required": ep.auth_required,
            "sensitive_response_detected": ep.sensitive_response_detected,
            "test_status": ep.test_status,
        }
        for ep in endpoints
    ])


# =============================================================================
# 6. Business Logic Analysis
# =============================================================================

@router.post("/business-logic/scenarios", status_code=status.HTTP_201_CREATED, summary="Create Business Logic Scenario")
def create_business_logic_scenario(payload: CreateBusinessLogicScenarioRequest, db: Session = Depends(get_db)):
    """Initializes a business logic workflow bypass or state machine testing scenario."""
    try:
        scen = BusinessLogicAnalysisService.create_scenario(
            db=db,
            target_id=payload.target_id,
            scenario_type=payload.scenario_type,
            title=payload.title,
            workflow_steps=payload.workflow_steps,
            state_machine=payload.state_machine,
            bypass_attempt_step=payload.bypass_attempt_step,
            synthetic_data_used=payload.synthetic_data_used,
        )
        return ResponseEnvelope(message="Business logic scenario created", data={"id": scen.id, "scenario_type": scen.scenario_type})
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


# =============================================================================
# 7. Finding Correlation
# =============================================================================

@router.post("/correlation/evaluate", summary="Evaluate Finding Correlation")
def evaluate_correlation(payload: EvaluateCorrelationRequest, db: Session = Depends(get_db)):
    """Evaluates multi-factor correlation between two findings."""
    try:
        res = FindingCorrelationService.evaluate_correlation(db, payload.finding_a_id, payload.finding_b_id)
        return ResponseEnvelope(data=res)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


# =============================================================================
# 8. Research Prioritization
# =============================================================================

@router.get("/prioritize/{target_id}", summary="Prioritize Research for Target")
def prioritize_target(target_id: str, db: Session = Depends(get_db)):
    """Ranks research opportunity priority using transparent 8-dimension weighting."""
    try:
        result = ResearchPrioritizationService.prioritize_target(db, target_id)
        return ResponseEnvelope(data=result)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
