"""
ProofHunt X — Phase AE Workstream B: Advanced Research Methodology Engine.

Manages structured 13-stage vulnerability research workflows:
1. Research Objective
2. Authorization Verification
3. Scope Confirmation
4. Asset Identification
5. Preconditions
6. Test Methodology
7. Safe Test Procedure
8. Expected Results
9. Actual Results
10. Evidence Requirements
11. False-Positive Checks
12. Human Validation
13. Final Classification
"""
import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models.vulnerability_research import ResearchWorkflow
from app.models.target import Target
from app.models.finding import Finding
from app.models.enums import AuditType, FindingSeverity, FindingClassification
from app.services.vulnerability_taxonomy_service import VulnerabilityTaxonomyService
from app.services.finding_intelligence_service import FindingIntelligenceService


class ResearchMethodologyService:
    """Manages the 13-stage research workflow lifecycle for ethical researchers."""

    STANDARD_STAGES = [
        "1. Research Objective",
        "2. Authorization Verification",
        "3. Scope Confirmation",
        "4. Asset Identification",
        "5. Preconditions",
        "6. Test Methodology",
        "7. Safe Test Procedure",
        "8. Expected Results",
        "9. Actual Results",
        "10. Evidence Requirements",
        "11. False-Positive Checks",
        "12. Human Validation",
        "13. Final Classification",
    ]

    @classmethod
    def create_workflow(
        cls,
        db: Session,
        target_id: str,
        title: str,
        category: str,
        research_objective: str,
        project_id: Optional[str] = None,
        asset_identifier: Optional[str] = None,
        methodology_type: str = "OWASP_WSTG",
        preconditions: Optional[List[str]] = None,
        test_methodology: Optional[str] = None,
        safe_test_procedure: Optional[str] = None,
        expected_behavior: Optional[str] = None,
        evidence_requirements: Optional[List[str]] = None,
        false_positive_checks: Optional[List[str]] = None,
    ) -> ResearchWorkflow:
        """Initializes a new 13-stage research workflow linked to a target."""
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target not found: {target_id}")

        # Resolve taxonomy details to enrich workflow defaults
        taxonomy = VulnerabilityTaxonomyService.resolve_taxonomy_for_finding(title, category)

        workflow = ResearchWorkflow(
            target_id=target_id,
            project_id=project_id,
            title=title,
            category=taxonomy["key"],
            methodology_type=methodology_type,
            status="READY",
            research_objective=research_objective,
            authorization_verified=False,
            scope_confirmed=False,
            asset_identifier=asset_identifier or target.primary_url if hasattr(target, "primary_url") else (target.url or f"https://{target.domain}"),
            preconditions_json=json.dumps(preconditions or [
                "Two researcher-controlled test accounts (Account A & Account B)",
                "Researcher-owned test objects created in isolation",
                "Explicit written scope confirmation on file",
            ]),
            test_methodology=test_methodology or taxonomy["detection_methodology"],
            safe_test_procedure=safe_test_procedure or taxonomy["safe_validation_procedure"],
            expected_behavior=expected_behavior or "Target should enforce strict authorization and reject unauthorized cross-user access with 403 Forbidden.",
            evidence_requirements_json=json.dumps(evidence_requirements or taxonomy["required_evidence"]),
            false_positive_checks_json=json.dumps(false_positive_checks or taxonomy["false_positive_indicators"]),
            cvss4_score=8.5 if "BOLA" in taxonomy["key"] or "ACCESS" in taxonomy["key"] else 5.3,
            cvss4_vector=taxonomy["cvss4_base_vector"],
            cwe_id=taxonomy["cwe_id"],
            owasp_ref=taxonomy["owasp_category"],
        )
        db.add(workflow)
        db.commit()
        db.refresh(workflow)
        return workflow

    @classmethod
    def record_stage_execution(
        cls,
        db: Session,
        workflow_id: str,
        authorization_verified: bool,
        scope_confirmed: bool,
        actual_behavior: str,
        human_validated: bool,
        human_validator_notes: Optional[str] = None,
        final_classification: str = "CONFIRMED_VULNERABILITY",
    ) -> ResearchWorkflow:
        """Records actual observed behavior, human confirmation, and final classification."""
        workflow = db.query(ResearchWorkflow).filter(ResearchWorkflow.id == workflow_id).first()
        if not workflow:
            raise ValueError(f"Workflow not found: {workflow_id}")

        workflow.authorization_verified = authorization_verified
        workflow.scope_confirmed = scope_confirmed
        workflow.actual_behavior = actual_behavior
        workflow.human_validated = human_validated
        workflow.human_validator_notes = human_validator_notes
        workflow.final_classification = final_classification.upper()
        workflow.status = "COMPLETED" if human_validated else "IN_PROGRESS"

        db.commit()
        db.refresh(workflow)
        return workflow

    @classmethod
    def promote_workflow_to_finding(
        cls,
        db: Session,
        workflow_id: str,
        severity: str = FindingSeverity.HIGH.value,
    ) -> Finding:
        """Promotes a human-validated completed research workflow into an official Finding."""
        workflow = db.query(ResearchWorkflow).filter(ResearchWorkflow.id == workflow_id).first()
        if not workflow:
            raise ValueError(f"Workflow not found: {workflow_id}")

        if not workflow.human_validated:
            raise ValueError("Cannot promote workflow to finding: Human operator validation is required.")

        if not workflow.authorization_verified or not workflow.scope_confirmed:
            raise ValueError("Cannot promote workflow to finding: Authorization and Scope verification are mandatory.")

        now_utc = datetime.now(timezone.utc)
        finding = Finding(
            target_id=workflow.target_id,
            audit_type=AuditType.SECURITY.value,
            category=workflow.category,
            title=workflow.title,
            description=f"Objective: {workflow.research_objective}\nObserved Behavior: {workflow.actual_behavior}",
            severity=severity,
            status="DRAFT",
            affected_url=workflow.asset_identifier,
            reproduction_steps=workflow.safe_test_procedure,
            cwe_id=workflow.cwe_id,
            cvss4_score=workflow.cvss4_score,
            cvss4_vector=workflow.cvss4_vector,
            finding_classification=workflow.final_classification,
            human_verified_by="Lead Security Researcher",
            first_detected_at=now_utc,
            last_observed_at=now_utc,
            scope_confirmed=True,
            disclosure_eligible=True,
        )
        db.add(finding)
        db.flush()

        workflow.associated_finding_id = finding.id
        db.commit()
        db.refresh(finding)
        return finding
