"""
ProofHunt X — Phase AD Workstream C: Personal Research Workspace Service.

Provides a unified personal command center for an independent security researcher:
- Research project tracking per target domain.
- Finding hypotheses incubator (untested leads vs confirmed bugs).
- Structured methodology checklists (Recon, Auth, Injection, Logic, API).
- Focus time logging and productivity metrics.
- Target notes and next-action queuing.
"""
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
import json
from sqlalchemy.orm import Session

from app.models.research_workspace import (
    ResearchProject,
    FindingHypothesis,
    ResearchChecklistItem,
    ResearchTimeLog,
)
from app.models.target import Target
from app.models.finding import Finding
from app.models.enums import AuditType, FindingSeverity


class ResearchWorkspaceService:
    """Orchestrates personal research workspaces, hypotheses, checklists, and time tracking."""

    STANDARD_METHODOLOGY_CHECKLIST = [
        ("RECON", "Map all in-scope subdomains, hostnames, and IP ranges.", 1),
        ("RECON", "Inspect /.well-known/security.txt, PGP keys, and policy guidelines.", 2),
        ("RECON", "Fingerprint tech stack, frameworks, CDNs, and server versions.", 3),
        ("AUTH", "Test registration, password reset, and session expiration behavior.", 4),
        ("AUTH", "Check for JWT secret weakness, missing signature verification, or alg=none.", 5),
        ("AUTH", "Test for Broken Object Level Authorization (IDOR) on critical endpoints.", 6),
        ("INJECTION", "Verify input sanitization on reflection points for Reflected/DOM XSS.", 7),
        ("INJECTION", "Test search, filter, and sorting parameters for SQL/Command injection.", 8),
        ("INJECTION", "Probe webhook and file import handlers for Server-Side Request Forgery.", 9),
        ("BUSINESS_LOGIC", "Examine multi-step checkout/payment flows for parameter tampering.", 10),
        ("BUSINESS_LOGIC", "Test race conditions on coupon redemption or balance withdrawal.", 11),
        ("API", "Inspect OpenAPI/Swagger docs, GraphQL introspection, and hidden endpoints.", 12),
        ("API", "Verify rate limits on authentication, OTP generation, and sensitive APIs.", 13),
        ("CONFIG", "Verify restrictive CORS headers, CSP policies, and sensitive cookie flags.", 14),
    ]

    @classmethod
    def create_project(
        cls,
        db: Session,
        target_id: str,
        title: str,
        description: Optional[str] = None,
        priority: str = "MEDIUM",
        objective: Optional[str] = None,
        tags: Optional[List[str]] = None,
        initialize_checklist: bool = True,
    ) -> ResearchProject:
        """Initializes a new research project workspace for a target."""
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target not found: {target_id}")

        now_utc = datetime.now(timezone.utc)
        project = ResearchProject(
            target_id=target_id,
            title=title,
            description=description,
            status="ACTIVE",
            priority=priority.upper(),
            objective=objective,
            tags=json.dumps(tags or []),
            started_at=now_utc,
            total_time_spent_minutes=0,
        )
        db.add(project)
        db.commit()
        db.refresh(project)

        # Initialize default methodology checklist if requested
        if initialize_checklist:
            for cat, text, order in cls.STANDARD_METHODOLOGY_CHECKLIST:
                item = ResearchChecklistItem(
                    project_id=project.id,
                    category=cat,
                    item_text=text,
                    is_completed=False,
                    order_index=order,
                )
                db.add(item)
            db.commit()
            db.refresh(project)

        return project

    @classmethod
    def create_hypothesis(
        cls,
        db: Session,
        project_id: str,
        title: str,
        category: str,
        initial_observation: str,
        test_steps: Optional[str] = None,
        confidence_score: float = 0.5,
        notes: Optional[str] = None,
    ) -> FindingHypothesis:
        """Records a preliminary vulnerability hypothesis before confirmation."""
        project = db.query(ResearchProject).filter(ResearchProject.id == project_id).first()
        if not project:
            raise ValueError(f"Project not found: {project_id}")

        hypothesis = FindingHypothesis(
            project_id=project_id,
            target_id=project.target_id,
            title=title,
            category=category,
            initial_observation=initial_observation,
            test_steps=test_steps,
            verification_status="UNTESTED",
            confidence_score=min(1.0, max(0.0, confidence_score)),
            notes=notes,
        )
        db.add(hypothesis)
        db.commit()
        db.refresh(hypothesis)
        return hypothesis

    @classmethod
    def update_hypothesis_status(
        cls,
        db: Session,
        hypothesis_id: str,
        status: str,  # UNTESTED, TESTING, VALIDATED, REFUTED, DISCARDED
        notes: Optional[str] = None,
    ) -> FindingHypothesis:
        """Updates hypothesis verification status."""
        hyp = db.query(FindingHypothesis).filter(FindingHypothesis.id == hypothesis_id).first()
        if not hyp:
            raise ValueError(f"Hypothesis not found: {hypothesis_id}")

        valid_statuses = ("UNTESTED", "TESTING", "VALIDATED", "REFUTED", "DISCARDED")
        if status.upper() not in valid_statuses:
            raise ValueError(f"Invalid status: {status}. Must be one of {valid_statuses}")

        hyp.verification_status = status.upper()
        if notes:
            hyp.notes = (hyp.notes or "") + f"\n[{status.upper()}]: {notes}"
        db.commit()
        db.refresh(hyp)
        return hyp

    @classmethod
    def promote_hypothesis_to_finding(
        cls,
        db: Session,
        hypothesis_id: str,
        affected_url: str,
        severity: str = FindingSeverity.MEDIUM.value,
        cwe_id: Optional[str] = None,
        cwe_name: Optional[str] = None,
    ) -> Finding:
        """Promotes a validated hypothesis into a confirmed finding record."""
        hyp = db.query(FindingHypothesis).filter(FindingHypothesis.id == hypothesis_id).first()
        if not hyp:
            raise ValueError(f"Hypothesis not found: {hypothesis_id}")

        finding = Finding(
            target_id=hyp.target_id,
            audit_type=AuditType.SECURITY.value,
            category=hyp.category,
            title=hyp.title,
            description=hyp.initial_observation,
            severity=severity,
            status="DRAFT",
            affected_url=affected_url,
            reproduction_steps=hyp.test_steps,
            confidence_score=hyp.confidence_score,
            finding_classification="CONFIRMED_VULNERABILITY",
            cwe_id=cwe_id,
            cwe_name=cwe_name,
            disclosure_eligible=True,
        )
        db.add(finding)
        db.flush()

        # Link hypothesis
        hyp.verification_status = "VALIDATED"
        hyp.associated_finding_id = finding.id
        db.commit()
        db.refresh(finding)
        return finding

    @classmethod
    def toggle_checklist_item(
        cls,
        db: Session,
        item_id: str,
        completed: bool,
        notes: Optional[str] = None,
    ) -> ResearchChecklistItem:
        """Toggles checklist item completion state."""
        item = db.query(ResearchChecklistItem).filter(ResearchChecklistItem.id == item_id).first()
        if not item:
            raise ValueError(f"Checklist item not found: {item_id}")

        item.is_completed = completed
        item.completed_at = datetime.now(timezone.utc) if completed else None
        if notes:
            item.notes = notes
        db.commit()
        db.refresh(item)
        return item

    @classmethod
    def log_time(
        cls,
        db: Session,
        project_id: str,
        task_description: str,
        duration_minutes: int,
        operator_name: str = "Lead Researcher",
    ) -> ResearchTimeLog:
        """Logs researcher time investment on a project."""
        project = db.query(ResearchProject).filter(ResearchProject.id == project_id).first()
        if not project:
            raise ValueError(f"Project not found: {project_id}")

        now_utc = datetime.now(timezone.utc)
        log = ResearchTimeLog(
            project_id=project_id,
            target_id=project.target_id,
            task_description=task_description,
            duration_minutes=max(1, duration_minutes),
            logged_at=now_utc,
            operator_name=operator_name,
        )
        db.add(log)

        # Update total time spent on project
        project.total_time_spent_minutes += max(1, duration_minutes)
        db.commit()
        db.refresh(log)
        return log

    @classmethod
    def update_project_status(
        cls,
        db: Session,
        project_id: str,
        status: str,
        notes: Optional[str] = None,
        next_actions: Optional[str] = None,
    ) -> ResearchProject:
        """Updates project status, notes, and next actions."""
        project = db.query(ResearchProject).filter(ResearchProject.id == project_id).first()
        if not project:
            raise ValueError(f"Project not found: {project_id}")

        project.status = status.upper()
        if status.upper() == "COMPLETED":
            project.completed_at = datetime.now(timezone.utc)
        if notes:
            project.notes = notes
        if next_actions:
            project.next_actions = next_actions

        db.commit()
        db.refresh(project)
        return project

    @classmethod
    def get_project_dashboard(cls, db: Session, project_id: str) -> Dict[str, Any]:
        """Returns comprehensive project overview for the researcher."""
        project = db.query(ResearchProject).filter(ResearchProject.id == project_id).first()
        if not project:
            raise ValueError(f"Project not found: {project_id}")

        checklist = project.checklist_items
        completed_items = [i for i in checklist if i.is_completed]
        completion_pct = round((len(completed_items) / len(checklist) * 100.0), 1) if checklist else 0.0

        return {
            "project_id": project.id,
            "title": project.title,
            "target_id": project.target_id,
            "target_domain": project.target.domain if project.target else "Unknown",
            "status": project.status,
            "priority": project.priority,
            "total_time_spent_minutes": project.total_time_spent_minutes,
            "hours_spent": round(project.total_time_spent_minutes / 60.0, 1),
            "checklist_total": len(checklist),
            "checklist_completed": len(completed_items),
            "checklist_completion_pct": completion_pct,
            "hypotheses_count": len(project.hypotheses),
            "validated_hypotheses_count": len([h for h in project.hypotheses if h.verification_status == "VALIDATED"]),
            "next_actions": project.next_actions,
            "objective": project.objective,
        }
