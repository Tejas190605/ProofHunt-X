"""
Operator Investigation Workflow Service (Workstream F).

Implements a persistent 10-step single-operator workflow per Target:
1. Select authorized target
2. Confirm scope and rules (manual sign-off required)
3. Inspect availability
4. Execute passive investigation
5. Execute Playwright verification
6. Triage canonical findings
7. Review and verify findings / suppress FPs (manual sign-off required)
8. Confirm evidence and SHA-256 hashes
9. Export report and disclosure draft (manual sign-off required; zero auto-send)
10. Track outcome (final sign-off required)

Every step completion validates sequential preconditions and records an
immutable ActivityHistory entry.
"""
import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models import (
    Target,
    Investigation,
    Finding,
    FindingEvidence,
    CanonicalDefect,
    Submission,
    Report,
    ActivityHistory,
    OperatorWorkflowState,
)
from app.models.enums import ActivityAction
from app.services.engagement_readiness_service import EngagementReadinessService


WORKFLOW_STEPS_CATALOG: List[Dict[str, Any]] = [
    {
        "step_number": 1,
        "key": "SELECT_AUTHORIZED_TARGET",
        "title": "Select Authorized Target",
        "description": "Verify target record identity, URL normalization, and baseline posture.",
        "requires_manual_signoff": False,
    },
    {
        "step_number": 2,
        "key": "CONFIRM_SCOPE_AND_RULES",
        "title": "Confirm Scope & Rules",
        "description": "Verify written consent/VDP, in-scope paths, exclusions, and rate limits before any active check.",
        "requires_manual_signoff": True,
    },
    {
        "step_number": 3,
        "key": "INSPECT_AVAILABILITY",
        "title": "Inspect Availability",
        "description": "Confirm target HTTP/DNS reachability and classify WAF/CDN/timeout constraints accurately.",
        "requires_manual_signoff": False,
    },
    {
        "step_number": 4,
        "key": "EXECUTE_PASSIVE_INVESTIGATION",
        "title": "Execute Passive Investigation",
        "description": "Execute passive multi-engine audit or verify existing passive audit telemetry.",
        "requires_manual_signoff": False,
    },
    {
        "step_number": 5,
        "key": "EXECUTE_PLAYWRIGHT_VERIFICATION",
        "title": "Execute Playwright Verification",
        "description": "Run headless browser verification (DOM hydration, viewport check, PNG screenshot) or record static waiver.",
        "requires_manual_signoff": False,
    },
    {
        "step_number": 6,
        "key": "TRIAGE_CANONICAL_FINDINGS",
        "title": "Triage Canonical Findings",
        "description": "Review collapsed Canonical Defects separately from duplicate page-level crawl observations.",
        "requires_manual_signoff": False,
    },
    {
        "step_number": 7,
        "key": "REVIEW_AND_VERIFY_FINDINGS",
        "title": "Review & Verify Findings",
        "description": "Confirm reproducible findings, calibrate confidence, and suppress verified false positives.",
        "requires_manual_signoff": True,
    },
    {
        "step_number": 8,
        "key": "CONFIRM_EVIDENCE_SHA256",
        "title": "Confirm Evidence & SHA-256 Hashes",
        "description": "Verify DB inline payload SHA-256 digests and physical disk screenshot/artifact provenance.",
        "requires_manual_signoff": False,
    },
    {
        "step_number": 9,
        "key": "EXPORT_REPORT_AND_DRAFT",
        "title": "Export Report & Disclosure Draft",
        "description": "Compile stratified MD/HTML/CSV dossier and save disclosure package strictly in DRAFT status.",
        "requires_manual_signoff": True,
    },
    {
        "step_number": 10,
        "key": "TRACK_OUTCOME",
        "title": "Track Outcome",
        "description": "Log final manual coordinated disclosure status, remediation acknowledgment, and closure.",
        "requires_manual_signoff": True,
    },
]


class OperatorWorkflowService:
    """Sequential single-operator investigation lifecycle service."""

    @staticmethod
    def _default_steps() -> List[Dict[str, Any]]:
        return [
            {
                **item,
                "status": "PENDING",
                "completed_at": None,
                "operator": None,
                "notes": None,
                "manual_signoff": False,
            }
            for item in WORKFLOW_STEPS_CATALOG
        ]

    @classmethod
    def get_or_init_workflow(cls, db: Session, target_id: str) -> Dict[str, Any]:
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        state = (
            db.query(OperatorWorkflowState)
            .filter(OperatorWorkflowState.target_id == target_id)
            .first()
        )
        if not state:
            state = OperatorWorkflowState(
                target_id=target_id,
                current_step=1,
                steps_json=json.dumps(cls._default_steps()),
                is_completed=False,
            )
            db.add(state)
            db.commit()
            db.refresh(state)

        steps = json.loads(state.steps_json)

        # Compute live non-mutating context telemetry for operator situational awareness
        raw_count = db.query(Finding).filter(Finding.target_id == target_id).count()
        canonical_count = db.query(CanonicalDefect).filter(CanonicalDefect.target_id == target_id).count()
        inv_count = db.query(Investigation).filter(Investigation.target_id == target_id).count()
        ev_count = (
            db.query(FindingEvidence)
            .join(Finding, FindingEvidence.finding_id == Finding.id)
            .filter(Finding.target_id == target_id)
            .count()
        )
        report_count = db.query(Report).filter(Report.target_id == target_id).count()
        draft_subs = db.query(Submission).filter(Submission.target_id == target_id).count()
        readiness = EngagementReadinessService.evaluate_target(db, target_id)

        recent_logs = (
            db.query(ActivityHistory)
            .filter(
                ActivityHistory.target_id == target_id,
                ActivityHistory.entity_type == "OperatorWorkflow",
            )
            .order_by(ActivityHistory.created_at.desc())
            .limit(15)
            .all()
        )

        return {
            "id": state.id,
            "target_id": target_id,
            "target_domain": target.domain,
            "current_step": state.current_step,
            "is_completed": state.is_completed,
            "signed_off_by": state.signed_off_by,
            "signed_off_at": state.signed_off_at.isoformat() if state.signed_off_at else None,
            "steps": steps,
            "telemetry": {
                "investigations_count": inv_count,
                "raw_findings_count": raw_count,
                "canonical_defects_count": canonical_count,
                "evidence_records_count": ev_count,
                "reports_count": report_count,
                "submissions_count": draft_subs,
                "engagement_ready": readiness["ready_for_active_engagement"],
                "engagement_score": f"{readiness['passed_criteria_count']}/{readiness['total_criteria_count']}",
            },
            "audit_trail": [
                {
                    "id": log.id,
                    "action": log.action,
                    "details": json.loads(log.details) if log.details else {},
                    "created_at": log.created_at.isoformat() if log.created_at else None,
                }
                for log in recent_logs
            ],
        }

    @classmethod
    def complete_step(
        cls,
        db: Session,
        target_id: str,
        step_number: int,
        operator_name: str = "Local Operator",
        notes: Optional[str] = None,
        manual_signoff: bool = False,
        enforce_sequential: bool = True,
    ) -> Dict[str, Any]:
        if not 1 <= step_number <= 10:
            raise ValueError(f"Step number must be between 1 and 10 (got {step_number}).")

        # Ensure initialized
        cls.get_or_init_workflow(db, target_id)
        state = (
            db.query(OperatorWorkflowState)
            .filter(OperatorWorkflowState.target_id == target_id)
            .first()
        )
        steps: List[Dict[str, Any]] = json.loads(state.steps_json)

        # Enforce sequential progression
        if enforce_sequential and step_number > 1:
            for idx in range(step_number - 1):
                if steps[idx]["status"] != "COMPLETED":
                    raise ValueError(
                        f"Sequential progression enforced: complete Step {idx + 1} ('{steps[idx]['title']}') before Step {step_number}."
                    )

        step_obj = steps[step_number - 1]
        if step_obj.get("requires_manual_signoff") and not manual_signoff:
            raise ValueError(
                f"Step {step_number} ('{step_obj['title']}') requires explicit human operator manual_signoff=True."
            )

        now = datetime.now(timezone.utc)
        step_obj["status"] = "COMPLETED"
        step_obj["completed_at"] = now.isoformat()
        step_obj["operator"] = operator_name
        step_obj["notes"] = notes or step_obj.get("notes") or f"Verified at step {step_number}."
        step_obj["manual_signoff"] = bool(manual_signoff)

        next_pending = next((s["step_number"] for s in steps if s["status"] != "COMPLETED"), None)
        state.steps_json = json.dumps(steps)
        state.current_step = next_pending if next_pending is not None else 10
        state.is_completed = all(s["status"] == "COMPLETED" for s in steps)
        if state.is_completed:
            state.signed_off_by = operator_name
            state.signed_off_at = now

        db.add(
            ActivityHistory(
                target_id=target_id,
                action=ActivityAction.APPROVE.value if manual_signoff else ActivityAction.UPDATE.value,
                entity_type="OperatorWorkflow",
                entity_id=state.id,
                details=json.dumps({
                    "step_number": step_number,
                    "step_key": step_obj["key"],
                    "step_title": step_obj["title"],
                    "operator": operator_name,
                    "manual_signoff": manual_signoff,
                    "notes": step_obj["notes"],
                }),
            )
        )
        db.commit()
        return cls.get_or_init_workflow(db, target_id)

    @classmethod
    def reset_workflow(cls, db: Session, target_id: str, operator_name: str = "Local Operator") -> Dict[str, Any]:
        cls.get_or_init_workflow(db, target_id)
        state = (
            db.query(OperatorWorkflowState)
            .filter(OperatorWorkflowState.target_id == target_id)
            .first()
        )
        state.current_step = 1
        state.steps_json = json.dumps(cls._default_steps())
        state.is_completed = False
        state.signed_off_by = None
        state.signed_off_at = None

        db.add(
            ActivityHistory(
                target_id=target_id,
                action=ActivityAction.UPDATE.value,
                entity_type="OperatorWorkflow",
                entity_id=state.id,
                details=json.dumps({"action": "RESET_WORKFLOW", "operator": operator_name}),
            )
        )
        db.commit()
        return cls.get_or_init_workflow(db, target_id)

