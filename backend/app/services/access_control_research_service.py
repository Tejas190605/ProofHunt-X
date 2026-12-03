"""
ProofHunt X — Phase AE Workstream D: Access Control Research Service.

Dedicated authorization testing engine evaluating:
- RBAC role-based comparisons (Admin vs Standard vs Guest)
- Object ownership validation / BOLA / IDOR (Account A vs Account B on same object)
- Tenant isolation checks (Tenant 1 vs Tenant 2)
- Function-level access comparisons (BFLA)
- Object-property authorization checks (BOPLA / Mass assignment)
- Session-boundary validation (Post-logout token replay, session fixation)
- Authentication-state comparisons (Unauthenticated vs Authenticated)
"""
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
from sqlalchemy.orm import Session

from app.models.vulnerability_research import AccessControlTestMatrix
from app.models.target import Target


class AccessControlResearchService:
    """Evaluates cross-role and cross-tenant access control boundaries."""

    @classmethod
    def record_access_test(
        cls,
        db: Session,
        target_id: str,
        endpoint_path: str,
        test_type: str,
        account_a_role: str,
        account_b_role: str,
        test_object_id: str,
        account_a_status: int,
        account_b_status: int,
        account_b_response_data: Optional[Dict[str, Any]] = None,
        notes: Optional[str] = None,
    ) -> AccessControlTestMatrix:
        """
        Records a comparative access control test result.
        Determines whether unauthorized access was detected based on status codes
        and response data.
        """
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target not found: {target_id}")

        # Evaluate if unauthorized access occurred
        # Standard rule: Account B (unauthorized/lower role) receiving 200 OK with private data indicates access bypass
        unauthorized_detected = False
        evidence_summary = ""

        if test_type in ("BOLA_OBJECT_OWNERSHIP", "TENANT_ISOLATION"):
            # Account B attempted to access Account A's private object
            if account_b_status in (200, 201, 204):
                unauthorized_detected = True
                evidence_summary = (
                    f"BOLA/IDOR Violation: Unauthorized {account_b_role} successfully accessed object '{test_object_id}' "
                    f"owned by {account_a_role} with HTTP status {account_b_status}."
                )
            else:
                evidence_summary = f"Authorized access boundary confirmed: Access denied with HTTP {account_b_status}."

        elif test_type == "BFLA_FUNCTION_LEVEL":
            # Account B (e.g. Standard User) attempted to access privileged administrative endpoint
            if account_b_status in (200, 201, 204):
                unauthorized_detected = True
                evidence_summary = (
                    f"BFLA Violation: Non-privileged {account_b_role} executed administrative function on '{endpoint_path}' "
                    f"with HTTP status {account_b_status}."
                )
            else:
                evidence_summary = f"Function-level boundary confirmed: Access restricted with HTTP {account_b_status}."

        elif test_type == "BOPLA_OBJECT_PROPERTY":
            # Account B attempted to update restricted object property (e.g. is_admin, role, balance)
            if account_b_status in (200, 201) and account_b_response_data and account_b_response_data.get("property_updated"):
                unauthorized_detected = True
                evidence_summary = (
                    f"BOPLA / Mass Assignment Violation: {account_b_role} successfully updated restricted property on '{endpoint_path}'."
                )
            else:
                evidence_summary = f"Object-property boundary confirmed: Property update rejected or ignored with HTTP {account_b_status}."

        elif test_type == "SESSION_BOUNDARY":
            # Replayed token after logout
            if account_b_status == 200:
                unauthorized_detected = True
                evidence_summary = f"Session Boundary Violation: Invalidated session token was accepted by '{endpoint_path}' with HTTP 200."
            else:
                evidence_summary = f"Session boundary confirmed: Invalidated token rejected with HTTP {account_b_status}."

        matrix_entry = AccessControlTestMatrix(
            target_id=target_id,
            endpoint_path=endpoint_path,
            test_type=test_type.upper(),
            account_a_role=account_a_role,
            account_b_role=account_b_role,
            test_object_id=test_object_id,
            account_a_status=account_a_status,
            account_b_status=account_b_status,
            unauthorized_access_detected=unauthorized_detected,
            evidence_summary=evidence_summary,
            notes=notes,
        )
        db.add(matrix_entry)
        db.commit()
        db.refresh(matrix_entry)
        return matrix_entry

    @classmethod
    def get_target_access_matrix_summary(cls, db: Session, target_id: str) -> Dict[str, Any]:
        """Returns summary of tested endpoints, passed checks, and detected authorization violations."""
        tests = db.query(AccessControlTestMatrix).filter(AccessControlTestMatrix.target_id == target_id).all()

        violations = [t for t in tests if t.unauthorized_access_detected]
        secure_tests = [t for t in tests if not t.unauthorized_access_detected]

        by_type: Dict[str, int] = {}
        for t in tests:
            by_type[t.test_type] = by_type.get(t.test_type, 0) + 1

        return {
            "target_id": target_id,
            "total_access_tests": len(tests),
            "violations_detected_count": len(violations),
            "secure_endpoints_count": len(secure_tests),
            "test_type_breakdown": by_type,
            "violations": [
                {
                    "id": v.id,
                    "endpoint_path": v.endpoint_path,
                    "test_type": v.test_type,
                    "account_roles": f"{v.account_a_role} vs {v.account_b_role}",
                    "evidence_summary": v.evidence_summary,
                }
                for v in violations
            ],
        }
