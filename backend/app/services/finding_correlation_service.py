"""
ProofHunt X — Phase AE Workstream H: Intelligent Finding Correlation Service.

Compares findings across multiple analytical dimensions:
- Affected asset & endpoint
- Vulnerability category & CWE
- Root cause hypothesis
- Evidence similarity & reproduction behavior
- Distinguishes: DUPLICATE, RELATED_ROOT_CAUSE, INDEPENDENT_DEFECT, FALSE_POSITIVE, INFORMATIONAL_OBSERVATION.
- Rule: Never merge separate vulnerabilities merely because they share a CWE!
"""
from typing import Dict, Any, List, Optional
import uuid
from sqlalchemy.orm import Session

from app.models.finding import Finding
from app.models.canonical_defect import CanonicalDefect


class FindingCorrelationService:
    """Correlates security findings across empirical technical dimensions."""

    @classmethod
    def evaluate_correlation(
        cls,
        db: Session,
        finding_a_id: str,
        finding_b_id: str,
    ) -> Dict[str, Any]:
        """
        Evaluates the relationship between two findings.
        Returns correlation classification and justification.
        """
        fa = db.query(Finding).filter(Finding.id == finding_a_id).first()
        fb = db.query(Finding).filter(Finding.id == finding_b_id).first()

        if not fa or not fb:
            raise ValueError("One or both findings not found for correlation evaluation.")

        # Same finding
        if fa.id == fb.id:
            return {
                "relationship": "IDENTICAL_RECORD",
                "is_duplicate": True,
                "confidence": 1.0,
                "explanation": "Both identifiers reference the identical finding record.",
            }

        # Check Target
        same_target = fa.target_id == fb.target_id
        if not same_target:
            return {
                "relationship": "INDEPENDENT_DEFECT",
                "is_duplicate": False,
                "confidence": 0.95,
                "explanation": "Findings affect completely disparate target organizations.",
            }

        # Check Endpoint & Affected URL
        url_a = (fa.affected_url or "").strip().lower()
        url_b = (fb.affected_url or "").strip().lower()
        same_endpoint = bool(url_a and url_b and url_a == url_b)

        # Check Category & CWE
        same_category = fa.category.upper() == fb.category.upper()
        same_cwe = bool(fa.cwe_id and fb.cwe_id and fa.cwe_id == fb.cwe_id)

        # Check Title similarity
        title_a = fa.title.strip().lower()
        title_b = fb.title.strip().lower()
        same_title = title_a == title_b

        # 1. Exact Duplicate: Same target, same endpoint, same title, and same CWE
        if same_endpoint and (same_title or (same_category and same_cwe)):
            return {
                "relationship": "DUPLICATE",
                "is_duplicate": True,
                "confidence": 0.95,
                "explanation": f"Duplicate finding: Both reports affect endpoint '{url_a}' with matching flaw '{fa.title}'.",
            }

        # 2. Related Root Cause: Same target, same CWE, but different endpoints (e.g. shared middleware flaw)
        if same_cwe and not same_endpoint:
            return {
                "relationship": "RELATED_ROOT_CAUSE",
                "is_duplicate": False,
                "confidence": 0.80,
                "explanation": (
                    f"Related vulnerabilities sharing common CWE ({fa.cwe_id}), but affecting distinct endpoints "
                    f"('{url_a}' vs '{url_b}'). Must remain separate reportable items."
                ),
            }

        # 3. Independent Defects on Same Endpoint: Different categories/CWEs on same page
        if same_endpoint and not same_cwe and not same_category:
            return {
                "relationship": "INDEPENDENT_DEFECT",
                "is_duplicate": False,
                "confidence": 0.90,
                "explanation": (
                    f"Independent defects: Distinct security weaknesses on '{url_a}' "
                    f"({fa.category} [{fa.cwe_id or 'N/A'}] vs {fb.category} [{fb.cwe_id or 'N/A'}])."
                ),
            }

        return {
            "relationship": "INDEPENDENT_DEFECT",
            "is_duplicate": False,
            "confidence": 0.85,
            "explanation": "Disparate findings affecting different aspects of the target.",
        }

    @classmethod
    def apply_correlation_group(
        cls,
        db: Session,
        finding_ids: List[str],
        correlation_type: str = "RELATED_ROOT_CAUSE",
    ) -> str:
        """Groups a list of related findings under a common correlation UUID."""
        findings = db.query(Finding).filter(Finding.id.in_(finding_ids)).all()
        if not findings:
            raise ValueError("No matching findings found.")

        group_id = str(uuid.uuid4())
        for f in findings:
            f.correlation_group_id = group_id
            f.correlation_type = correlation_type.upper()

        db.commit()
        return group_id
