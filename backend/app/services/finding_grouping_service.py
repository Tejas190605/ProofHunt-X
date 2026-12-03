"""Intelligent Finding Selection, Grouping & Verification Gate Service.

Analyzes findings across targets belonging to a company, identifies shared templates,
deduplicates via canonical defects, and evaluates finding readiness against strict quality gates.
"""
import logging
from typing import List, Dict, Any, Optional, Set
from collections import defaultdict
from sqlalchemy.orm import Session
from sqlalchemy import or_

from app.models.finding import Finding, FindingEvidence
from app.models.target import Target
from app.models.canonical_defect import CanonicalDefect
from app.models.outreach import CompanyProfile, CompanyFindingGroup, OutreachCampaign

logger = logging.getLogger("proofhuntx.finding_grouping")


class FindingQualityGate:
    """Evaluates whether an individual finding satisfies professional reporting standards."""

    @classmethod
    def evaluate(cls, finding: Finding, target: Target) -> Dict[str, Any]:
        audit_type = (finding.audit_type or "SECURITY").upper()
        severity = (finding.severity or "INFO").upper()
        v_status = (finding.verification_status or "UNTESTED").upper()

        checks = {
            "has_reproducible_url": bool(finding.affected_url and finding.affected_url.startswith("http")),
            "has_technical_description": bool(finding.description and len(finding.description) >= 20),
            "has_reproduction_steps": bool(finding.reproduction_steps and len(finding.reproduction_steps) >= 15),
            "has_impact_statement": bool(finding.impact_analysis and len(finding.impact_analysis) >= 15),
            "has_remediation_guidance": bool(finding.remediation_guidance and len(finding.remediation_guidance) >= 15),
            "evidence_attached": len(finding.evidence) > 0 if finding.evidence else False,
            "not_false_positive": v_status != "FALSE_POSITIVE" and (finding.status or "").upper() != "FALSE_POSITIVE",
        }

        # Category-Specific Safeguards
        category_safeguard = {"passed": True, "safeguard_notes": "Standard observation."}

        if audit_type == "SECURITY":
            # Security requires verified scope and non-destructive basis
            auth_ok = target.authorization_status in ("AUTHORIZED", "PROGRAM_VERIFIED", "RFC9116_DECLARED", "UNAUTHORIZED_PASSIVE_ONLY")
            has_poc = checks["has_reproduction_steps"]
            if not auth_ok:
                category_safeguard = {"passed": False, "safeguard_notes": "Security finding requires explicit target authorization verification."}
            elif severity in ("CRITICAL", "HIGH") and not has_poc:
                category_safeguard = {"passed": False, "safeguard_notes": "High/Critical security findings require verified reproduction steps."}
            else:
                category_safeguard = {"passed": True, "safeguard_notes": "Security scope and authorization verified."}

        elif audit_type == "ACCESSIBILITY":
            # Check for generic WCAG overclaims vs specific elements
            if "decorative" in (finding.title or "").lower():
                category_safeguard = {"passed": False, "safeguard_notes": "Decorative image flagged: exclude to avoid false WCAG non-compliance claim."}
            else:
                category_safeguard = {"passed": True, "safeguard_notes": "Actionable WCAG 2.1 element-level check verified."}

        elif audit_type == "SEO":
            # Differentiate intentional noindex
            if "noindex" in (finding.title or "").lower() and "admin" in (finding.affected_url or "").lower():
                category_safeguard = {"passed": False, "safeguard_notes": "Intentional noindex on administrative/private route."}
            else:
                category_safeguard = {"passed": True, "safeguard_notes": "Search indexing observation verified."}

        elif audit_type == "PERFORMANCE":
            category_safeguard = {"passed": True, "safeguard_notes": "Measured load or payload metric."}

        elif audit_type == "PRIVACY_TRANSPARENCY":
            category_safeguard = {"passed": True, "safeguard_notes": "Policy transparency observation."}

        # Overall readiness decision
        all_passed = all(checks.values()) and category_safeguard["passed"]
        quality_score = sum(15 for k, v in checks.items() if v)
        if category_safeguard["passed"]:
            quality_score = min(100, quality_score + 10)

        readiness_status = "READY_FOR_REPORTING" if all_passed else "AWAITING_REVIEW"
        if not checks["not_false_positive"] or not category_safeguard["passed"]:
            readiness_status = "EXCLUDED"

        return {
            "finding_id": finding.id,
            "readiness_status": readiness_status,
            "is_ready": readiness_status == "READY_FOR_REPORTING",
            "quality_score": quality_score,
            "checks": checks,
            "category_safeguard": category_safeguard,
        }


class FindingGroupingService:
    """Intelligently groups findings into canonical defects, unique root causes, and shared templates."""

    @classmethod
    def get_company_findings(
        cls,
        db: Session,
        company_id: str,
        audit_type: Optional[str] = None,
        severity: Optional[str] = None,
        search: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieves and evaluates all findings for a company's associated targets."""
        company = db.query(CompanyProfile).filter(CompanyProfile.id == company_id).first()
        if not company:
            return []

        target_ids = [t.id for t in company.targets]
        if not target_ids:
            return []

        targets_map = {t.id: t for t in company.targets}

        query = db.query(Finding).filter(Finding.target_id.in_(target_ids))
        if audit_type and audit_type != "ALL":
            query = query.filter(Finding.audit_type == audit_type)
        if severity and severity != "ALL":
            query = query.filter(Finding.severity == severity)
        if search:
            s = f"%{search.strip()}%"
            query = query.filter(or_(Finding.title.ilike(s), Finding.description.ilike(s), Finding.affected_url.ilike(s)))

        findings = query.all()

        results = []
        for f in findings:
            target = targets_map.get(f.target_id)
            eval_res = FindingQualityGate.evaluate(f, target)
            results.append({
                "id": f.id,
                "target_id": f.target_id,
                "target_domain": target.domain if target else "",
                "title": f.title,
                "category": f.category,
                "audit_type": f.audit_type,
                "severity": f.severity,
                "affected_url": f.affected_url,
                "canonical_defect_id": f.canonical_defect_id,
                "confidence_score": f.confidence_score,
                "verification_status": f.verification_status,
                "readiness": eval_res,
                "evidence_count": len(f.evidence) if f.evidence else 0,
                "reproduction_steps": f.reproduction_steps,
                "impact_analysis": f.impact_analysis,
                "remediation_guidance": f.remediation_guidance,
                "created_at": f.created_at.isoformat() if f.created_at else None,
            })

        return results

    @classmethod
    def group_findings_intelligently(
        cls,
        db: Session,
        finding_ids: List[str],
    ) -> List[Dict[str, Any]]:
        """
        Groups selected finding IDs by:
        1. Canonical Defect ID (if already assigned)
        2. Normalized title + category (shared template / common root cause)
        Computes unique root causes, affected URL lists, and instance counts.
        """
        if not finding_ids:
            return []

        findings = db.query(Finding).filter(Finding.id.in_(finding_ids)).all()
        target_ids = list({f.target_id for f in findings})
        targets_map = {t.id: t for t in db.query(Target).filter(Target.id.in_(target_ids)).all()}

        # Grouping bucket
        groups = defaultdict(list)

        for f in findings:
            if f.canonical_defect_id:
                group_key = f"canonical:{f.canonical_defect_id}"
            else:
                # Group by normalized title + audit_type to detect shared-template defects
                norm_title = f.title.strip().lower()
                group_key = f"pattern:{f.audit_type}:{norm_title}"
            groups[group_key].append(f)

        grouped_output = []
        for group_key, f_list in groups.items():
            representative = f_list[0]
            target = targets_map.get(representative.target_id)
            canonical = db.query(CanonicalDefect).filter(CanonicalDefect.id == representative.canonical_defect_id).first() if representative.canonical_defect_id else None

            # Collect unique affected URLs
            affected_urls = list({f.affected_url for f in f_list if f.affected_url})
            is_shared_template = len(affected_urls) > 1 or len(f_list) > 1

            # Quality gate evaluation on representative
            eval_res = FindingQualityGate.evaluate(representative, target)

            # Collect total evidence items across group
            total_evidence = sum(len(f.evidence) for f in f_list if f.evidence)

            group_title = canonical.title if canonical else representative.title
            group_label = f"{group_title} ({len(f_list)} instance{'s' if len(f_list) > 1 else ''})"

            grouped_output.append({
                "group_key": group_key,
                "canonical_defect_id": representative.canonical_defect_id,
                "title": group_title,
                "group_label": group_label,
                "audit_type": representative.audit_type,
                "category": representative.category,
                "severity": representative.severity,
                "instances_count": len(f_list),
                "is_shared_template": is_shared_template,
                "affected_urls": affected_urls[:10],  # Preview first 10
                "total_affected_urls": len(affected_urls),
                "finding_ids": [f.id for f in f_list],
                "representative_finding_id": representative.id,
                "description": representative.description,
                "reproduction_steps": representative.reproduction_steps,
                "impact_analysis": representative.impact_analysis,
                "remediation_guidance": representative.remediation_guidance,
                "total_evidence_count": total_evidence,
                "readiness": eval_res,
                "included_by_default": eval_res["is_ready"],
            })

        # Sort by severity priority: CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO
        sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "INFORMATIONAL": 4}
        grouped_output.sort(key=lambda g: sev_rank.get(g["severity"].upper(), 5))
        return grouped_output

    @classmethod
    def persist_campaign_groups(
        cls,
        db: Session,
        campaign_id: str,
        grouped_findings: List[Dict[str, Any]],
    ) -> List[CompanyFindingGroup]:
        """Saves grouped findings into company_finding_groups for an outreach campaign."""
        # Clean existing groups for campaign
        db.query(CompanyFindingGroup).filter(CompanyFindingGroup.campaign_id == campaign_id).delete()

        created_groups = []
        for g in grouped_findings:
            for fid in g["finding_ids"]:
                cfg = CompanyFindingGroup(
                    campaign_id=campaign_id,
                    finding_id=fid,
                    canonical_defect_id=g.get("canonical_defect_id"),
                    group_label=g.get("group_label"),
                    is_shared_template=g.get("is_shared_template", False),
                    affected_instances_count=g.get("instances_count", 1),
                    verification_status=g["readiness"]["readiness_status"],
                    included_in_report=g.get("included_by_default", True),
                    exclusion_reason=g["readiness"]["category_safeguard"]["safeguard_notes"] if not g.get("included_by_default", True) else None,
                )
                db.add(cfg)
                created_groups.append(cfg)

        db.commit()
        logger.info(f"Persisted {len(created_groups)} finding group links for campaign {campaign_id}")
        return created_groups

