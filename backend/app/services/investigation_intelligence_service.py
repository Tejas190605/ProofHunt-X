"""
ProofHunt X — Phase T: Investigation Intelligence & Root-Cause Clustering Service.
Implements:
- 7-lane operational investigation queue with intelligent prioritization
- Cross-engine finding correlation & root-cause clustering
- Finding freshness evaluation
- Actionable investigation recommendations
- Safe false-positive suppression with justification audit trail
"""
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import func, or_, and_

from app.models import (
    Target,
    Finding,
    FindingEvidence,
    Submission,
    ValidationResult,
    DuplicateRelationship,
    ActivityHistory,
)
from app.models.enums import (
    FindingSeverity,
    VerificationStatus,
    ReviewerDecision,
    RemediationStatus,
    AuditType,
)

logger = logging.getLogger("proofhuntx.investigation_intelligence")


class InvestigationIntelligenceService:
    """
    Central intelligence engine for prioritizing findings, clustering root causes,
    and managing the operator's operational investigation queue.
    """

    SEVERITY_WEIGHTS = {
        FindingSeverity.CRITICAL.value: 10.0,
        FindingSeverity.HIGH.value: 7.5,
        FindingSeverity.MEDIUM.value: 4.5,
        FindingSeverity.LOW.value: 2.0,
        FindingSeverity.INFO.value: 0.5,
    }

    ROOT_CAUSE_PATTERNS = [
        {
            "id": "ROOT_SECURITY_BASELINE",
            "name": "Missing Security Baseline Headers",
            "type": "INFRASTRUCTURE_MISCONFIGURATION",
            "keywords": ["hsts", "strict-transport-security", "content-security-policy", "csp", "x-content-type-options", "referrer-policy", "x-frame-options"],
            "remediation": "Deploy standardized reverse-proxy security header directives (HSTS, CSP, X-Content-Type-Options: nosniff, Referrer-Policy).",
            "severity": FindingSeverity.MEDIUM.value,
        },
        {
            "id": "ROOT_COOKIE_GOVERNANCE",
            "name": "Statutory Cookie & Privacy Governance Non-Compliance",
            "type": "COMPLIANCE_DEFECT",
            "keywords": ["cookie", "tracking", "consent", "grievance officer", "privacy policy"],
            "remediation": "Deploy a certified Consent Management Platform (CMP) and publish statutory Grievance Officer details per IT Act / DPDP Act.",
            "severity": FindingSeverity.HIGH.value,
        },
        {
            "id": "ROOT_COMMUNICATION_CHANNELS",
            "name": "Incomplete Inbound Technical Contact Channels",
            "type": "OPERATIONAL_OMISSION",
            "keywords": ["tel:", "telephone", "phone", "hours", "contact channel", "support"],
            "remediation": "Configure interactive telephone links (tel: protocol) and publish verified business operating hours.",
            "severity": FindingSeverity.LOW.value,
        },
        {
            "id": "ROOT_RESPONSIVE_UI_DECAY",
            "name": "Mobile Viewport & Responsive Layout Overflow",
            "type": "FRONTEND_QUALITY",
            "keywords": ["table", "overflow", "viewport", "horizontal", "mobile", "pinch"],
            "remediation": "Wrap broad data tables in overflow-x: auto containers and enforce responsive CSS media queries.",
            "severity": FindingSeverity.LOW.value,
        },
        {
            "id": "ROOT_DOMAIN_LIFECYCLE",
            "name": "Subdomain / Redirect Lifecycle Vulnerability",
            "type": "SECURITY_TAKEOVER_RISK",
            "keywords": ["redirect", "casino", "forward", "expired domain", "gdcmumbai"],
            "remediation": "Reclaim abandoned DNS CNAME records or decommission expired domain entries from corporate web properties.",
            "severity": FindingSeverity.HIGH.value,
        },
    ]

    @classmethod
    def calculate_priority_score(
        cls,
        severity: str,
        confidence_score: float,
        evidence_count: int,
        verification_status: str,
        days_since_detected: int,
    ) -> float:
        """
        Calculates an empirical priority score (0.0 to 100.0) based on:
        - Severity weight (40%)
        - Verification certainty (30%)
        - Evidence sufficiency (15%)
        - Urgency / freshness drift (15%)
        """
        sev_w = cls.SEVERITY_WEIGHTS.get(severity, 3.0)  # 0 to 10
        base_sev_score = sev_w * 4.0  # max 40.0

        conf_score = max(0.0, min(1.0, confidence_score or 0.5)) * 30.0  # max 30.0

        # Evidence sufficiency: 0 evidence = 0, 1-2 = 10, 3+ = 15
        if evidence_count == 0:
            ev_score = 2.0
        elif evidence_count <= 2:
            ev_score = 10.0
        else:
            ev_score = 15.0

        # Verification status modifier
        if verification_status in (VerificationStatus.VERIFIED.value, VerificationStatus.REPRODUCED.value):
            v_mod = 15.0
        elif verification_status == VerificationStatus.INCONCLUSIVE.value:
            v_mod = 5.0
        elif verification_status == VerificationStatus.STALE.value:
            v_mod = 1.0
        else:
            v_mod = 8.0

        # Freshness dampener (if extremely stale, lowers urgency)
        freshness_penalty = min(5.0, days_since_detected * 0.05)

        total_score = round(base_sev_score + conf_score + ev_score + v_mod - freshness_penalty, 2)
        return max(0.0, min(100.0, total_score))

    @classmethod
    def generate_recommendation(
        cls,
        finding: Finding,
        evidence_count: int,
    ) -> str:
        """Generates clear, next-step recommendations for the human operator."""
        v_status = finding.verification_status or VerificationStatus.UNTESTED.value
        sev = finding.severity or FindingSeverity.MEDIUM.value

        if v_status == VerificationStatus.UNTESTED.value:
            return "Action required: Execute live empirical probe to establish reproducibility."
        if v_status == VerificationStatus.INCONCLUSIVE.value:
            return "WAF/network challenge encountered: Perform manual verification or interactive browser session."
        if v_status == VerificationStatus.STALE.value:
            return "Endpoint or domain appears inactive: Confirm decommissioning and retire finding."
        if v_status in (VerificationStatus.VERIFIED.value, VerificationStatus.REPRODUCED.value):
            if evidence_count == 0:
                return "Finding verified but lacking vault evidence: Attach sanitized HTTP response snapshot."
            if sev in (FindingSeverity.CRITICAL.value, FindingSeverity.HIGH.value):
                return "Ready for operator sign-off: Eligible for ISO/IEC 29147 responsible disclosure."
            return "Confirmed quality defect: Add to target enhancement portfolio."
        return "Review observation details and calibrate confidence score."

    @classmethod
    def build_investigation_queue(cls, db: Session, limit_per_lane: int = 50) -> Dict[str, Any]:
        """
        Builds the 7-lane operational investigation queue with prioritized items.
        """
        now = datetime.now(timezone.utc)
        findings = db.query(Finding).all()

        lanes: Dict[str, Dict[str, Any]] = {
            "CRITICAL_REVIEW": {
                "lane_id": "CRITICAL_REVIEW",
                "title": "Critical Items Requiring Immediate Review",
                "description": "Critical/High severity findings with verified reproducible impact.",
                "items": [],
            },
            "HIGH_PRIORITY": {
                "lane_id": "HIGH_PRIORITY",
                "title": "High-Priority Actionable Findings",
                "description": "Confirmed findings with high confidence and actionable remediation.",
                "items": [],
            },
            "AWAITING_VERIFICATION": {
                "lane_id": "AWAITING_VERIFICATION",
                "title": "Findings Awaiting Empirical Verification",
                "description": "Detector observations that have not yet been probed with live network tests.",
                "items": [],
            },
            "AWAITING_EVIDENCE": {
                "lane_id": "AWAITING_EVIDENCE",
                "title": "Findings Awaiting Cryptographic Evidence",
                "description": "Findings lacking SHA-256 hashed forensic payloads in the local vault.",
                "items": [],
            },
            "STALE_OBSERVATIONS": {
                "lane_id": "STALE_OBSERVATIONS",
                "title": "Stale Observations & Decommissioned Endpoints",
                "description": "Findings targeting expired domains, HTTP 404s, or unresolvable DNS.",
                "items": [],
            },
            "DISCLOSED_ACTIVE": {
                "lane_id": "DISCLOSED_ACTIVE",
                "title": "Active Coordinated Disclosures (CVD)",
                "description": "Findings currently submitted to vendor technical or security contacts.",
                "items": [],
            },
            "AWAITING_RESPONSE": {
                "lane_id": "AWAITING_RESPONSE",
                "title": "Findings Awaiting Vendor Response",
                "description": "Disclosures that have passed SLA reminder milestones without acknowledgement.",
                "items": [],
            },
        }

        # Cache submissions mapped by finding_id or target_id
        submissions = db.query(Submission).all()
        target_submissions: Dict[str, List[Submission]] = {}
        for s in submissions:
            target_submissions.setdefault(s.target_id, []).append(s)

        for f in findings:
            target = f.target
            t_domain = target.domain if target else "unknown"
            t_name = target.name if target else "Unknown Target"

            # Freshness
            detected_date = f.first_detected_at or f.created_at
            if detected_date and detected_date.tzinfo is None:
                detected_date = detected_date.replace(tzinfo=timezone.utc)
            days_elapsed = (now - detected_date).days if detected_date else 0

            # Evidence
            ev_count = len(f.evidence) if f.evidence else 0
            has_repro_ev = any(e.sha256_hash is not None for e in (f.evidence or []))

            # Score
            priority_score = cls.calculate_priority_score(
                severity=f.severity,
                confidence_score=f.confidence_score or 0.8,
                evidence_count=ev_count,
                verification_status=f.verification_status or "UNTESTED",
                days_since_detected=days_elapsed,
            )

            rec = cls.generate_recommendation(f, ev_count)

            # Determine root-cause tag
            title_lower = (f.title or "").lower()
            rc_tag = None
            for pattern in cls.ROOT_CAUSE_PATTERNS:
                if any(kw in title_lower for kw in pattern["keywords"]):
                    rc_tag = pattern["id"]
                    break

            item_dict = {
                "finding_id": f.id,
                "target_id": f.target_id,
                "target_domain": t_domain,
                "target_name": t_name,
                "title": f.title,
                "audit_type": f.audit_type,
                "category": f.category,
                "severity": f.severity,
                "confidence_score": round(f.confidence_score or 0.8, 2),
                "verification_status": f.verification_status or "UNTESTED",
                "remediation_status": f.remediation_status or "OPEN",
                "affected_url": f.affected_url or f"https://{t_domain}/",
                "evidence_count": ev_count,
                "has_reproducible_evidence": has_repro_ev,
                "priority_score": priority_score,
                "first_detected_at": detected_date,
                "last_observed_at": f.last_observed_at,
                "days_since_detected": days_elapsed,
                "recommendation": rec,
                "root_cause_tag": rc_tag,
            }

            # Lane classification
            v_status = f.verification_status or "UNTESTED"
            sev = f.severity or "MEDIUM"

            if v_status == VerificationStatus.STALE.value:
                lanes["STALE_OBSERVATIONS"]["items"].append(item_dict)
            elif v_status == VerificationStatus.UNTESTED.value:
                lanes["AWAITING_VERIFICATION"]["items"].append(item_dict)
            elif ev_count == 0:
                lanes["AWAITING_EVIDENCE"]["items"].append(item_dict)
            elif sev in (FindingSeverity.CRITICAL.value, FindingSeverity.HIGH.value) and v_status in (VerificationStatus.VERIFIED.value, VerificationStatus.REPRODUCED.value):
                lanes["CRITICAL_REVIEW"]["items"].append(item_dict)
            else:
                lanes["HIGH_PRIORITY"]["items"].append(item_dict)

            # Check if associated with active submission
            subs_for_target = target_submissions.get(f.target_id, [])
            for s in subs_for_target:
                if s.status in ("SUBMITTED", "UNDER_INVESTIGATION"):
                    lanes["DISCLOSED_ACTIVE"]["items"].append(item_dict)
                    if s.follow_up_date:
                        f_date = s.follow_up_date
                        if f_date.tzinfo is None:
                            f_date = f_date.replace(tzinfo=timezone.utc)
                        if now > f_date and not s.is_acknowledged:
                            lanes["AWAITING_RESPONSE"]["items"].append(item_dict)

        # Sort items inside each lane by priority score descending
        total_queued = 0
        formatted_lanes = {}
        for k, v in lanes.items():
            sorted_items = sorted(v["items"], key=lambda x: x["priority_score"], reverse=True)
            formatted_lanes[k] = {
                "lane_id": v["lane_id"],
                "title": v["title"],
                "description": v["description"],
                "count": len(sorted_items),
                "items": sorted_items[:limit_per_lane],  # Cap items per lane for optimal UI rendering
            }
            total_queued += len(sorted_items)

        return {
            "total_queue_items": total_queued,
            "generated_at": now.isoformat(),
            "lanes": formatted_lanes,
        }

    @classmethod
    def cluster_root_causes(cls, db: Session) -> Dict[str, Any]:
        """
        Aggregates findings across all targets into systemic root-cause clusters.
        """
        findings = db.query(Finding).all()

        cluster_map: Dict[str, Dict[str, Any]] = {}
        for pat in cls.ROOT_CAUSE_PATTERNS:
            cluster_map[pat["id"]] = {
                "cluster_id": pat["id"],
                "cluster_name": pat["name"],
                "root_cause_type": pat["type"],
                "target_ids": set(),
                "sample_targets": set(),
                "finding_ids": [],
                "representative_findings": [],
                "systemic_remediation": pat["remediation"],
                "aggregate_severity": pat["severity"],
            }

        unassigned_count = 0
        for f in findings:
            title_lower = (f.title or "").lower()
            desc_lower = (f.description or "").lower()
            matched = False

            for pat in cls.ROOT_CAUSE_PATTERNS:
                if any(kw in title_lower or kw in desc_lower for kw in pat["keywords"]):
                    c = cluster_map[pat["id"]]
                    c["finding_ids"].append(f.id)
                    if f.target:
                        c["target_ids"].add(f.target_id)
                        c["sample_targets"].add(f.target.domain)
                    if len(c["representative_findings"]) < 4:
                        c["representative_findings"].append(f.title)
                    matched = True
                    break

            if not matched:
                unassigned_count += 1

        clusters_out = []
        for k, c in cluster_map.items():
            if len(c["finding_ids"]) > 0:
                clusters_out.append({
                    "cluster_id": c["cluster_id"],
                    "cluster_name": c["cluster_name"],
                    "root_cause_type": c["root_cause_type"],
                    "target_count": len(c["target_ids"]),
                    "finding_count": len(c["finding_ids"]),
                    "sample_targets": list(c["sample_targets"])[:5],
                    "representative_findings": c["representative_findings"],
                    "systemic_remediation": c["systemic_remediation"],
                    "aggregate_severity": c["aggregate_severity"],
                })

        # Sort clusters by finding count descending
        clusters_out.sort(key=lambda x: x["finding_count"], reverse=True)

        return {
            "total_clusters": len(clusters_out),
            "unassigned_findings_count": unassigned_count,
            "clusters": clusters_out,
        }

    @classmethod
    def get_related_findings(cls, db: Session, finding_id: str) -> Dict[str, Any]:
        """
        Discovers related findings sharing the same target, audit type, selector, or root cause.
        """
        f = db.query(Finding).filter(Finding.id == finding_id).first()
        if not f:
            raise ValueError(f"Finding {finding_id} not found.")

        # Same target findings
        same_target = (
            db.query(Finding)
            .filter(Finding.target_id == f.target_id, Finding.id != f.id)
            .limit(10)
            .all()
        )

        # Same defect category across other targets
        same_defect = (
            db.query(Finding)
            .filter(Finding.title == f.title, Finding.target_id != f.target_id)
            .limit(10)
            .all()
        )

        # Duplicate correlation relationships
        dup_rels = (
            db.query(DuplicateRelationship)
            .filter(or_(
                DuplicateRelationship.source_finding_id == f.id,
                DuplicateRelationship.duplicate_finding_id == f.id,
            ))
            .all()
        )

        return {
            "finding_id": f.id,
            "title": f.title,
            "target_domain": f.target.domain if f.target else "unknown",
            "same_target_findings": [
                {"id": st.id, "title": st.title, "severity": st.severity, "audit_type": st.audit_type}
                for st in same_target
            ],
            "same_defect_across_portfolio": [
                {"id": sd.id, "target_domain": sd.target.domain if sd.target else "unknown", "severity": sd.severity}
                for sd in same_defect
            ],
            "correlation_relationships": [
                {
                    "id": dr.id,
                    "relation_type": dr.relation_type,
                    "similarity_score": dr.similarity_score,
                    "notes": dr.notes,
                }
                for dr in dup_rels
            ],
        }

    @classmethod
    def suppress_false_positive(
        cls,
        db: Session,
        finding_id: str,
        reason: str,
        operator_notes: Optional[str] = None,
    ) -> Finding:
        """
        Suppresses an observation marked as a false positive, requiring an explicit
        justification rationale and recording an immutable audit entry in ActivityHistory.
        """
        f = db.query(Finding).filter(Finding.id == finding_id).first()
        if not f:
            raise ValueError(f"Finding {finding_id} not found.")

        old_status = f.verification_status
        f.verification_status = VerificationStatus.FALSE_POSITIVE.value
        f.reviewer_decision = ReviewerDecision.REJECTED.value
        f.reviewer_notes = f"[SUPPRESSION: {reason}] {operator_notes or ''}".strip()
        f.confidence_score = 0.0
        f.updated_at = datetime.now(timezone.utc)

        # Log audit entry
        log_entry = ActivityHistory(
            target_id=f.target_id,
            entity_type="FINDING",
            entity_id=f.id,
            action="FALSE_POSITIVE_SUPPRESSED",
            details=f"Suppressed finding '{f.title}': Reason={reason}. Notes={operator_notes or 'None'}",
        )
        db.add(log_entry)
        db.commit()
        db.refresh(f)

        logger.info("Suppressed finding %s as false positive: %s", f.id, reason)
        return f
