"""
Workstream C: Canonical Defect Grouping Service.

Non-destructively clusters raw crawled Finding observations into CanonicalDefect
groups with scope taxonomy (SITE_WIDE_CONFIG, TEMPLATE_SHARED, PAGE_SPECIFIC,
MULTI_ENGINE_SYMPTOM), manual merge/split/reassign operator workflows, and
immutable audit logging without deleting or altering any raw Finding rows.
"""
import json
import hashlib
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from sqlalchemy.orm import Session
from sqlalchemy import func

from app.models import Finding, Target, ActivityHistory, ActivityAction
from app.models.canonical_defect import CanonicalDefect, CanonicalDefectAuditLog


SEVERITY_RANK = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
}

VERIFICATION_RANK = {
    "VERIFIED": 6,
    "REPRODUCED": 5,
    "NEEDS_MANUAL_REVIEW": 4,
    "UNTESTED": 3,
    "INCONCLUSIVE": 2,
    "UNABLE_TO_VERIFY": 2,
    "NOT_REPRODUCED": 1,
    "STALE": 1,
    "FALSE_POSITIVE": 0,
}

SCOPE_SITE_WIDE = "SITE_WIDE_CONFIG"
SCOPE_TEMPLATE_SHARED = "TEMPLATE_SHARED"
SCOPE_PAGE_SPECIFIC = "PAGE_SPECIFIC"
SCOPE_MULTI_ENGINE = "MULTI_ENGINE_SYMPTOM"

VALID_SCOPES = frozenset({
    SCOPE_SITE_WIDE,
    SCOPE_TEMPLATE_SHARED,
    SCOPE_PAGE_SPECIFIC,
    SCOPE_MULTI_ENGINE,
})


class CanonicalFindingService:
    """Service managing non-destructive canonical defect clustering and operator curation."""

    @staticmethod
    def build_canonical_key(title: str) -> str:
        import re
        norm = " ".join((title or "untitled").strip().lower().split())
        # Normalize volatile per-crawl measurements/counts/carousel indices while preserving
        # HTTP status codes (e.g. http 404/500), CVE IDs, and cookie/component names.
        norm = re.sub(r"\?slide=\d+", "?slide=*", norm)
        norm = re.sub(r"\bform\[\d+\]", "form[*]", norm)
        norm = re.sub(
            r"\(\d+(?:\.\d+)?\s*(?:kb|mb|ms|scripts?|nodes?|elements?|links?|buttons?|iframes?|images?|missing targets?|instances?|items?|href='#' tags|hops|characters|pages)\)",
            "(*)",
            norm,
        )
        norm = re.sub(
            r"\b\d+(?:\.\d+)?\s*(?:nodes|scripts|missing targets|elements|buttons|links|iframes|instances)\b",
            "#",
            norm,
        )
        norm = " ".join(norm.split())
        if len(norm) <= 220:
            return norm
        digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
        return f"{norm[:200]}_{digest}"

    @staticmethod
    def classify_defect_scope(findings: List[Finding]) -> str:
        """Determines canonical root-cause scope taxonomy for a cluster of raw observations."""
        distinct_engines = {f.audit_type for f in findings if f.audit_type}
        if len(distinct_engines) > 1:
            return SCOPE_MULTI_ENGINE

        sample = findings[0]
        text = f"{sample.title or ''} {sample.category or ''}".lower()
        audit_type = (sample.audit_type or "").upper()

        site_wide_keywords = (
            "header", "hsts", "strict-transport-security", "content-security-policy",
            "csp", "x-frame-options", "x-content-type-options", "referrer-policy",
            "permissions-policy", "cookie", "samesite", "httponly", "secure attribute",
            "cors", "tls", "ssl", "certificate", "consent", "privacy policy",
            "grievance officer", "robots.txt", "sitemap", "security.txt", "cors",
            "server version", "mixed content policy",
        )
        if any(kw in text for kw in site_wide_keywords) or audit_type in ("SECURITY", "PRIVACY_TRANSPARENCY"):
            # Single-page XSS/SQLi/Form issues stay page/template unless global header/policy config
            if any(page_kw in text for page_kw in ("xss", "sql", "csrf", "form", "input", "eval(")):
                pass
            else:
                return SCOPE_SITE_WIDE

        distinct_urls = {f.affected_url for f in findings if f.affected_url}
        if len(findings) > 1 or len(distinct_urls) > 1:
            return SCOPE_TEMPLATE_SHARED

        return SCOPE_PAGE_SPECIFIC

    @staticmethod
    def select_representative(findings: List[Finding]) -> Finding:
        def sort_key(f: Finding):
            v_rank = VERIFICATION_RANK.get(f.verification_status or "", 0)
            conf = float(f.confidence_score or 0.0)
            s_rank = SEVERITY_RANK.get(f.severity or "INFO", 1)
            created = f.created_at.timestamp() if f.created_at else 0.0
            return (-v_rank, -conf, -s_rank, created, f.id)

        return sorted(findings, key=sort_key)[0]

    @staticmethod
    def highest_severity(findings: List[Finding]) -> str:
        return max(
            (f.severity or "INFO" for f in findings),
            key=lambda s: SEVERITY_RANK.get(s.upper(), 1),
        )

    @classmethod
    def refresh_canonical_aggregates(cls, db: Session, defect: CanonicalDefect) -> None:
        linked = (
            db.query(Finding)
            .filter(Finding.canonical_defect_id == defect.id)
            .all()
        )
        if not linked:
            defect.raw_observation_count = 0
            defect.status = "ARCHIVED_EMPTY"
            return
        rep = cls.select_representative(linked)
        defect.raw_observation_count = len(linked)
        defect.representative_finding_id = rep.id
        defect.severity = cls.highest_severity(linked)
        if len({f.audit_type for f in linked if f.audit_type}) > 1:
            defect.defect_scope = SCOPE_MULTI_ENGINE
        defect.status = "ACTIVE"
        defect.updated_at = datetime.now(timezone.utc)

    @classmethod
    def cluster_findings(
        cls,
        db: Session,
        target_id: Optional[str] = None,
        operator_name: str = "system",
    ) -> Dict[str, Any]:
        """
        Groups raw Finding rows into CanonicalDefect records non-destructively.
        Default clustering key mirrors Phase V finding database quality grouping:
        (target_id, normalized lower(trim(title))).
        """
        query = db.query(Finding)
        if target_id:
            query = query.filter(Finding.target_id == target_id)
        all_findings = query.all()

        groups: Dict[tuple, List[Finding]] = defaultdict(list)
        for f in all_findings:
            c_key = cls.build_canonical_key(f.title or "")
            groups[(f.target_id, c_key)].append(f)

        created_clusters = 0
        updated_clusters = 0
        scope_counts: Dict[str, int] = defaultdict(int)

        for (t_id, c_key), grp in groups.items():
            rep = cls.select_representative(grp)
            scope = cls.classify_defect_scope(grp)
            highest_sev = cls.highest_severity(grp)
            scope_counts[scope] += 1

            defect = (
                db.query(CanonicalDefect)
                .filter(
                    CanonicalDefect.target_id == t_id,
                    CanonicalDefect.canonical_key == c_key,
                )
                .first()
            )

            finding_ids = [f.id for f in grp]
            already_linked = all(f.canonical_defect_id == (defect.id if defect else None) for f in grp)

            if defect is None:
                defect = CanonicalDefect(
                    target_id=t_id,
                    canonical_key=c_key,
                    title=rep.title,
                    audit_type=rep.audit_type,
                    category=rep.category,
                    severity=highest_sev,
                    defect_scope=scope,
                    representative_finding_id=rep.id,
                    raw_observation_count=len(grp),
                    status="ACTIVE",
                    notes=f"Auto-clustered {len(grp)} raw observation(s) under scope {scope}.",
                )
                db.add(defect)
                db.flush()
                created_clusters += 1

                for f in grp:
                    f.canonical_defect_id = defect.id

                db.add(
                    CanonicalDefectAuditLog(
                        canonical_defect_id=defect.id,
                        action="AUTO_CLUSTER",
                        affected_finding_ids=json.dumps(finding_ids),
                        previous_defect_id=None,
                        new_defect_id=defect.id,
                        reason=f"Initial non-destructive canonical grouping ({len(grp)} observations, scope={scope}).",
                        operator_name=operator_name,
                    )
                )
            else:
                changed = (
                    defect.raw_observation_count != len(grp)
                    or defect.representative_finding_id != rep.id
                    or defect.defect_scope != scope
                    or not already_linked
                )
                defect.severity = highest_sev
                defect.defect_scope = scope
                defect.representative_finding_id = rep.id
                defect.raw_observation_count = len(grp)
                defect.status = "ACTIVE"
                for f in grp:
                    if f.canonical_defect_id != defect.id:
                        f.canonical_defect_id = defect.id
                if changed:
                    updated_clusters += 1
                    db.add(
                        CanonicalDefectAuditLog(
                            canonical_defect_id=defect.id,
                            action="AUTO_CLUSTER_REFRESH",
                            affected_finding_ids=json.dumps(finding_ids),
                            previous_defect_id=defect.id,
                            new_defect_id=defect.id,
                            reason=f"Refreshed canonical cluster membership ({len(grp)} observations).",
                            operator_name=operator_name,
                        )
                    )

        db.commit()
        summary = cls.get_canonical_summary(db, target_id=target_id)
        return {
            **summary,
            "created_clusters": created_clusters,
            "updated_clusters": updated_clusters,
            "scope_distribution": dict(scope_counts),
        }

    @classmethod
    def merge_canonical_defects(
        cls,
        db: Session,
        source_defect_ids: List[str],
        target_defect_id: str,
        reason: str,
        operator_name: str = "operator",
    ) -> CanonicalDefect:
        """Manually merges one or more CanonicalDefect clusters into target_defect_id with audit logging."""
        target_defect = db.query(CanonicalDefect).filter(CanonicalDefect.id == target_defect_id).first()
        if not target_defect:
            raise ValueError(f"Target canonical defect {target_defect_id} not found.")
        if not source_defect_ids:
            raise ValueError("At least one source_defect_id must be specified.")
        if not reason or len(reason.strip()) < 3:
            raise ValueError("An explicit reason must be provided for merging canonical defects.")

        moved_finding_ids: List[str] = []
        for src_id in source_defect_ids:
            if src_id == target_defect_id:
                continue
            src = db.query(CanonicalDefect).filter(CanonicalDefect.id == src_id).first()
            if not src:
                raise ValueError(f"Source canonical defect {src_id} not found.")

            src_findings = db.query(Finding).filter(Finding.canonical_defect_id == src.id).all()
            for f in src_findings:
                f.canonical_defect_id = target_defect.id
                moved_finding_ids.append(f.id)

            src.raw_observation_count = 0
            src.status = "MERGED"
            src.notes = f"Merged into canonical defect {target_defect.id}: {reason}"

            db.add(
                CanonicalDefectAuditLog(
                    canonical_defect_id=target_defect.id,
                    action="MERGE",
                    affected_finding_ids=json.dumps([f.id for f in src_findings]),
                    previous_defect_id=src.id,
                    new_defect_id=target_defect.id,
                    reason=reason,
                    operator_name=operator_name,
                )
            )

        cls.refresh_canonical_aggregates(db, target_defect)
        db.add(
            ActivityHistory(
                target_id=target_defect.target_id,
                entity_type="CanonicalDefect",
                entity_id=target_defect.id,
                action=ActivityAction.UPDATE.value,
                details=f"Merged canonical defect(s) {source_defect_ids} into '{target_defect.title}' ({len(moved_finding_ids)} findings moved). Reason: {reason}",
            )
        )
        db.commit()
        db.refresh(target_defect)
        return target_defect

    @classmethod
    def split_canonical_defect(
        cls,
        db: Session,
        source_defect_id: str,
        finding_ids: List[str],
        new_title: Optional[str] = None,
        defect_scope: Optional[str] = None,
        reason: str = "Manual operator split",
        operator_name: str = "operator",
    ) -> CanonicalDefect:
        """Splits specified raw Finding IDs out of source_defect_id into a new CanonicalDefect."""
        source = db.query(CanonicalDefect).filter(CanonicalDefect.id == source_defect_id).first()
        if not source:
            raise ValueError(f"Source canonical defect {source_defect_id} not found.")
        if not finding_ids:
            raise ValueError("finding_ids cannot be empty when splitting a canonical defect.")

        subset = (
            db.query(Finding)
            .filter(Finding.id.in_(finding_ids), Finding.canonical_defect_id == source.id)
            .all()
        )
        if not subset:
            raise ValueError("No matching findings belong to the specified source canonical defect.")

        all_in_source = db.query(Finding).filter(Finding.canonical_defect_id == source.id).count()
        if len(subset) >= all_in_source:
            raise ValueError("Cannot split all findings out of source defect; leave at least 1 finding in the source cluster.")

        rep = cls.select_representative(subset)
        resolved_title = (new_title or rep.title).strip()
        resolved_scope = defect_scope if defect_scope in VALID_SCOPES else cls.classify_defect_scope(subset)
        unique_suffix = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")[:18]
        new_key = cls.build_canonical_key(f"{resolved_title}::split::{unique_suffix}")

        new_defect = CanonicalDefect(
            target_id=source.target_id,
            canonical_key=new_key,
            title=resolved_title,
            audit_type=rep.audit_type,
            category=rep.category,
            severity=cls.highest_severity(subset),
            defect_scope=resolved_scope,
            representative_finding_id=rep.id,
            raw_observation_count=len(subset),
            status="ACTIVE",
            notes=f"Split from {source.id}: {reason}",
        )
        db.add(new_defect)
        db.flush()

        for f in subset:
            f.canonical_defect_id = new_defect.id

        cls.refresh_canonical_aggregates(db, source)

        db.add(
            CanonicalDefectAuditLog(
                canonical_defect_id=new_defect.id,
                action="SPLIT",
                affected_finding_ids=json.dumps([f.id for f in subset]),
                previous_defect_id=source.id,
                new_defect_id=new_defect.id,
                reason=reason,
                operator_name=operator_name,
            )
        )
        db.add(
            ActivityHistory(
                target_id=source.target_id,
                entity_type="CanonicalDefect",
                entity_id=new_defect.id,
                action=ActivityAction.CREATE.value,
                details=f"Split {len(subset)} finding(s) from '{source.title}' into new canonical defect '{new_defect.title}'. Reason: {reason}",
            )
        )
        db.commit()
        db.refresh(new_defect)
        return new_defect

    @classmethod
    def reassign_finding(
        cls,
        db: Session,
        finding_id: str,
        target_defect_id: Optional[str] = None,
        new_title: Optional[str] = None,
        defect_scope: Optional[str] = None,
        reason: str = "Operator reassignment",
        operator_name: str = "operator",
    ) -> CanonicalDefect:
        """Reassigns a raw Finding observation to another CanonicalDefect (or creates a new one)."""
        finding = db.query(Finding).filter(Finding.id == finding_id).first()
        if not finding:
            raise ValueError(f"Finding {finding_id} not found.")

        old_defect_id = finding.canonical_defect_id
        old_defect = (
            db.query(CanonicalDefect).filter(CanonicalDefect.id == old_defect_id).first()
            if old_defect_id
            else None
        )

        if target_defect_id:
            dest = db.query(CanonicalDefect).filter(CanonicalDefect.id == target_defect_id).first()
            if not dest:
                raise ValueError(f"Target canonical defect {target_defect_id} not found.")
        else:
            resolved_title = (new_title or finding.title).strip()
            unique_suffix = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")[:18]
            dest = CanonicalDefect(
                target_id=finding.target_id,
                canonical_key=cls.build_canonical_key(f"{resolved_title}::reassign::{unique_suffix}"),
                title=resolved_title,
                audit_type=finding.audit_type,
                category=finding.category,
                severity=finding.severity,
                defect_scope=defect_scope if defect_scope in VALID_SCOPES else cls.classify_defect_scope([finding]),
                representative_finding_id=finding.id,
                raw_observation_count=1,
                status="ACTIVE",
                notes=f"Created via finding reassignment: {reason}",
            )
            db.add(dest)
            db.flush()

        finding.canonical_defect_id = dest.id
        cls.refresh_canonical_aggregates(db, dest)
        if old_defect and old_defect.id != dest.id:
            cls.refresh_canonical_aggregates(db, old_defect)

        db.add(
            CanonicalDefectAuditLog(
                canonical_defect_id=dest.id,
                action="REASSIGN",
                affected_finding_ids=json.dumps([finding.id]),
                previous_defect_id=old_defect_id,
                new_defect_id=dest.id,
                reason=reason,
                operator_name=operator_name,
            )
        )
        db.add(
            ActivityHistory(
                target_id=finding.target_id,
                entity_type="CanonicalDefect",
                entity_id=dest.id,
                action=ActivityAction.UPDATE.value,
                details=f"Reassigned finding '{finding.title}' ({finding.id}) to canonical cluster '{dest.title}'. Reason: {reason}",
            )
        )
        db.commit()
        db.refresh(dest)
        return dest

    @classmethod
    def get_canonical_summary(cls, db: Session, target_id: Optional[str] = None) -> Dict[str, Any]:
        raw_q = db.query(Finding)
        canon_q = db.query(CanonicalDefect).filter(CanonicalDefect.status == "ACTIVE")
        if target_id:
            raw_q = raw_q.filter(Finding.target_id == target_id)
            canon_q = canon_q.filter(CanonicalDefect.target_id == target_id)

        raw_count = raw_q.count()
        canonical_count = canon_q.count()
        duplicate_rows = max(0, raw_count - canonical_count) if canonical_count > 0 else 0
        dedup_pct = round((duplicate_rows / raw_count * 100.0) if raw_count > 0 else 0.0, 2)

        by_scope_rows = (
            canon_q.with_entities(CanonicalDefect.defect_scope, func.count(CanonicalDefect.id))
            .group_by(CanonicalDefect.defect_scope)
            .all()
        )
        by_scope = {row[0]: row[1] for row in by_scope_rows}

        return {
            "raw_observations_count": raw_count,
            "canonical_defects_count": canonical_count,
            "duplicate_observations_collapsed": duplicate_rows,
            "deduplication_ratio_pct": dedup_pct,
            "by_scope": by_scope,
        }

