"""Finding Deduplication and Similarity Clustering Service."""
import logging
from typing import List, Dict, Any, Optional
from difflib import SequenceMatcher
from sqlalchemy.orm import Session
from sqlalchemy import or_, and_

from app.models.finding import Finding, DuplicateRelationship
from app.models.enums import DuplicateRelationType, FindingStatus

logger = logging.getLogger(__name__)


class DuplicateService:
    """Detects, clusters, and manages duplicate and related findings."""

    @classmethod
    def compute_similarity(cls, f1: Finding, f2: Finding) -> float:
        """Computes composite similarity score between two findings."""
        if f1.id == f2.id:
            return 1.0

        # Category match weight (0.3)
        cat_score = 1.0 if (f1.category or "").upper() == (f2.category or "").upper() else 0.0

        # URL match weight (0.4)
        u1 = (f1.affected_url or "").strip().rstrip("/").lower()
        u2 = (f2.affected_url or "").strip().rstrip("/").lower()
        url_score = 1.0 if u1 == u2 else SequenceMatcher(None, u1, u2).ratio()

        # Title match weight (0.3)
        t1 = (f1.title or "").strip().lower()
        t2 = (f2.title or "").strip().lower()
        title_score = SequenceMatcher(None, t1, t2).ratio()

        composite = (cat_score * 0.3) + (url_score * 0.4) + (title_score * 0.3)
        return round(composite, 2)

    @classmethod
    def detect_duplicates(
        cls,
        db: Session,
        target_id: Optional[str] = None,
        similarity_threshold: float = 0.80,
    ) -> List[Dict[str, Any]]:
        """
        Scans findings and establishes DuplicateRelationship links
        for items meeting or exceeding the similarity threshold.
        """
        query = db.query(Finding)
        if target_id:
            query = query.filter(Finding.target_id == target_id)
        findings = query.all()

        created_links = []
        n = len(findings)

        for i in range(n):
            for j in range(i + 1, n):
                f1 = findings[i]
                f2 = findings[j]

                # Must share the same target to be duplicates
                if f1.target_id != f2.target_id:
                    continue

                score = cls.compute_similarity(f1, f2)
                if score >= similarity_threshold:
                    # Check if relationship already exists
                    existing = db.query(DuplicateRelationship).filter(
                        or_(
                            and_(
                                DuplicateRelationship.source_finding_id == f1.id,
                                DuplicateRelationship.duplicate_finding_id == f2.id,
                            ),
                            and_(
                                DuplicateRelationship.source_finding_id == f2.id,
                                DuplicateRelationship.duplicate_finding_id == f1.id,
                            ),
                        )
                    ).first()

                    if not existing:
                        # Determine canonical vs duplicate (earlier created is canonical)
                        source = f1 if f1.created_at <= f2.created_at else f2
                        duplicate = f2 if source == f1 else f1

                        rel_type = (
                            DuplicateRelationType.DUPLICATE_OF.value
                            if score >= 0.90
                            else DuplicateRelationType.RELATED_TO.value
                        )

                        link = DuplicateRelationship(
                            source_finding_id=source.id,
                            duplicate_finding_id=duplicate.id,
                            similarity_score=score,
                            relation_type=rel_type,
                            notes=f"Auto-detected similarity ({round(score * 100)}%): '{source.title}' and '{duplicate.title}'.",
                        )
                        db.add(link)
                        created_links.append({
                            "source_id": source.id,
                            "source_title": source.title,
                            "duplicate_id": duplicate.id,
                            "duplicate_title": duplicate.title,
                            "similarity_score": score,
                            "relation_type": rel_type,
                        })

        if created_links:
            db.commit()

        return created_links

    @classmethod
    def mark_duplicate(
        cls,
        db: Session,
        duplicate_id: str,
        canonical_id: str,
        notes: Optional[str] = None,
    ) -> DuplicateRelationship:
        """Manually links a duplicate finding to its canonical source and updates status."""
        canonical = db.query(Finding).filter(Finding.id == canonical_id).first()
        if not canonical:
            raise ValueError(f"Canonical finding {canonical_id} not found.")

        duplicate = db.query(Finding).filter(Finding.id == duplicate_id).first()
        if not duplicate:
            raise ValueError(f"Duplicate finding {duplicate_id} not found.")

        if canonical_id == duplicate_id:
            raise ValueError("A finding cannot be marked as a duplicate of itself.")

        # Check existing
        existing = db.query(DuplicateRelationship).filter(
            DuplicateRelationship.source_finding_id == canonical_id,
            DuplicateRelationship.duplicate_finding_id == duplicate_id,
        ).first()

        if existing:
            existing.notes = notes or existing.notes
            duplicate.status = FindingStatus.SUPPRESSED.value
            db.commit()
            return existing

        score = cls.compute_similarity(canonical, duplicate)
        rel = DuplicateRelationship(
            source_finding_id=canonical_id,
            duplicate_finding_id=duplicate_id,
            similarity_score=score,
            relation_type=DuplicateRelationType.DUPLICATE_OF.value,
            notes=notes or f"Manually verified duplicate of '{canonical.title}'.",
        )
        db.add(rel)

        # Update duplicate status
        duplicate.status = FindingStatus.SUPPRESSED.value
        db.commit()
        db.refresh(rel)
        return rel

    @classmethod
    def get_finding_duplicates(cls, db: Session, finding_id: str) -> List[Dict[str, Any]]:
        """Returns all duplicate and related relationships for a given finding."""
        relations = db.query(DuplicateRelationship).filter(
            or_(
                DuplicateRelationship.source_finding_id == finding_id,
                DuplicateRelationship.duplicate_finding_id == finding_id,
            )
        ).all()

        results = []
        for r in relations:
            is_source = r.source_finding_id == finding_id
            other_id = r.duplicate_finding_id if is_source else r.source_finding_id
            other = db.query(Finding).filter(Finding.id == other_id).first()

            results.append({
                "relationship_id": r.id,
                "role": "CANONICAL" if is_source else "DUPLICATE",
                "relation_type": r.relation_type,
                "similarity_score": r.similarity_score,
                "notes": r.notes,
                "linked_finding": {
                    "id": other.id if other else other_id,
                    "title": other.title if other else "Unknown",
                    "severity": other.severity if other else "UNKNOWN",
                    "status": other.status if other else "UNKNOWN",
                    "affected_url": other.affected_url if other else "",
                },
            })
        return results
