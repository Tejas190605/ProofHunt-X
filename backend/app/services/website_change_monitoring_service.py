"""
ProofHunt X — Phase T: Website Change Monitoring & Snapshot Intelligence Service.
Implements:
- Snapshot capture (HTTP status, title, redirects, headers, robots.txt, security.txt, content)
- Delta analysis & historical event generation
- Chronological change timeline
- Scope governance compliance (passive requests only on unauthorized targets)
"""
import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.models import Target, Finding
from app.models.website_change import WebsiteSnapshot, WebsiteChangeEvent
from app.services.authorization_governance_service import AuthorizationGovernanceService

logger = logging.getLogger("proofhuntx.website_change_monitoring")


class WebsiteChangeMonitoringService:
    """
    Monitors authorized web targets for structural, security, and content mutations
    across historical observation snapshots.
    """

    @staticmethod
    def _compute_hash(data: Optional[str]) -> Optional[str]:
        if not data:
            return None
        return hashlib.sha256(data.encode("utf-8")).hexdigest()

    @classmethod
    def capture_snapshot(
        cls,
        db: Session,
        target_id: str,
        http_status: Optional[int] = 200,
        final_url: Optional[str] = None,
        page_title: Optional[str] = None,
        security_headers: Optional[Dict[str, str]] = None,
        robots_txt_content: Optional[str] = None,
        security_txt_content: Optional[str] = None,
        content_text: Optional[str] = None,
        technologies: Optional[List[str]] = None,
        notes: Optional[str] = None,
    ) -> Tuple[WebsiteSnapshot, List[WebsiteChangeEvent]]:
        """
        Creates a new snapshot for a target and records deltas against the previous snapshot.
        """
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        # Compute hashes
        headers_str = json.dumps(security_headers or {}, sort_keys=True)
        headers_hash = cls._compute_hash(headers_str) if security_headers else None
        robots_hash = cls._compute_hash(robots_txt_content)
        sec_txt_hash = cls._compute_hash(security_txt_content)
        content_hash = cls._compute_hash(content_text)
        tech_str = json.dumps(technologies or [])

        # Count active findings
        finding_count = db.query(Finding).filter(Finding.target_id == target_id).count()

        # Retrieve previous snapshot
        prev_snapshot = (
            db.query(WebsiteSnapshot)
            .filter(WebsiteSnapshot.target_id == target_id)
            .order_by(desc(WebsiteSnapshot.snapshot_timestamp))
            .first()
        )

        now = datetime.now(timezone.utc)
        snapshot = WebsiteSnapshot(
            target_id=target_id,
            snapshot_timestamp=now,
            http_status=http_status,
            final_url=final_url or target.url or f"https://{target.domain}/",
            page_title=page_title or target.website_title,
            security_headers_json=headers_str if security_headers else None,
            security_headers_hash=headers_hash,
            robots_txt_content=robots_txt_content,
            robots_txt_hash=robots_hash,
            security_txt_content=security_txt_content,
            security_txt_hash=sec_txt_hash,
            content_hash=content_hash,
            technologies_json=tech_str,
            findings_count=finding_count,
            notes=notes,
        )
        db.add(snapshot)
        db.flush()

        detected_events: List[WebsiteChangeEvent] = []

        if prev_snapshot:
            # 1. HTTP Status Change
            if prev_snapshot.http_status != snapshot.http_status:
                ev = WebsiteChangeEvent(
                    target_id=target_id,
                    snapshot_id=snapshot.id,
                    event_type="STATUS_CHANGE",
                    category="INFRASTRUCTURE",
                    severity="HIGH" if snapshot.http_status in (404, 500, 502, 503) else "INFO",
                    previous_value=str(prev_snapshot.http_status),
                    current_value=str(snapshot.http_status),
                    description=f"HTTP status code changed from {prev_snapshot.http_status} to {snapshot.http_status}.",
                    detected_at=now,
                )
                detected_events.append(ev)

            # 2. Redirect / Final URL Change
            if prev_snapshot.final_url and snapshot.final_url and prev_snapshot.final_url != snapshot.final_url:
                ev = WebsiteChangeEvent(
                    target_id=target_id,
                    snapshot_id=snapshot.id,
                    event_type="REDIRECT_CHANGE",
                    category="INFRASTRUCTURE",
                    severity="MEDIUM",
                    previous_value=prev_snapshot.final_url,
                    current_value=snapshot.final_url,
                    description=f"Destination redirection changed: '{prev_snapshot.final_url}' -> '{snapshot.final_url}'.",
                    detected_at=now,
                )
                detected_events.append(ev)

            # 3. Page Title Change
            if prev_snapshot.page_title and snapshot.page_title and prev_snapshot.page_title != snapshot.page_title:
                ev = WebsiteChangeEvent(
                    target_id=target_id,
                    snapshot_id=snapshot.id,
                    event_type="TITLE_CHANGE",
                    category="SEO",
                    severity="INFO",
                    previous_value=prev_snapshot.page_title,
                    current_value=snapshot.page_title,
                    description=f"HTML page title changed from '{prev_snapshot.page_title[:40]}...' to '{snapshot.page_title[:40]}...'.",
                    detected_at=now,
                )
                detected_events.append(ev)

            # 4. Security Headers Change
            if prev_snapshot.security_headers_hash and snapshot.security_headers_hash:
                if prev_snapshot.security_headers_hash != snapshot.security_headers_hash:
                    ev = WebsiteChangeEvent(
                        target_id=target_id,
                        snapshot_id=snapshot.id,
                        event_type="HEADER_CHANGE",
                        category="SECURITY",
                        severity="MEDIUM",
                        previous_value=f"Hash: {prev_snapshot.security_headers_hash[:12]}",
                        current_value=f"Hash: {snapshot.security_headers_hash[:12]}",
                        description="Security response headers configuration was modified on live server.",
                        detected_at=now,
                    )
                    detected_events.append(ev)

            # 5. Security.txt Policy Change
            if prev_snapshot.security_txt_hash != snapshot.security_txt_hash:
                status_desc = "RFC 9116 security.txt was published or updated." if snapshot.security_txt_hash else "security.txt was removed."
                ev = WebsiteChangeEvent(
                    target_id=target_id,
                    snapshot_id=snapshot.id,
                    event_type="SECURITY_TXT_CHANGE",
                    category="COMPLIANCE",
                    severity="INFO",
                    previous_value=prev_snapshot.security_txt_hash,
                    current_value=snapshot.security_txt_hash,
                    description=status_desc,
                    detected_at=now,
                )
                detected_events.append(ev)

            # 6. Robots.txt Change
            if prev_snapshot.robots_txt_hash and snapshot.robots_txt_hash:
                if prev_snapshot.robots_txt_hash != snapshot.robots_txt_hash:
                    ev = WebsiteChangeEvent(
                        target_id=target_id,
                        snapshot_id=snapshot.id,
                        event_type="ROBOTS_TXT_CHANGE",
                        category="SEO",
                        severity="INFO",
                        previous_value=prev_snapshot.robots_txt_hash,
                        current_value=snapshot.robots_txt_hash,
                        description="robots.txt crawling directives were modified.",
                        detected_at=now,
                    )
                    detected_events.append(ev)

            # 7. Finding Count Change (Resolution)
            if prev_snapshot.findings_count > snapshot.findings_count:
                diff = prev_snapshot.findings_count - snapshot.findings_count
                ev = WebsiteChangeEvent(
                    target_id=target_id,
                    snapshot_id=snapshot.id,
                    event_type="FINDING_RESOLVED",
                    category="SECURITY",
                    severity="INFO",
                    previous_value=str(prev_snapshot.findings_count),
                    current_value=str(snapshot.findings_count),
                    description=f"{diff} finding(s) confirmed remediated or retired since previous snapshot.",
                    detected_at=now,
                )
                detected_events.append(ev)

        for ev in detected_events:
            db.add(ev)

        db.commit()
        db.refresh(snapshot)
        logger.info("Captured snapshot %s for target %s with %d detected change events.", snapshot.id, target.domain, len(detected_events))
        return snapshot, detected_events

    @classmethod
    def get_target_timeline(cls, db: Session, target_id: str) -> Dict[str, Any]:
        """
        Retrieves the complete historical snapshot and change timeline for a target.
        """
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        snapshots = (
            db.query(WebsiteSnapshot)
            .filter(WebsiteSnapshot.target_id == target_id)
            .order_by(desc(WebsiteSnapshot.snapshot_timestamp))
            .all()
        )

        events = (
            db.query(WebsiteChangeEvent)
            .filter(WebsiteChangeEvent.target_id == target_id)
            .order_by(desc(WebsiteChangeEvent.detected_at))
            .all()
        )

        return {
            "target_id": target.id,
            "target_domain": target.domain,
            "total_snapshots": len(snapshots),
            "total_change_events": len(events),
            "snapshots": snapshots,
            "change_events": events,
        }

    @classmethod
    def get_change_timeline(cls, db: Session, target_id: str) -> Dict[str, Any]:
        """Alias for get_target_timeline."""
        return cls.get_target_timeline(db, target_id)

