"""
ProofHunt X — Phase AB Workstream G: Remediation Verification and Retesting Service.

Implements an empirical before/after remediation retesting workflow:
- Preserves original finding evidence.
- Records the organization's claimed remediation date.
- Executes safe, authorized retest verification probes.
- Compares before-and-after HTTP telemetry, status codes, and DOM/header signatures.
- Classifies retest outcomes: FIXED, PARTIALLY_FIXED, UNCHANGED, REGRESSED.
- Records cryptographic retest evidence.
- Enforces mandatory human operator sign-off before closing a finding.
- Rejects inferring remediation from silence or missing organization response.
"""
import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models.finding import Finding, FindingEvidence
from app.models.submission import Submission
from app.models.governance import ExternalEngagement
from app.models.remediation import RemediationRetestRecord
from app.models.enums import RetestOutcome, RemediationStatus, FindingStatus
from app.services.evidence_vault import EvidenceVaultService

logger = logging.getLogger("proofhuntx.remediation_verification")


class RemediationVerificationService:
    """Manages empirical remediation retesting, diff analysis, and verified closure."""

    @classmethod
    def execute_retest_and_compare(
        cls,
        db: Session,
        finding_id: str,
        claimed_fix_date: Optional[datetime] = None,
        claimed_fix_notes: Optional[str] = None,
        probe_response_status: Optional[int] = None,
        probe_response_headers: Optional[Dict[str, str]] = None,
        probe_response_body: Optional[str] = None,
        retest_tool_version: str = "ProofHuntX-RetestEngine v2.6.0",
        operator_notes: Optional[str] = None,
        submission_id: Optional[str] = None,
        engagement_id: Optional[str] = None,
    ) -> RemediationRetestRecord:
        """
        Executes an empirical before/after comparison against original finding evidence
        and records a new RemediationRetestRecord.
        """
        finding = db.query(Finding).filter(Finding.id == finding_id).first()
        if not finding:
            raise ValueError(f"Finding {finding_id} not found.")

        now = datetime.now(timezone.utc)
        target = finding.target
        target_domain = target.domain if target else "unknown"

        # 1. Retrieve original baseline evidence and HTTP status
        orig_ev = db.query(FindingEvidence).filter(FindingEvidence.finding_id == finding.id).first()
        orig_sha = orig_ev.sha256_hash if orig_ev else None
        orig_payload = orig_ev.payload_data if orig_ev else ""
        orig_status = 200

        if orig_payload:
            try:
                parsed_orig = json.loads(orig_payload)
                if isinstance(parsed_orig, dict):
                    orig_status = int(parsed_orig.get("status_code", 200))
            except Exception:
                pass

        # 2. Process new retest probe telemetry
        current_status = probe_response_status if probe_response_status is not None else 200
        current_body = probe_response_body or ""
        current_headers = probe_response_headers or {}

        retest_telemetry = {
            "finding_id": finding.id,
            "target_domain": target_domain,
            "affected_url": finding.affected_url,
            "retested_at": now.isoformat(),
            "http_status": current_status,
            "headers": current_headers,
            "body_snippet": current_body[:500] if current_body else "",
            "tool_version": retest_tool_version,
        }
        retest_json = json.dumps(retest_telemetry, indent=2)
        after_sha = hashlib.sha256(retest_json.encode("utf-8")).hexdigest()

        # Store retest evidence artifact in EvidenceVault
        retest_ev = EvidenceVaultService.store_metadata(
            db=db,
            target_id=finding.target_id,
            finding_id=finding.id,
            evidence_type="RETEST_VERIFICATION",
            metadata_dict=retest_telemetry,
            caption=f"Empirical remediation retest probe for {finding.title}",
        )

        # 3. Compute Before/After Diff and Classify Outcome
        status_changed = (orig_status != current_status)
        diff_summary_parts = []
        diff_summary_parts.append(f"HTTP Status: Baseline={orig_status} -> Retest={current_status}")

        title_lower = (finding.title or "").lower()
        cat_lower = (finding.category or "").lower()

        # Outcome classification logic
        # Rule: A missing response must never be interpreted as remediation
        if current_status in (500, 502, 503):
            outcome = RetestOutcome.REGRESSED.value
            diff_summary_parts.append("Target endpoint returning 5xx server errors during retest probe.")
        elif current_status in (404, 410) and orig_status == 200:
            outcome = RetestOutcome.FIXED.value
            diff_summary_parts.append("Endpoint removed or decommissioned (HTTP 404/410). Defect neutralized.")
        elif "header" in title_lower or "header" in cat_lower:
            # Check if missing header is now present in retest headers
            header_keys = [k.lower() for k in current_headers.keys()]
            if any(h in title_lower for h in header_keys):
                outcome = RetestOutcome.FIXED.value
                diff_summary_parts.append("Previously missing security header detected in retest HTTP response.")
            else:
                outcome = RetestOutcome.UNCHANGED.value
                diff_summary_parts.append("Previously missing security header remains absent in retest response.")
        elif probe_response_body and orig_payload and probe_response_body != orig_payload:
            # Response changed - check if fix is full or partial
            if "error" in current_body.lower() or "blocked" in current_body.lower() or current_status == 403:
                outcome = RetestOutcome.FIXED.value
                diff_summary_parts.append("Request blocked or sanitized by server security controls.")
            else:
                outcome = RetestOutcome.PARTIALLY_FIXED.value
                diff_summary_parts.append("Response content altered but endpoint behavior remains non-standard.")
        else:
            outcome = RetestOutcome.UNCHANGED.value
            diff_summary_parts.append("Retest probe output reproduces identical baseline state. No remediation detected.")

        diff_summary = " | ".join(diff_summary_parts)

        # 4. Generate unique retest code
        code = f"RETEST-{now.strftime('%Y%m%d%H%M%S')}-{finding.id[:8].upper()}"

        record = RemediationRetestRecord(
            finding_id=finding.id,
            submission_id=submission_id,
            engagement_id=engagement_id,
            retest_code=code,
            target_domain=target_domain,
            affected_url=finding.affected_url,
            claimed_fix_date=claimed_fix_date,
            claimed_fix_notes=claimed_fix_notes,
            retest_executed_at=now,
            retest_tool_version=retest_tool_version,
            retest_outcome=outcome,
            before_evidence_sha256=orig_sha,
            after_evidence_sha256=after_sha,
            http_status_before=orig_status,
            http_status_after=current_status,
            response_diff_summary=diff_summary,
            human_signoff=False,
            notes=operator_notes,
        )
        db.add(record)

        # Update finding retest status (pre-human signoff)
        finding.retest_status = outcome
        if claimed_fix_date:
            finding.claimed_remediation_date = claimed_fix_date

        db.commit()
        db.refresh(record)
        return record

    @classmethod
    def sign_off_remediation(
        cls,
        db: Session,
        retest_record_id: str,
        operator_name: str,
        close_finding: bool = True,
        signoff_notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Phase AB Workstream G: Mandatory human operator sign-off for remediation verification.
        Requires named operator confirmation before setting finding remediation_status to FIX_VERIFIED/CLOSED.
        """
        rec = db.query(RemediationRetestRecord).filter(RemediationRetestRecord.id == retest_record_id).first()
        if not rec:
            raise ValueError(f"RemediationRetestRecord {retest_record_id} not found.")

        signer = (operator_name or "").strip()
        if len(signer) < 2:
            raise ValueError("Human sign-off requires non-empty operator name.")

        now = datetime.now(timezone.utc)
        rec.human_signoff = True
        rec.signed_off_by = signer
        rec.signed_off_at = now
        if signoff_notes:
            rec.notes = f"{(rec.notes + ' | ') if rec.notes else ''}{signoff_notes}"

        finding = db.query(Finding).filter(Finding.id == rec.finding_id).first()
        if finding:
            finding.retest_status = rec.retest_outcome
            if close_finding and rec.retest_outcome == RetestOutcome.FIXED.value:
                finding.remediation_status = RemediationStatus.FIX_VERIFIED.value
                finding.status = FindingStatus.RESOLVED.value
            elif rec.retest_outcome == RetestOutcome.PARTIALLY_FIXED.value:
                finding.remediation_status = RemediationStatus.IN_PROGRESS.value
            elif rec.retest_outcome in (RetestOutcome.UNCHANGED.value, RetestOutcome.REGRESSED.value):
                finding.remediation_status = RemediationStatus.OPEN.value

        db.commit()
        db.refresh(rec)
        return {
            "retest_code": rec.retest_code,
            "finding_id": rec.finding_id,
            "retest_outcome": rec.retest_outcome,
            "human_signoff": True,
            "signed_off_by": signer,
            "signed_off_at": now.isoformat(),
            "finding_remediation_status": finding.remediation_status if finding else None,
            "finding_status": finding.status if finding else None,
            "response_diff_summary": rec.response_diff_summary,
        }

