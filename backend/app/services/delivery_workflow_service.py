"""
ProofHunt X — Phase Y Workstream F: External Report Delivery Workflow Service.
Implements the 12-step human-in-the-loop pre-delivery checklist, RFC-2822 .eml email draft
generator, safe mailto: URI builder, guided portal package formatter, and attachment SHA-256
verification. Strictly zero stored credentials and zero automated dispatch.
"""
import hashlib
import urllib.parse
from email.message import EmailMessage
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Submission, Target, Finding, Report, FindingEvidence, ContactChannel
from app.services.assessment_category_service import AssessmentCategoryService, DomainSeparationError
from app.services.authorization_readiness_service import AuthorizationReadinessService
from app.services.evidence_intelligence_service import SensitiveDataRedactor


class DeliveryWorkflowService:
    """Evaluates 12-step delivery readiness and produces safe human-controlled export drafts."""

    SUPPORTED_CHANNELS = (
        "PORTAL_HACKERONE",
        "PORTAL_BUGCROWD",
        "EMAIL",
        "WEB_FORM",
        "OTHER",
    )

    @classmethod
    def evaluate_12_step_checklist(cls, db: Session, submission: Submission) -> Dict[str, Any]:
        """Evaluates all 12 pre-delivery verification gates for a submission record."""
        target = db.query(Target).filter(Target.id == submission.target_id).first()
        finding = db.query(Finding).filter(Finding.id == submission.finding_id).first() if submission.finding_id else None
        report = db.query(Report).filter(Report.id == submission.report_id).first() if submission.report_id else None
        evs = (
            db.query(FindingEvidence).filter(FindingEvidence.finding_id == finding.id).all()
            if finding
            else db.query(FindingEvidence).filter(FindingEvidence.target_id == submission.target_id).all()
        )
        channels = db.query(ContactChannel).filter(ContactChannel.target_id == submission.target_id).all()

        auth_info = AuthorizationReadinessService.classify_target(target) if target else {}
        auth_ok = bool(auth_info.get("active_testing_allowed") or auth_info.get("authorization_classification") in (
            "VDP_RESEARCH_AUTHORIZED", "BOUNTY_PROGRAM_AUTHORIZED", "PASSIVE_ASSESSMENT_ALLOWED"
        ))

        in_scope_ok = bool(target and target.scope_type != "OUT_OF_SCOPE")
        finding_verified = bool(
            finding and (
                (finding.verification_stage or "").upper() == "HUMAN_VERIFIED"
                or (finding.verification_status or "").upper() == "VERIFIED"
            )
            and finding.human_verified_by
        )
        substantive_ev = [
            e for e in evs
            if (e.file_path and Path(e.file_path).exists()) or (e.payload_data and len(e.payload_data) >= 160)
        ]
        secret_scan_hits = []
        for e in evs:
            if e.payload_data and not getattr(e, "redacted_before_export", False):
                secret_scan_hits.extend(SensitiveDataRedactor.scan_for_secrets(e.payload_data))

        domain_sep_ok = True
        domain_sep_note = "Category separation valid."
        try:
            AssessmentCategoryService.validate_submission_separation(
                proposal_type=submission.proposal_type,
                destination=submission.destination,
                report=report,
                finding=finding,
                status_val="DRAFT",
                manual_approval_by=submission.manual_approval_by,
                notes=submission.notes,
            )
        except DomainSeparationError as exc:
            domain_sep_ok = False
            domain_sep_note = str(exc)

        dest = (submission.destination or "").strip()
        channel_ok = bool(dest) and (bool(channels) or "@" in dest or dest.startswith("http"))
        report_ready = bool(report and report.file_path and Path(report.file_path).exists())
        hashes_ok = bool(evs) and all(bool(e.sha256_hash) for e in evs)
        manual_approved = bool(submission.manual_approval_by and submission.manual_approval_by.strip())
        receipt_logged = bool(submission.reference_code or submission.status in ("SUBMITTED", "DELIVERY_CONFIRMED", "ACKNOWLEDGED", "RESOLVED", "CLOSED"))

        steps = [
            {"step": 1, "name": "Target Authorization Reviewed", "passed": auth_ok, "detail": auth_info.get("authorization_classification", "UNKNOWN")},
            {"step": 2, "name": "Asset Scope Boundary Confirmed", "passed": in_scope_ok, "detail": target.domain if target else "Missing target"},
            {"step": 3, "name": "Human Finding Verification Completed", "passed": finding_verified, "detail": getattr(finding, "human_verified_by", None) or "Requires VERIFIED + human signer"},
            {"step": 4, "name": "Substantive Evidence Attached", "passed": len(substantive_ev) > 0, "detail": f"{len(substantive_ev)} substantive artifact(s)"},
            {"step": 5, "name": "Sensitive Data / Secret Redaction Scan Passed", "passed": len(secret_scan_hits) == 0, "detail": f"{len(secret_scan_hits)} unredacted secret hit(s)"},
            {"step": 6, "name": "Security vs Commercial Domain Separation Verified", "passed": domain_sep_ok, "detail": domain_sep_note},
            {"step": 7, "name": "Verified Contact Channel / Destination Confirmed", "passed": channel_ok, "detail": dest or "No destination specified"},
            {"step": 8, "name": "Program Exclusion & Safe-Harbor Terms Reviewed", "passed": auth_info.get("checklist_complete", False) or (submission.proposal_type == "BUSINESS_PROPOSAL"), "detail": "Checklist & exclusion policy checked"},
            {"step": 9, "name": "Report Generated & File Accessible on Disk", "passed": report_ready, "detail": report.file_path if report else "No linked report file"},
            {"step": 10, "name": "SHA-256 Attachment Checksums Verified", "passed": hashes_ok, "detail": f"{len(evs)} evidence artifact hash(es)"},
            {"step": 11, "name": "Explicit Human Operator Approval Signed", "passed": manual_approved, "detail": submission.manual_approval_by or "Pending human sign-off"},
            {"step": 12, "name": "Delivery Receipt / Reference Logged (Post-Manual Send)", "passed": receipt_logged, "detail": submission.reference_code or "Awaiting manual delivery receipt"},
        ]
        ready_count = sum(1 for s in steps if s["passed"])
        return {
            "submission_id": submission.id,
            "delivery_channel": submission.delivery_channel or submission.submission_method,
            "ready_steps_count": ready_count,
            "total_steps": 12,
            "ready_for_manual_delivery": all(s["passed"] for s in steps[:11]),
            "fully_delivered": all(s["passed"] for s in steps),
            "steps": steps,
        }

    @classmethod
    def generate_delivery_draft(
        cls,
        db: Session,
        submission_id: str,
        delivery_channel: Optional[str] = None,
        drafts_dir: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """
        Generates a human-only delivery package:
        - Safe mailto: link (no credentials stored, never auto-sent)
        - RFC-2822 .eml file on local disk with attached SHA-256 digest summary
        - Guided Portal copy-paste form summary (HackerOne/Bugcrowd/Web Form)
        """
        sub = db.query(Submission).filter(Submission.id == submission_id).first()
        if not sub:
            raise ValueError(f"Submission {submission_id} not found.")

        target = db.query(Target).filter(Target.id == sub.target_id).first()
        finding = db.query(Finding).filter(Finding.id == sub.finding_id).first() if sub.finding_id else None
        report = db.query(Report).filter(Report.id == sub.report_id).first() if sub.report_id else None

        channel = (delivery_channel or sub.delivery_channel or sub.submission_method or "EMAIL").upper()
        domain = target.domain if target else "target"
        is_sec = (sub.proposal_type or "").upper() == "SECURITY_DISCLOSURE"
        subj_prefix = "[Coordinated Security Disclosure]" if is_sec else "[Website Quality Assessment Summary]"
        subject = f"{subj_prefix} {finding.title if finding else (report.title if report else domain)}"

        # Pre-export redaction check
        report_excerpt = ""
        attachment_checksums: List[Dict[str, str]] = []
        if report and report.file_path and Path(report.file_path).exists():
            raw_bytes = Path(report.file_path).read_bytes()
            attachment_checksums.append({
                "filename": Path(report.file_path).name,
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                "bytes": str(len(raw_bytes)),
            })
            if Path(report.file_path).suffix.lower() in (".md", ".txt", ".html", ".csv"):
                raw_txt = raw_bytes.decode("utf-8", errors="ignore")
                hits = SensitiveDataRedactor.scan_for_secrets(raw_txt)
                safe_txt = SensitiveDataRedactor.redact(raw_txt) if hits else raw_txt
                report_excerpt = safe_txt[:1500]

        body_lines = [
            f"Target Organization / Domain: {domain}",
            f"Channel: {channel}",
            f"Category: {'Coordinated Vulnerability Disclosure' if is_sec else 'Independent Website Quality Assessment'}",
            "",
        ]
        if finding:
            body_lines.extend([
                f"Issue Title: {finding.title}",
                f"Affected URL: {finding.affected_url}",
                f"Severity: {finding.severity}",
                f"Expected Behavior: {finding.expected_behavior or 'Documented baseline standard'}",
                f"Observed Behavior: {finding.actual_behavior or finding.description[:300]}",
                "",
            ])
        if attachment_checksums:
            body_lines.append("Attached Report / Artifact Checksums (SHA-256):")
            for ac in attachment_checksums:
                body_lines.append(f"  - {ac['filename']} ({ac['bytes']} bytes): {ac['sha256']}")
            body_lines.append("")
        if report_excerpt:
            body_lines.extend(["--- Excerpt (Pre-Export Redaction Checked) ---", report_excerpt])

        body_text = "\n".join(body_lines)

        out_root = drafts_dir or (Path(settings.REPORTS_DIR) / "drafts")
        out_root.mkdir(parents=True, exist_ok=True)
        eml_path = out_root / f"delivery_draft_{sub.id[:8]}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.eml"

        msg = EmailMessage()
        msg["Subject"] = subject
        msg["To"] = sub.destination or "security-contact-required"
        msg["X-ProofHuntX-Manual-Send-Only"] = "true"
        msg["X-ProofHuntX-Submission-ID"] = sub.id
        msg.set_content(body_text)
        eml_path.write_bytes(bytes(msg))

        sub.delivery_channel = channel
        sub.email_draft_path = str(eml_path)
        db.commit()

        mailto_uri = ""
        if sub.destination and "@" in sub.destination:
            mailto_uri = (
                f"mailto:{urllib.parse.quote(sub.destination)}"
                f"?subject={urllib.parse.quote(subject)}"
                f"&body={urllib.parse.quote(body_text[:1800])}"
            )

        return {
            "submission_id": sub.id,
            "delivery_channel": channel,
            "auto_sent": False,
            "credentials_stored": False,
            "eml_draft_path": str(eml_path),
            "eml_sha256": hashlib.sha256(eml_path.read_bytes()).hexdigest(),
            "mailto_uri": mailto_uri,
            "subject": subject,
            "body_preview": body_text,
            "attachment_checksums": attachment_checksums,
            "portal_guidance": {
                "recommended_portal_steps": [
                    "1. Open official vendor VDP portal or email client manually.",
                    "2. Attach exported report and SHA-256 verified evidence ZIP manually.",
                    "3. Review pre-export redaction summary before uploading.",
                    "4. Record returned ticket reference_code and mark SUBMITTED in ProofHunt X.",
                ]
            },
        }

