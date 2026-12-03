"""
ProofHunt X — Phase Y Workstream I: Researcher Portfolio & Privacy-Safe Activity Export Service.
All statistics derive strictly from verified SQLite database records; zero fabricated numbers.
Supports `full`, `pseudonymous`, and `anonymous` privacy redaction modes.
"""
import csv
import hashlib
import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, List
from sqlalchemy.orm import Session

from app.models import (
    Target,
    Finding,
    CanonicalDefect,
    Report,
    Submission,
    RewardRecognition,
    ProgramAuthorizationDossier,
    ExternalEngagement,
)
from app.services.authorization_governance_service import AuthorizationGovernanceService
from app.services.submission_service import SubmissionService


class ResearcherPortfolioService:
    """Generates authentic researcher portfolio metrics and privacy-filtered exports."""

    PRIVACY_MODES = ("full", "pseudonymous", "anonymous")

    @staticmethod
    def _anonymize_domain(domain: str) -> str:
        digest = hashlib.sha256(domain.encode("utf-8")).hexdigest()[:8].upper()
        return f"Program-{digest}"

    @classmethod
    def build_portfolio(cls, db: Session, privacy_mode: str = "full") -> Dict[str, Any]:
        mode = (privacy_mode or "full").lower()
        if mode not in cls.PRIVACY_MODES:
            mode = "full"

        targets = db.query(Target).all()
        target_map = {t.id: t for t in targets}
        ext_targets = [t for t in targets if not AuthorizationGovernanceService.is_local_lab_domain(t.domain)]
        lab_targets = [t for t in targets if AuthorizationGovernanceService.is_local_lab_domain(t.domain)]
        ext_target_ids = {t.id for t in ext_targets}

        findings = db.query(Finding).all()
        ext_findings = [f for f in findings if f.target_id in ext_target_ids]
        lab_findings = [f for f in findings if f.target_id not in ext_target_ids]

        canonical_count = db.query(CanonicalDefect).count()
        reports = db.query(Report).all()
        submissions = db.query(Submission).order_by(Submission.created_at.desc()).all()
        sub_metrics = SubmissionService.calculate_metrics(db)

        dossiers_count = (
            db.query(ProgramAuthorizationDossier)
            .filter(ProgramAuthorizationDossier.is_controlled_lab == False)  # noqa: E712
            .count()
        )
        external_pilots_count = (
            db.query(ExternalEngagement)
            .filter(ExternalEngagement.is_controlled_lab == False)  # noqa: E712
            .count()
        )

        verified_findings = [
            f for f in ext_findings
            if (f.verification_status or "").upper() == "VERIFIED" or (f.verification_stage or "").upper() == "HUMAN_VERIFIED"
        ]
        remediated_findings = [
            f for f in ext_findings
            if (f.remediation_status or "").upper() in ("FIX_VERIFIED", "VERIFIED_FIXED", "CLOSED")
        ]
        security_findings = [f for f in ext_findings if (f.assessment_domain or "").upper() == "SECURITY_RESEARCH"]
        quality_findings = [f for f in ext_findings if (f.assessment_domain or "").upper() != "SECURITY_RESEARCH"]

        activity_records: List[Dict[str, Any]] = []
        for s in submissions:
            tgt = target_map.get(s.target_id)
            raw_domain = tgt.domain if tgt else "unknown"
            display_target = (
                cls._anonymize_domain(raw_domain)
                if mode == "anonymous"
                else (raw_domain if mode == "full" else f"{raw_domain} (Redacted Correspondence)")
            )
            activity_records.append({
                "submission_id": s.id[:8] if mode != "full" else s.id,
                "target": display_target,
                "proposal_type": s.proposal_type,
                "status": s.status,
                "delivery_channel": s.delivery_channel or s.submission_method,
                "submitted_at": s.submitted_at.isoformat() if s.submitted_at else None,
                "is_acknowledged": s.is_acknowledged,
                "is_resolved": s.is_resolved,
                # Strip confidential destination emails/notes in pseudonymous/anonymous modes
                "destination": s.destination if mode == "full" else "[REDACTED_PRIVATE_CONTACT]",
                "reference_code": s.reference_code if mode == "full" else (s.reference_code[:4] + "***" if s.reference_code else None),
            })

        # Collect public recognition credits safely
        all_rewards = db.query(RewardRecognition).all()
        recognitions = [
            {
                "reward_type": r.reward_type,
                "reward_stage": getattr(r, "reward_stage", "EXPECTED"),
                "currency": r.currency,
                "monetary_amount": r.monetary_amount if mode == "full" else None,
                "hall_of_fame_url": r.hall_of_fame_url,
                "public_credit_url": getattr(r, "public_credit_url", None),
                "recognition_details": r.recognition_details,
            }
            for r in all_rewards
            if r.hall_of_fame_url or getattr(r, "public_credit_url", None) or r.recognition_details or r.monetary_amount > 0
        ]

        return {
            "privacy_mode": mode,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "totals": {
                "targets_assessed": len(ext_targets),
                "programs_researched_count": dossiers_count,
                "external_pilot_engagements_count": external_pilots_count,
                "raw_findings_count": len(ext_findings),
                "canonical_defects_count": canonical_count,
                "human_verified_findings_count": len(verified_findings),
                "remediated_findings_count": len(remediated_findings),
                "security_findings_count": len(security_findings),
                "website_quality_findings_count": len(quality_findings),
                "reports_generated_count": len(reports),
                "submissions_tracked_count": len(submissions),
                "submitted_disclosures_count": sub_metrics.total_submitted,
                "acknowledged_disclosures_count": sub_metrics.acknowledged_reports,
                "accepted_disclosures_count": sub_metrics.accepted_reports,
                "confirmed_inr_total": sub_metrics.confirmed_inr_total,
                "received_inr_total": sub_metrics.received_inr_total,
                "confirmed_usd_total": sub_metrics.confirmed_usd_total,
                "received_usd_total": sub_metrics.received_usd_total,
                "recognition_count": sub_metrics.recognition_received,
            },
            "controlled_lab_achievements": {
                "separated_from_external_metrics": True,
                "lab_targets_count": len(lab_targets),
                "lab_findings_count": len(lab_findings),
                "note": "Controlled laboratory fixtures are strictly isolated from external organizational engagement claims.",
            },
            "activity_records": activity_records,
            "recognitions": recognitions,
        }

    @classmethod
    def export_portfolio(cls, db: Session, export_format: str = "json", privacy_mode: str = "full") -> str:
        data = cls.build_portfolio(db, privacy_mode=privacy_mode)
        fmt = (export_format or "json").lower()
        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.DictWriter(
                buf,
                fieldnames=["submission_id", "target", "proposal_type", "status", "delivery_channel", "submitted_at", "is_acknowledged", "is_resolved"],
            )
            writer.writeheader()
            for r in data["activity_records"]:
                writer.writerow({k: r.get(k) for k in writer.fieldnames})
            return buf.getvalue()
        if fmt == "md":
            t = data["totals"]
            lines = [
                f"# ProofHunt X — Verified Researcher Portfolio ({data['privacy_mode'].upper()})",
                f"Generated: {data['generated_at']}",
                "",
                "## Verified Platform Metrics",
                f"- Targets Assessed: **{t['targets_assessed']}**",
                f"- Canonical Defects / Raw Findings: **{t['canonical_defects_count']} / {t['raw_findings_count']}**",
                f"- Human-Verified Findings: **{t['human_verified_findings_count']}**",
                f"- Reports Generated: **{t['reports_generated_count']}**",
                f"- Disclosures Submitted / Acknowledged / Accepted: **{t['submitted_disclosures_count']} / {t['acknowledged_disclosures_count']} / {t['accepted_disclosures_count']}**",
                f"- Confirmed / Received Rewards (INR): **INR {t['confirmed_inr_total']:.2f} / INR {t['received_inr_total']:.2f}**",
                f"- Confirmed / Received Rewards (USD): **USD {t['confirmed_usd_total']:.2f} / USD {t['received_usd_total']:.2f}**",
                f"- Recognition Items: **{t['recognition_count']}**",
                "",
                "## Disclosure Activity Log",
            ]
            for r in data["activity_records"]:
                lines.append(f"- `{r['submission_id']}` | {r['target']} | {r['proposal_type']} | **{r['status']}**")
            return "\n".join(lines)
        return json.dumps(data, indent=2)

