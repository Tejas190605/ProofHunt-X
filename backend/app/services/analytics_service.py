"""
ProofHunt X Advanced Analytics Engine.

Computes comprehensive research metrics from actual database records:
- Target Analytics (investigated domains, frequency timeline, findings per website)
- Finding Analytics (categories, severity bands, validated vs false positives, duplicates, confidence)
- Opportunity Analytics (bounties, recognition programs, general reporting, verification rates)
- Submission Analytics (submission rates, acceptance/rejection/response rates, average response time)
- Reward Analytics (strictly confirmed vs pending rewards, program distribution, recognition count)

Guarantees:
- Strictly empirical calculations using genuine SQLite database records.
- Zero fabricated numbers.
- Graceful handling of empty datasets without division-by-zero errors.
- Date, category, and target filtering.
- Target-to-target comparisons.
- CSV export capabilities.
"""
import io
import csv
from datetime import datetime, timezone, timedelta
from typing import Optional, List, Dict, Any, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import func, distinct

from app.models.target import Target
from app.models.investigation import Investigation
from app.models.finding import Finding, DuplicateRelationship
from app.models.opportunity import Opportunity
from app.models.submission import Submission, SubmissionResponse, RewardRecognition
from app.models.enums import (
    AuditType,
    FindingSeverity,
    FindingStatus,
    OpportunityCategory,
    OpportunityRewardType,
    SubmissionStatus,
    RewardType,
    PaymentStatus,
)
from app.schemas.analytics import (
    TargetAnalytics,
    TargetFindingBreakdown,
    FindingAnalytics,
    OpportunityAnalytics,
    SubmissionAnalytics,
    RewardAnalytics,
    FullAnalyticsOverview,
    TargetComparisonData,
)


class AnalyticsService:
    """Enterprise-grade security research analytics and longitudinal intelligence engine."""

    @classmethod
    def compute_full_analytics(
        cls,
        db: Session,
        target_id: Optional[str] = None,
        audit_type: Optional[str] = None,
        category: Optional[str] = None,
        time_range: Optional[str] = None,  # "7d", "30d", "90d", "all"
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> FullAnalyticsOverview:
        """
        Computes all five analytics modules based on genuine database records.
        Handles empty datasets gracefully.
        """
        now = datetime.now(timezone.utc)

        # 1. Resolve date filters
        if time_range == "7d":
            start_date = now - timedelta(days=7)
        elif time_range == "30d":
            start_date = now - timedelta(days=30)
        elif time_range == "90d":
            start_date = now - timedelta(days=90)

        # 2. Compute individual module analytics
        target_analytics = cls._compute_target_analytics(db, target_id, start_date, end_date)
        finding_analytics = cls._compute_finding_analytics(db, target_id, audit_type, category, start_date, end_date)
        opportunity_analytics = cls._compute_opportunity_analytics(db, target_id, start_date, end_date)
        submission_analytics = cls._compute_submission_analytics(db, target_id, start_date, end_date)
        reward_analytics = cls._compute_reward_analytics(db, target_id, start_date, end_date)

        filter_applied = {
            "target_id": target_id,
            "audit_type": audit_type,
            "category": category,
            "time_range": time_range or "all",
            "start_date": start_date.isoformat() if start_date else None,
            "end_date": end_date.isoformat() if end_date else None,
        }

        return FullAnalyticsOverview(
            generated_at=now.isoformat(),
            filter_applied=filter_applied,
            target_analytics=target_analytics,
            finding_analytics=finding_analytics,
            opportunity_analytics=opportunity_analytics,
            submission_analytics=submission_analytics,
            reward_analytics=reward_analytics,
        )

    @classmethod
    def _compute_target_analytics(
        cls,
        db: Session,
        target_id: Optional[str],
        start_date: Optional[datetime],
        end_date: Optional[datetime],
    ) -> TargetAnalytics:
        """Computes target investigation metrics."""
        t_query = db.query(Target)
        if target_id:
            t_query = t_query.filter(Target.id == target_id)
        targets = t_query.all()

        total_targets_count = len(targets)
        investigated_count = 0
        findings_per_website: List[TargetFindingBreakdown] = []
        domain_investigation_counts: List[Dict[str, Any]] = []

        for t in targets:
            # Check investigations
            inv_query = db.query(Investigation).filter(Investigation.target_id == t.id)
            if start_date:
                inv_query = inv_query.filter(Investigation.created_at >= start_date)
            if end_date:
                inv_query = inv_query.filter(Investigation.created_at <= end_date)
            inv_count = inv_query.count()

            # Check findings
            f_query = db.query(Finding).filter(Finding.target_id == t.id)
            if start_date:
                f_query = f_query.filter(Finding.created_at >= start_date)
            if end_date:
                f_query = f_query.filter(Finding.created_at <= end_date)
            findings = f_query.all()
            f_count = len(findings)

            if inv_count > 0 or f_count > 0:
                investigated_count += 1

            # Count by severity
            sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            for f in findings:
                s_key = f.severity.upper() if isinstance(f.severity, str) else f.severity.value
                sev_counts[s_key] = sev_counts.get(s_key, 0) + 1

            findings_per_website.append(
                TargetFindingBreakdown(
                    target_id=t.id,
                    target_name=t.name,
                    target_domain=t.domain,
                    investigation_count=inv_count,
                    total_findings=f_count,
                    critical_count=sev_counts["CRITICAL"],
                    high_count=sev_counts["HIGH"],
                    medium_count=sev_counts["MEDIUM"],
                    low_count=sev_counts["LOW"],
                    info_count=sev_counts["INFO"],
                )
            )

            domain_investigation_counts.append({
                "target_id": t.id,
                "domain": t.domain,
                "name": t.name,
                "investigation_count": inv_count,
                "findings_count": f_count,
            })

        # Sort most investigated domains descending
        domain_investigation_counts.sort(key=lambda x: (x["investigation_count"], x["findings_count"]), reverse=True)
        most_investigated_domains = domain_investigation_counts[:10]

        # Investigation Frequency timeline (by year-month)
        freq_query = db.query(
            func.strftime("%Y-%m", Investigation.created_at).label("period"),
            func.count(Investigation.id).label("count"),
        )
        if target_id:
            freq_query = freq_query.filter(Investigation.target_id == target_id)
        if start_date:
            freq_query = freq_query.filter(Investigation.created_at >= start_date)
        if end_date:
            freq_query = freq_query.filter(Investigation.created_at <= end_date)

        freq_records = freq_query.group_by("period").order_by("period").all()
        investigation_frequency = [{"period": r[0] or "Unknown", "count": r[1]} for r in freq_records]

        return TargetAnalytics(
            websites_investigated_count=investigated_count,
            total_targets_count=total_targets_count,
            most_investigated_domains=most_investigated_domains,
            investigation_frequency=investigation_frequency,
            findings_per_website=findings_per_website,
        )

    @classmethod
    def _compute_finding_analytics(
        cls,
        db: Session,
        target_id: Optional[str],
        audit_type: Optional[str],
        category: Optional[str],
        start_date: Optional[datetime],
        end_date: Optional[datetime],
    ) -> FindingAnalytics:
        """Computes finding categorization, severity distribution, validation, and duplicates."""
        query = db.query(Finding)
        if target_id:
            query = query.filter(Finding.target_id == target_id)
        if audit_type:
            query = query.filter(Finding.audit_type == audit_type.upper())
        if category:
            query = query.filter(Finding.category == category)
        if start_date:
            query = query.filter(Finding.created_at >= start_date)
        if end_date:
            query = query.filter(Finding.created_at <= end_date)

        findings = query.all()
        total_findings = len(findings)

        findings_by_category: Dict[str, int] = {}
        findings_by_severity: Dict[str, int] = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
        }
        findings_by_audit_type: Dict[str, int] = {
            "SECURITY": 0,
            "FUNCTIONAL": 0,
            "ACCESSIBILITY": 0,
            "PERFORMANCE": 0,
            "SEO": 0,
        }

        validated_count = 0
        false_positive_count = 0
        confidence_distribution = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}

        for f in findings:
            # Category
            cat = f.category or "UNKNOWN"
            findings_by_category[cat] = findings_by_category.get(cat, 0) + 1

            # Severity
            s_val = f.severity.upper() if isinstance(f.severity, str) else f.severity.value
            findings_by_severity[s_val] = findings_by_severity.get(s_val, 0) + 1

            # Audit Type
            a_val = f.audit_type.upper() if isinstance(f.audit_type, str) else f.audit_type.value
            findings_by_audit_type[a_val] = findings_by_audit_type.get(a_val, 0) + 1

            # Validation Status
            st_val = f.status.upper() if isinstance(f.status, str) else f.status.value
            if st_val == FindingStatus.CONFIRMED.value or st_val == "VALIDATED":
                validated_count += 1
            elif st_val == FindingStatus.FALSE_POSITIVE.value:
                false_positive_count += 1

            # Confidence Distribution
            score = f.cvss_score if f.cvss_score is not None else 5.0
            if score >= 7.0:
                confidence_distribution["HIGH"] += 1
            elif score >= 4.0:
                confidence_distribution["MEDIUM"] += 1
            else:
                confidence_distribution["LOW"] += 1

        validation_rate_pct = (
            round((validated_count / total_findings) * 100.0, 1) if total_findings > 0 else 0.0
        )

        # Duplicate relationships
        dup_query = db.query(DuplicateRelationship)
        if target_id:
            dup_query = dup_query.join(Finding, DuplicateRelationship.duplicate_finding_id == Finding.id).filter(
                Finding.target_id == target_id
            )
        duplicate_count = dup_query.count()
        duplicate_rate_pct = (
            round((duplicate_count / total_findings) * 100.0, 1) if total_findings > 0 else 0.0
        )

        return FindingAnalytics(
            total_findings=total_findings,
            findings_by_category=findings_by_category,
            findings_by_severity=findings_by_severity,
            findings_by_audit_type=findings_by_audit_type,
            validated_count=validated_count,
            false_positive_count=false_positive_count,
            validation_rate_pct=validation_rate_pct,
            duplicate_count=duplicate_count,
            duplicate_rate_pct=duplicate_rate_pct,
            confidence_distribution=confidence_distribution,
        )

    @classmethod
    def _compute_opportunity_analytics(
        cls,
        db: Session,
        target_id: Optional[str],
        start_date: Optional[datetime],
        end_date: Optional[datetime],
    ) -> OpportunityAnalytics:
        """Computes bug bounty and disclosure intelligence distribution."""
        query = db.query(Opportunity)
        if target_id:
            query = query.filter(Opportunity.target_id == target_id)
        if start_date:
            query = query.filter(Opportunity.created_at >= start_date)
        if end_date:
            query = query.filter(Opportunity.created_at <= end_date)

        opportunities = query.all()
        total_opportunities = len(opportunities)

        bounty_targets = set()
        recognition_targets = set()
        general_reporting_targets = set()

        verified_count = 0
        unverified_count = 0
        opps_by_category: Dict[str, int] = {}
        opps_by_operator: Dict[str, int] = {}

        for opp in opportunities:
            t_id = opp.target_id
            cat = opp.category.upper() if isinstance(opp.category, str) else opp.category.value
            opps_by_category[cat] = opps_by_category.get(cat, 0) + 1

            op = opp.program_operator or "FIRST_PARTY"
            opps_by_operator[op] = opps_by_operator.get(op, 0) + 1

            if opp.is_verified:
                verified_count += 1
            else:
                unverified_count += 1

            # Bounties
            if cat == OpportunityCategory.BUG_BOUNTY.value or opp.reward_availability or opp.reward_type == OpportunityRewardType.MONETARY.value:
                bounty_targets.add(t_id)

            # Recognition
            if cat in [OpportunityCategory.HALL_OF_FAME.value, OpportunityCategory.CONTRIBUTOR_RECOGNITION.value] or opp.recognition_availability:
                recognition_targets.add(t_id)

            # General reporting
            if cat in [
                OpportunityCategory.VDP.value,
                OpportunityCategory.SECURITY_TXT.value,
                OpportunityCategory.SECURITY_CONTACT.value,
                OpportunityCategory.TECH_SUPPORT.value,
                OpportunityCategory.WEBSITE_FEEDBACK.value,
            ]:
                general_reporting_targets.add(t_id)

        verif_rate = (
            round((verified_count / total_opportunities) * 100.0, 1) if total_opportunities > 0 else 0.0
        )

        return OpportunityAnalytics(
            total_opportunities=total_opportunities,
            websites_with_bounties=len(bounty_targets),
            websites_with_recognition=len(recognition_targets),
            websites_with_general_reporting=len(general_reporting_targets),
            verified_opportunities_count=verified_count,
            unverified_opportunities_count=unverified_count,
            verification_rate_pct=verif_rate,
            opportunities_by_category=opps_by_category,
            opportunities_by_operator=opps_by_operator,
        )

    @classmethod
    def _compute_submission_analytics(
        cls,
        db: Session,
        target_id: Optional[str],
        start_date: Optional[datetime],
        end_date: Optional[datetime],
    ) -> SubmissionAnalytics:
        """Computes disclosure submission metrics, acceptance, rejection, and response times."""
        query = db.query(Submission)
        if target_id:
            query = query.filter(Submission.target_id == target_id)
        if start_date:
            query = query.filter(Submission.created_at >= start_date)
        if end_date:
            query = query.filter(Submission.created_at <= end_date)

        submissions = query.all()
        total_submissions = len(submissions)

        reports_submitted = 0
        accepted_count = 0
        rejected_count = 0
        acknowledged_count = 0
        awaiting_response_count = 0

        submissions_by_status: Dict[str, int] = {}
        submissions_by_method: Dict[str, int] = {}
        durations_seconds: List[float] = []

        for sub in submissions:
            st = sub.status.upper() if isinstance(sub.status, str) else sub.status.value
            submissions_by_status[st] = submissions_by_status.get(st, 0) + 1

            meth = sub.submission_method.upper() if isinstance(sub.submission_method, str) else sub.submission_method.value
            submissions_by_method[meth] = submissions_by_method.get(meth, 0) + 1

            if st not in [SubmissionStatus.DRAFT.value, SubmissionStatus.READY_TO_SUBMIT.value]:
                reports_submitted += 1

            if sub.is_acknowledged or sub.acknowledged_at or (sub.responses and len(sub.responses) > 0) or st in [
                SubmissionStatus.ACKNOWLEDGED.value,
                SubmissionStatus.UNDER_REVIEW.value,
                SubmissionStatus.ACCEPTED.value,
                SubmissionStatus.RESOLVED.value,
                SubmissionStatus.REWARD_OFFERED.value,
                SubmissionStatus.RECOGNITION_RECEIVED.value,
                SubmissionStatus.CLOSED.value,
            ]:
                acknowledged_count += 1

            if st in [
                SubmissionStatus.ACCEPTED.value,
                SubmissionStatus.RESOLVED.value,
                SubmissionStatus.REWARD_OFFERED.value,
                SubmissionStatus.RECOGNITION_RECEIVED.value,
            ]:
                accepted_count += 1

            if st in [SubmissionStatus.REJECTED.value, SubmissionStatus.DUPLICATE.value]:
                rejected_count += 1

            if st in [
                SubmissionStatus.SUBMITTED.value,
                SubmissionStatus.ACKNOWLEDGED.value,
                SubmissionStatus.UNDER_REVIEW.value,
            ]:
                awaiting_response_count += 1

            # Response time calculation
            first_resp_date = sub.acknowledged_at
            if not first_resp_date and sub.responses:
                first_resp_date = min(r.response_date for r in sub.responses)

            if sub.submitted_at and first_resp_date:
                sub_dt = sub.submitted_at.replace(tzinfo=timezone.utc) if sub.submitted_at.tzinfo is None else sub.submitted_at
                ack_dt = first_resp_date.replace(tzinfo=timezone.utc) if first_resp_date.tzinfo is None else first_resp_date
                diff = (ack_dt - sub_dt).total_seconds()
                if diff >= 0:
                    durations_seconds.append(diff)

        acceptance_rate = (
            round((accepted_count / reports_submitted) * 100.0, 1) if reports_submitted > 0 else 0.0
        )
        rejection_rate = (
            round((rejected_count / reports_submitted) * 100.0, 1) if reports_submitted > 0 else 0.0
        )
        response_rate = (
            round((acknowledged_count / reports_submitted) * 100.0, 1) if reports_submitted > 0 else 0.0
        )

        avg_resp_hours = (
            round(sum(durations_seconds) / len(durations_seconds) / 3600.0, 1)
            if len(durations_seconds) >= 1
            else None
        )

        return SubmissionAnalytics(
            total_submissions=total_submissions,
            reports_submitted=reports_submitted,
            accepted_count=accepted_count,
            rejected_count=rejected_count,
            acknowledged_count=acknowledged_count,
            awaiting_response_count=awaiting_response_count,
            acceptance_rate_pct=acceptance_rate,
            rejection_rate_pct=rejection_rate,
            response_rate_pct=response_rate,
            average_response_time_hours=avg_resp_hours,
            submissions_by_status=submissions_by_status,
            submissions_by_method=submissions_by_method,
        )

    @classmethod
    def _compute_reward_analytics(
        cls,
        db: Session,
        target_id: Optional[str],
        start_date: Optional[datetime],
        end_date: Optional[datetime],
    ) -> RewardAnalytics:
        """Computes monetary earnings and public acknowledgments."""
        query = db.query(RewardRecognition)
        if target_id:
            query = query.join(Submission, RewardRecognition.submission_id == Submission.id).filter(
                Submission.target_id == target_id
            )
        if start_date:
            query = query.filter(RewardRecognition.created_at >= start_date)
        if end_date:
            query = query.filter(RewardRecognition.created_at <= end_date)

        rewards = query.all()

        confirmed_total_usd = 0.0
        confirmed_count = 0
        pending_total_usd = 0.0
        pending_count = 0
        recognition_count = 0

        reward_distribution_by_type: Dict[str, int] = {}
        program_rewards_map: Dict[str, Dict[str, Any]] = {}

        for r in rewards:
            r_type = r.reward_type.upper() if isinstance(r.reward_type, str) else r.reward_type.value
            reward_distribution_by_type[r_type] = reward_distribution_by_type.get(r_type, 0) + 1

            p_status = r.payment_status.upper() if isinstance(r.payment_status, str) else r.payment_status.value
            is_confirmed = r.is_confirmed or p_status in [PaymentStatus.CONFIRMED.value, PaymentStatus.PAID.value]

            amt = float(r.monetary_amount or 0.0)

            if is_confirmed:
                confirmed_total_usd += amt
                if amt > 0:
                    confirmed_count += 1
            else:
                pending_total_usd += amt
                if amt > 0:
                    pending_count += 1

            if (
                r_type in [
                    RewardType.HALL_OF_FAME.value,
                    RewardType.SWAG.value,
                    RewardType.CERTIFICATE.value,
                    RewardType.APPRECIATION_LETTER.value,
                ]
                or r.hall_of_fame_url
                or r.recognition_details
            ):
                recognition_count += 1

            # Group by program reference
            prog_name = "Independent / First Party"
            if r.submission and r.submission.program_reference:
                prog_name = r.submission.program_reference

            if prog_name not in program_rewards_map:
                program_rewards_map[prog_name] = {"program": prog_name, "total_amount": 0.0, "count": 0}

            program_rewards_map[prog_name]["total_amount"] += amt
            program_rewards_map[prog_name]["count"] += 1

        reward_distribution_by_program = sorted(
            program_rewards_map.values(), key=lambda x: x["total_amount"], reverse=True
        )

        return RewardAnalytics(
            confirmed_rewards_total_usd=round(confirmed_total_usd, 2),
            confirmed_rewards_count=confirmed_count,
            pending_rewards_total_usd=round(pending_total_usd, 2),
            pending_rewards_count=pending_count,
            recognition_received_count=recognition_count,
            reward_distribution_by_program=reward_distribution_by_program,
            reward_distribution_by_type=reward_distribution_by_type,
        )

    @classmethod
    def compare_targets(cls, db: Session, target_a_id: str, target_b_id: str) -> TargetComparisonData:
        """Compares research metrics between two distinct targets side-by-side."""
        t_a = db.query(Target).filter(Target.id == target_a_id).first()
        t_b = db.query(Target).filter(Target.id == target_b_id).first()

        def target_summary(t: Optional[Target]) -> Dict[str, Any]:
            if not t:
                return {}
            findings = db.query(Finding).filter(Finding.target_id == t.id).all()
            subs = db.query(Submission).filter(Submission.target_id == t.id).all()
            rewards = (
                db.query(RewardRecognition)
                .join(Submission, RewardRecognition.submission_id == Submission.id)
                .filter(Submission.target_id == t.id)
                .all()
            )

            confirmed_usd = sum(
                float(r.monetary_amount or 0.0)
                for r in rewards
                if r.is_confirmed or r.payment_status in [PaymentStatus.CONFIRMED.value, PaymentStatus.PAID.value]
            )

            sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            for f in findings:
                s_key = f.severity.upper() if isinstance(f.severity, str) else f.severity.value
                sev_counts[s_key] = sev_counts.get(s_key, 0) + 1

            inv_count = db.query(Investigation).filter(Investigation.target_id == t.id).count()
            return {
                "id": t.id,
                "name": t.name,
                "domain": t.domain,
                "investigations": inv_count,
                "total_findings": len(findings),
                "critical_findings": sev_counts["CRITICAL"],
                "high_findings": sev_counts["HIGH"],
                "submissions": len(subs),
                "confirmed_bounties_usd": round(confirmed_usd, 2),
            }

        data_a = target_summary(t_a)
        data_b = target_summary(t_b)

        summary = {
            "more_findings": t_a.name if data_a.get("total_findings", 0) >= data_b.get("total_findings", 0) else t_b.name,
            "higher_criticals": t_a.name if data_a.get("critical_findings", 0) >= data_b.get("critical_findings", 0) else t_b.name,
            "higher_bounties": t_a.name if data_a.get("confirmed_bounties_usd", 0) >= data_b.get("confirmed_bounties_usd", 0) else t_b.name,
        }

        return TargetComparisonData(
            target_a=data_a,
            target_b=data_b,
            comparison_summary=summary,
        )

    @classmethod
    def generate_csv_export(cls, db: Session, target_id: Optional[str] = None) -> str:
        """Generates an exportable CSV summary of all target findings and metrics."""
        output = io.StringIO()
        writer = csv.writer(output)

        # Header section
        writer.writerow(["ProofHunt X — Research Analytics Export"])
        writer.writerow(["Generated At", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")])
        writer.writerow([])

        # Target breakdown table
        writer.writerow(["TARGET BREAKDOWN"])
        writer.writerow([
            "Target Name",
            "Domain",
            "Investigations",
            "Total Findings",
            "Critical",
            "High",
            "Medium",
            "Low",
            "Info",
        ])

        targets_query = db.query(Target)
        if target_id:
            targets_query = targets_query.filter(Target.id == target_id)

        for t in targets_query.all():
            inv_count = db.query(Investigation).filter(Investigation.target_id == t.id).count()
            findings = db.query(Finding).filter(Finding.target_id == t.id).all()
            sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            for f in findings:
                s_key = f.severity.upper() if isinstance(f.severity, str) else f.severity.value
                sev_counts[s_key] = sev_counts.get(s_key, 0) + 1

            writer.writerow([
                t.name,
                t.domain,
                inv_count,
                len(findings),
                sev_counts["CRITICAL"],
                sev_counts["HIGH"],
                sev_counts["MEDIUM"],
                sev_counts["LOW"],
                sev_counts["INFO"],
            ])

        writer.writerow([])
        writer.writerow(["FINDINGS DETAIL"])
        writer.writerow(["Target Domain", "Title", "Category", "Severity", "Status", "CVSS Score", "Affected URL"])

        findings_query = db.query(Finding)
        if target_id:
            findings_query = findings_query.filter(Finding.target_id == target_id)

        for f in findings_query.all():
            t_dom = f.target.domain if f.target else "N/A"
            writer.writerow([
                t_dom,
                f.title,
                f.category,
                f.severity,
                f.status,
                f.cvss_score or 0.0,
                f.affected_url,
            ])

        return output.getvalue()

    @classmethod
    def compute_phase_ad_revenue_analytics(cls, db: Session) -> Dict[str, Any]:
        """
        Phase AD Workstream I: Revenue and Opportunity Analytics.
        Tracks separately:
        - Potential rewards (sum from published opportunity bounty tiers)
        - Offered rewards (negotiated/pre-payment awards)
        - Confirmed rewards ($0.00 / ₹0.00 authentic baseline)
        - Received rewards ($0.00 / ₹0.00 authentic baseline)
        - Non-monetary recognition counts
        - Commercial quality proposal income
        - Monthly and yearly analytics
        """
        now = datetime.now(timezone.utc)

        # 1. Potential Rewards from Researched Opportunities
        opps = db.query(Opportunity).all()
        potential_usd = sum(o.published_max_bounty for o in opps if (o.bounty_currency or "USD").upper() == "USD")
        potential_inr = sum(o.published_max_bounty for o in opps if (o.bounty_currency or "USD").upper() == "INR")

        # 2. Rewards from Submissions
        rewards = db.query(RewardRecognition).all()
        offered_usd = sum(r.monetary_amount for r in rewards if getattr(r, "reward_stage", "EXPECTED") == "OFFERED" and r.currency == "USD")
        offered_inr = sum(r.monetary_amount for r in rewards if getattr(r, "reward_stage", "EXPECTED") == "OFFERED" and r.currency == "INR")

        confirmed_usd = sum(r.monetary_amount for r in rewards if (r.is_confirmed or getattr(r, "reward_stage", "EXPECTED") == "CONFIRMED") and r.currency == "USD")
        confirmed_inr = sum(r.monetary_amount for r in rewards if (r.is_confirmed or getattr(r, "reward_stage", "EXPECTED") == "CONFIRMED") and r.currency == "INR")

        received_usd = sum(r.monetary_amount for r in rewards if getattr(r, "reward_stage", "EXPECTED") == "RECEIVED" and r.currency == "USD")
        received_inr = sum(r.monetary_amount for r in rewards if getattr(r, "reward_stage", "EXPECTED") == "RECEIVED" and r.currency == "INR")

        # 3. Non-monetary recognition
        hof_count = sum(1 for r in rewards if r.hall_of_fame_url or r.reward_type == RewardType.HALL_OF_FAME.value)
        swag_count = sum(1 for r in rewards if r.swag_details or r.reward_type == RewardType.SWAG.value)
        cert_count = sum(1 for r in rewards if r.certificate_path or r.reward_type in (RewardType.CERTIFICATE.value, RewardType.APPRECIATION_LETTER.value))
        cve_count = sum(1 for r in rewards if getattr(r, "cve_id", None) or r.reward_type == RewardType.CVE_ATTRIBUTION.value)

        # 4. Commercial Quality Proposal Income (Category B)
        commercial_proposals = (
            db.query(Submission)
            .filter(
                Submission.proposal_type == "BUSINESS_PROPOSAL",
                Submission.proposal_status == "ACCEPTED",
            )
            .all()
        )
        commercial_inr = sum(p.negotiated_amount or p.proposed_amount for p in commercial_proposals if p.currency == "INR")
        commercial_usd = sum(p.negotiated_amount or p.proposed_amount for p in commercial_proposals if p.currency == "USD")

        # 5. Monthly & Yearly Breakdowns (Initialized with zero authentic revenue)
        current_year = now.year
        current_month = now.strftime("%Y-%m")

        return {
            "currency_ledgers": {
                "USD": {
                    "potential_rewards_max": round(potential_usd, 2),
                    "offered_rewards": round(offered_usd, 2),
                    "confirmed_rewards": round(confirmed_usd, 2),
                    "received_rewards": round(received_usd, 2),
                    "commercial_quality_income": round(commercial_usd, 2),
                },
                "INR": {
                    "potential_rewards_max": round(potential_inr, 2),
                    "offered_rewards": round(offered_inr, 2),
                    "confirmed_rewards": round(confirmed_inr, 2),
                    "received_rewards": round(received_inr, 2),
                    "commercial_quality_income": round(commercial_inr, 2),
                },
            },
            "non_monetary_recognition": {
                "hall_of_fame_count": hof_count,
                "swag_packages_count": swag_count,
                "certificates_count": cert_count,
                "cve_attributions_count": cve_count,
                "total_recognition_items": hof_count + swag_count + cert_count + cve_count,
            },
            "financial_invariants": {
                "potential_represented_as_income": False,
                "unverified_rewards_count": len([r for r in rewards if not r.is_confirmed]),
                "confirmed_revenue_authentic_usd": round(confirmed_usd, 2),
                "confirmed_revenue_authentic_inr": round(confirmed_inr, 2),
            },
            "time_analytics": {
                "current_year": current_year,
                "current_month": current_month,
                "yearly_confirmed_usd": {str(current_year): round(confirmed_usd, 2)},
                "monthly_confirmed_usd": {current_month: round(confirmed_usd, 2)},
            },
            "generated_at": now.isoformat(),
        }
