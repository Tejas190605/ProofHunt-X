"""
Submission and Recognition Tracking Service.

Manages the lifecycle of user-initiated responsible disclosure submissions,
correspondence history, follow-up reminders, and rewards.

Strict Business Rule:
- Do not count unconfirmed rewards as earnings.
"""
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.models.submission import Submission, SubmissionResponse, RewardRecognition
from app.models.target import Target
from app.models.finding import Finding
from app.models.report import Report
from app.models.enums import SubmissionStatus, RewardType, PaymentStatus, OrganizationResponseEvent
from app.schemas.submission import SubmissionDashboardMetrics, SubmissionModel


class SubmissionService:
    """Business logic for ethical submissions, correspondence, and reward accounting."""

    @classmethod
    def calculate_metrics(cls, db: Session) -> SubmissionDashboardMetrics:
        """
        Calculates all dashboard metrics adhering strictly to:
        - Do not count unconfirmed rewards as earnings.
        - Calculates average response time when enough data exists.
        """
        now = datetime.now(timezone.utc)
        all_subs = db.query(Submission).all()

        total_submitted = 0
        acknowledged_reports = 0
        accepted_reports = 0
        rejected_reports = 0
        awaiting_responses = 0
        due_follow_ups = 0

        response_durations_seconds = []

        for sub in all_subs:
            st = sub.status.upper() if isinstance(sub.status, str) else sub.status.value

            # Count as submitted if beyond DRAFT and READY_TO_SUBMIT
            if st not in [SubmissionStatus.DRAFT.value, SubmissionStatus.READY_TO_SUBMIT.value]:
                total_submitted += 1

            # Acknowledged (includes all Phase Y post-acknowledgment triage & remediation states)
            if sub.is_acknowledged or sub.acknowledged_at or st in [
                SubmissionStatus.ACKNOWLEDGED.value,
                SubmissionStatus.UNDER_REVIEW.value,
                SubmissionStatus.ADDITIONAL_INFO_REQUESTED.value,
                SubmissionStatus.ACCEPTED.value,
                SubmissionStatus.UNDER_REMEDIATION.value,
                SubmissionStatus.FIX_PUBLISHED.value,
                SubmissionStatus.RETEST_COMPLETED.value,
                SubmissionStatus.RESOLVED.value,
                SubmissionStatus.REWARD_OFFERED.value,
                SubmissionStatus.RECOGNITION_RECEIVED.value,
                SubmissionStatus.CLOSED.value,
            ]:
                acknowledged_reports += 1

            # Accepted
            if st in [
                SubmissionStatus.ACCEPTED.value,
                SubmissionStatus.UNDER_REMEDIATION.value,
                SubmissionStatus.FIX_PUBLISHED.value,
                SubmissionStatus.RETEST_COMPLETED.value,
                SubmissionStatus.RESOLVED.value,
                SubmissionStatus.REWARD_OFFERED.value,
                SubmissionStatus.RECOGNITION_RECEIVED.value,
            ]:
                accepted_reports += 1

            # Rejected / Duplicate
            if st in [SubmissionStatus.REJECTED.value, SubmissionStatus.DUPLICATE.value]:
                rejected_reports += 1

            # Awaiting Responses
            if st in [
                SubmissionStatus.SUBMITTED.value,
                SubmissionStatus.DELIVERY_CONFIRMED.value,
                SubmissionStatus.ACKNOWLEDGED.value,
                SubmissionStatus.UNDER_REVIEW.value,
                SubmissionStatus.ADDITIONAL_INFO_REQUESTED.value,
            ]:
                awaiting_responses += 1

            # Follow-up reminders: follow-up date due and not resolved/closed/rejected
            if sub.follow_up_date:
                sub_f_date = sub.follow_up_date.replace(tzinfo=timezone.utc) if sub.follow_up_date.tzinfo is None else sub.follow_up_date
                if sub_f_date <= now and st not in [
                    SubmissionStatus.RESOLVED.value,
                    SubmissionStatus.CLOSED.value,
                    SubmissionStatus.REJECTED.value,
                    SubmissionStatus.DUPLICATE.value,
                ]:
                    due_follow_ups += 1

            # Average response time calculation
            first_ack = sub.acknowledged_at
            if not first_ack and sub.responses:
                # Find earliest response
                sorted_responses = sorted(sub.responses, key=lambda r: r.response_date)
                if sorted_responses:
                    first_ack = sorted_responses[0].response_date

            if sub.submitted_at and first_ack:
                sub_dt = sub.submitted_at.replace(tzinfo=timezone.utc) if sub.submitted_at.tzinfo is None else sub.submitted_at
                ack_dt = first_ack.replace(tzinfo=timezone.utc) if first_ack.tzinfo is None else first_ack
                diff = (ack_dt - sub_dt).total_seconds()
                if diff >= 0:
                    response_durations_seconds.append(diff)

        # Reward & Recognition Accounting (Strict 4-stage separation + INR/USD isolation)
        all_rewards = db.query(RewardRecognition).all()
        confirmed_rewards_total = 0.0
        confirmed_rewards_count = 0
        unconfirmed_rewards_count = 0
        recognition_received = 0
        confirmed_inr_total = 0.0
        received_inr_total = 0.0
        confirmed_usd_total = 0.0
        received_usd_total = 0.0
        expected_offered_count = 0

        for r in all_rewards:
            p_status = r.payment_status.upper() if isinstance(r.payment_status, str) else r.payment_status.value
            stage = (getattr(r, "reward_stage", None) or "").upper()
            curr = (r.currency or "USD").upper()
            amt = float(r.monetary_amount or 0.0)

            explicitly_confirmed = bool(r.is_confirmed) or p_status in [
                PaymentStatus.CONFIRMED.value,
                PaymentStatus.PAID.value,
                PaymentStatus.RECEIVED.value,
            ]
            is_received = stage == "RECEIVED" or p_status in [PaymentStatus.PAID.value, PaymentStatus.RECEIVED.value]
            is_conf = stage in ("CONFIRMED", "RECEIVED") or explicitly_confirmed

            if is_conf:
                confirmed_rewards_total += amt
                if amt > 0:
                    confirmed_rewards_count += 1
                if curr == "INR":
                    confirmed_inr_total += amt
                    if is_received:
                        received_inr_total += amt
                elif curr == "USD":
                    confirmed_usd_total += amt
                    if is_received:
                        received_usd_total += amt
            else:
                if amt > 0 or stage in ("EXPECTED", "OFFERED"):
                    unconfirmed_rewards_count += 1
                    expected_offered_count += 1

            rew_type = r.reward_type.upper() if isinstance(r.reward_type, str) else r.reward_type.value
            if (
                rew_type in [
                    RewardType.HALL_OF_FAME.value,
                    RewardType.SWAG.value,
                    RewardType.CERTIFICATE.value,
                    RewardType.APPRECIATION_LETTER.value,
                ]
                or r.hall_of_fame_url
                or getattr(r, "public_credit_url", None)
                or r.recognition_details
            ):
                recognition_received += 1

        # Calculate average response time in hours
        avg_response_hours = None
        if len(response_durations_seconds) >= 1:
            avg_response_hours = round(sum(response_durations_seconds) / len(response_durations_seconds) / 3600.0, 1)

        return SubmissionDashboardMetrics(
            total_submitted=total_submitted,
            acknowledged_reports=acknowledged_reports,
            accepted_reports=accepted_reports,
            rejected_reports=rejected_reports,
            awaiting_responses=awaiting_responses,
            confirmed_rewards_total=round(confirmed_rewards_total, 2),
            confirmed_rewards_count=confirmed_rewards_count,
            unconfirmed_rewards_count=unconfirmed_rewards_count,
            recognition_received=recognition_received,
            average_response_time_hours=avg_response_hours,
            due_follow_up_count=due_follow_ups,
            confirmed_inr_total=round(confirmed_inr_total, 2),
            received_inr_total=round(received_inr_total, 2),
            confirmed_usd_total=round(confirmed_usd_total, 2),
            received_usd_total=round(received_usd_total, 2),
            expected_offered_count=expected_offered_count,
        )

    @classmethod
    def get_due_follow_ups(cls, db: Session) -> List[Submission]:
        """Returns active submissions that currently require user follow-up."""
        now = datetime.now(timezone.utc)
        subs = (
            db.query(Submission)
            .filter(
                Submission.follow_up_date != None,
                Submission.follow_up_date <= now,
                ~Submission.status.in_([
                    SubmissionStatus.RESOLVED.value,
                    SubmissionStatus.CLOSED.value,
                    SubmissionStatus.REJECTED.value,
                    SubmissionStatus.DUPLICATE.value,
                ]),
            )
            .order_by(Submission.follow_up_date.asc())
            .all()
        )
        return subs

    @classmethod
    def enrich_submission_model(cls, db: Session, sub: Submission) -> SubmissionModel:
        """Enriches a Submission entity with joined names from Target, Finding, and Report."""
        target_name = None
        target_domain = None
        finding_title = None
        report_title = None

        if sub.target_id:
            target = db.query(Target).filter(Target.id == sub.target_id).first()
            if target:
                target_name = target.name
                target_domain = target.domain

        if sub.finding_id:
            finding = db.query(Finding).filter(Finding.id == sub.finding_id).first()
            if finding:
                finding_title = finding.title

        if sub.report_id:
            report = db.query(Report).filter(Report.id == sub.report_id).first()
            if report:
                report_title = report.title

        res = SubmissionModel.model_validate(sub)
        res.target_name = target_name
        res.target_domain = target_domain
        res.finding_title = finding_title
        res.report_title = report_title
        return res

    @classmethod
    def record_manual_submission(
        cls,
        db: Session,
        submission_id: str,
        operator_name: str,
        official_submission_id: Optional[str] = None,
        submission_url: Optional[str] = None,
        confirmation_receipt: Optional[str] = None,
        evidence_package_path: Optional[str] = None,
        report_version: str = "1.0",
        notes: Optional[str] = None,
    ) -> Submission:
        """Records an explicit human-conducted manual submission with confirmation receipts."""
        sub = db.query(Submission).filter(Submission.id == submission_id).first()
        if not sub:
            raise ValueError(f"Submission {submission_id} not found")

        now = datetime.now(timezone.utc)
        sub.manual_approval_by = operator_name
        sub.manual_approval_at = now
        sub.submitted_at = now
        sub.status = SubmissionStatus.SUBMITTED.value
        sub.outreach_guard_passed = True
        sub.official_submission_id = official_submission_id
        sub.submission_url = submission_url
        sub.confirmation_receipt = confirmation_receipt
        sub.evidence_package_path = evidence_package_path
        sub.report_version = report_version
        if notes:
            sub.notes = f"{(sub.notes + '\n') if sub.notes else ''}{notes}"

        db.commit()
        db.refresh(sub)
        return sub

    @classmethod
    def record_vendor_response(
        cls,
        db: Session,
        submission_id: str,
        responder_name: str,
        message: str,
        response_stage: str,
        status_update: Optional[str] = None,
        remediation_notes: Optional[str] = None,
        attachment_path: Optional[str] = None,
        evidence_hash: Optional[str] = None,
        follow_up_due_at: Optional[datetime] = None,
    ) -> SubmissionResponse:
        """Logs vendor triage/maintainer correspondence with stage tracking."""
        sub = db.query(Submission).filter(Submission.id == submission_id).first()
        if not sub:
            raise ValueError(f"Submission {submission_id} not found")

        now = datetime.now(timezone.utc)
        resp = SubmissionResponse(
            submission_id=sub.id,
            responder_name=responder_name,
            response_date=now,
            message=message,
            status_update=status_update,
            attachment_path=attachment_path,
            follow_up_due_at=follow_up_due_at,
            response_stage=response_stage,
            remediation_notes=remediation_notes,
            evidence_hash=evidence_hash,
        )
        sub.is_acknowledged = True
        if not sub.acknowledged_at:
            sub.acknowledged_at = now
        if status_update:
            sub.status = status_update
            if status_update in [
                SubmissionStatus.RESOLVED.value,
                SubmissionStatus.CLOSED.value,
                SubmissionStatus.RETEST_COMPLETED.value,
            ]:
                sub.is_resolved = True
                if not sub.resolved_at:
                    sub.resolved_at = now

        db.add(resp)
        db.commit()
        db.refresh(resp)
        return resp

    @classmethod
    def prevent_duplicate_submission(
        cls,
        db: Session,
        target_id: str,
        finding_id: Optional[str] = None,
        destination: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Phase AB Workstream E: Enforces duplicate submission prevention.
        Checks if an active, non-closed submission already exists for the same target and finding,
        or same target and destination.
        """
        query = db.query(Submission).filter(
            Submission.target_id == target_id,
            ~Submission.status.in_([
                SubmissionStatus.CLOSED.value,
                SubmissionStatus.RESOLVED.value,
                SubmissionStatus.REJECTED.value,
                SubmissionStatus.DUPLICATE.value,
            ]),
        )
        if finding_id:
            dup_finding = query.filter(Submission.finding_id == finding_id).first()
            if dup_finding:
                return {
                    "is_duplicate": True,
                    "existing_submission_id": dup_finding.id,
                    "existing_status": dup_finding.status,
                    "reason": f"An active submission ({dup_finding.id}) already tracks finding {finding_id}.",
                }

        if destination:
            dup_dest = query.filter(Submission.destination == destination.strip()).first()
            if dup_dest:
                return {
                    "is_duplicate": True,
                    "existing_submission_id": dup_dest.id,
                    "existing_status": dup_dest.status,
                    "reason": f"An active submission ({dup_dest.id}) already targets destination '{destination}'.",
                }

        return {"is_duplicate": False}

    @classmethod
    def record_lifecycle_event(
        cls,
        db: Session,
        submission_id: str,
        event_type: str,
        message: str,
        responder_name: Optional[str] = None,
        communication_channel: Optional[str] = "EMAIL",
        contact_identifier: Optional[str] = None,
        attachment_path: Optional[str] = None,
        attachment_sha256: Optional[str] = None,
        operator_notes: Optional[str] = None,
        verified_by_operator: bool = True,
        status_update: Optional[str] = None,
        remediation_notes: Optional[str] = None,
        follow_up_due_at: Optional[datetime] = None,
    ) -> SubmissionResponse:
        """
        Phase AB Workstream F: Records an event in the 13-stage genuine organization response lifecycle:
        REPORT_PREPARED, REPORT_SUBMITTED, SUBMISSION_RECEIPT_OBTAINED, ACKNOWLEDGEMENT_RECEIVED,
        TRIAGE_INITIATED, ADDITIONAL_INFO_REQUESTED, VULNERABILITY_ACCEPTED, VULNERABILITY_REJECTED,
        REMEDIATION_IN_PROGRESS, FIX_RELEASED, RETEST_REQUESTED, FIX_VERIFIED, DISCLOSURE_CLOSED.
        """
        sub = db.query(Submission).filter(Submission.id == submission_id).first()
        if not sub:
            raise ValueError(f"Submission {submission_id} not found")

        ev_upper = event_type.strip().upper()
        now = datetime.now(timezone.utc)

        # Map event to automatic status transition if status_update is not provided
        effective_status = status_update
        if not effective_status:
            event_status_map = {
                OrganizationResponseEvent.REPORT_PREPARED.value: SubmissionStatus.PREPARED.value,
                OrganizationResponseEvent.REPORT_SUBMITTED.value: SubmissionStatus.SUBMITTED.value,
                OrganizationResponseEvent.SUBMISSION_RECEIPT_OBTAINED.value: SubmissionStatus.DELIVERY_CONFIRMED.value,
                OrganizationResponseEvent.ACKNOWLEDGEMENT_RECEIVED.value: SubmissionStatus.ACKNOWLEDGED.value,
                OrganizationResponseEvent.TRIAGE_INITIATED.value: SubmissionStatus.TRIAGED.value,
                OrganizationResponseEvent.ADDITIONAL_INFO_REQUESTED.value: SubmissionStatus.ADDITIONAL_INFO_REQUESTED.value,
                OrganizationResponseEvent.VULNERABILITY_ACCEPTED.value: SubmissionStatus.ACCEPTED.value,
                OrganizationResponseEvent.VULNERABILITY_REJECTED.value: SubmissionStatus.REJECTED.value,
                OrganizationResponseEvent.REMEDIATION_IN_PROGRESS.value: SubmissionStatus.UNDER_REMEDIATION.value,
                OrganizationResponseEvent.FIX_RELEASED.value: SubmissionStatus.FIX_PUBLISHED.value,
                OrganizationResponseEvent.RETEST_REQUESTED.value: SubmissionStatus.RETEST_COMPLETED.value,
                OrganizationResponseEvent.FIX_VERIFIED.value: SubmissionStatus.RESOLVED.value,
                OrganizationResponseEvent.DISCLOSURE_CLOSED.value: SubmissionStatus.CLOSED.value,
            }
            effective_status = event_status_map.get(ev_upper, sub.status)

        resp = SubmissionResponse(
            submission_id=sub.id,
            responder_name=responder_name or "Operator",
            response_date=now,
            message=message,
            status_update=effective_status,
            attachment_path=attachment_path,
            follow_up_due_at=follow_up_due_at,
            response_stage=ev_upper,
            remediation_notes=remediation_notes,
            evidence_hash=attachment_sha256,
            event_type=ev_upper,
            communication_channel=communication_channel or "EMAIL",
            contact_identifier=contact_identifier,
            attachment_sha256=attachment_sha256,
            operator_notes=operator_notes,
            verified_by_operator=verified_by_operator,
        )

        if ev_upper in (
            OrganizationResponseEvent.ACKNOWLEDGEMENT_RECEIVED.value,
            OrganizationResponseEvent.TRIAGE_INITIATED.value,
            OrganizationResponseEvent.VULNERABILITY_ACCEPTED.value,
        ):
            sub.is_acknowledged = True
            if not sub.acknowledged_at:
                sub.acknowledged_at = now

        if effective_status in (
            SubmissionStatus.RESOLVED.value,
            SubmissionStatus.CLOSED.value,
            OrganizationResponseEvent.FIX_VERIFIED.value,
            OrganizationResponseEvent.DISCLOSURE_CLOSED.value,
        ):
            sub.is_resolved = True
            if not sub.resolved_at:
                sub.resolved_at = now

        sub.status = effective_status
        db.add(resp)
        db.commit()
        db.refresh(resp)
        return resp

    @classmethod
    def record_reward_recognition(
        cls,
        db: Session,
        submission_id: str,
        reward_type: RewardType,
        monetary_amount: float = 0.0,
        currency: str = "USD",
        payment_status: PaymentStatus = PaymentStatus.PENDING,
        is_confirmed: bool = False,
        cve_id: Optional[str] = None,
        advisory_url: Optional[str] = None,
        payment_evidence_path: Optional[str] = None,
        payment_evidence_sha256: Optional[str] = None,
        swag_details: Optional[str] = None,
        hall_of_fame_url: Optional[str] = None,
        recognition_details: Optional[str] = None,
        reward_stage: str = "EXPECTED",
        transaction_reference: Optional[str] = None,
    ) -> RewardRecognition:
        """
        Phase AB Workstream H: Records verified or expected recognition strictly segregating unconfirmed amounts.
        Requires documentary evidence (screenshot, receipt, advisory, or HoF link) for CONFIRMED and RECEIVED.
        """
        sub = db.query(Submission).filter(Submission.id == submission_id).first()
        if not sub:
            raise ValueError(f"Submission {submission_id} not found")

        r_type_val = reward_type.value if hasattr(reward_type, "value") else str(reward_type)
        p_status_val = payment_status.value if hasattr(payment_status, "value") else str(payment_status)
        stage_val = reward_stage.upper()

        # Enforce documentary proof for CONFIRMED and RECEIVED
        has_documentary_proof = bool(
            payment_evidence_path
            or payment_evidence_sha256
            or hall_of_fame_url
            or advisory_url
            or cve_id
            or transaction_reference
        )

        if stage_val in ("CONFIRMED", "RECEIVED"):
            if not has_documentary_proof:
                raise ValueError(
                    f"Documentary evidence (payment receipt, transaction ref, HoF link, or CVE) is required "
                    f"to register a reward as {stage_val}. Speculative earnings are not permitted."
                )
            is_confirmed = True
        else:
            is_confirmed = False

        now = datetime.now(timezone.utc)
        reward = RewardRecognition(
            submission_id=sub.id,
            reward_type=r_type_val,
            monetary_amount=monetary_amount,
            currency=currency.upper(),
            payment_status=p_status_val,
            is_confirmed=is_confirmed,
            swag_details=swag_details,
            hall_of_fame_url=hall_of_fame_url,
            recognition_details=recognition_details,
            awarded_at=now,
            reward_stage=stage_val,
            transaction_reference=transaction_reference,
            cve_id=cve_id,
            advisory_url=advisory_url,
            payment_evidence_path=payment_evidence_path,
            payment_evidence_sha256=payment_evidence_sha256,
        )
        db.add(reward)
        db.commit()
        db.refresh(reward)
        return reward


