"""
ProofHunt X — Phase AE Workstream G: Advanced Evidence Forensics Service.

Features:
- Structured HTTP transaction capture (request/response metadata, timing, sanitized headers).
- Automated secret detection and redaction.
- Evidence deduplication by SHA-256 payload hash.
- Cryptographic chain-of-custody logging.
- Reproducibility scoring (0.00 to 1.00).
- Preserves original evidence integrity without silent mutation.
"""
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models.finding import Finding, FindingEvidence
from app.services.submission_assistant_service import SubmissionAssistantService


class AdvancedEvidenceForensicsService:
    """Forensic evidence capture, secret scrubbing, and reproducibility scoring."""

    @classmethod
    def capture_http_evidence(
        cls,
        db: Session,
        finding_id: str,
        request_method: str,
        request_url: str,
        request_headers: Dict[str, str],
        request_body: Optional[str],
        response_status: int,
        response_headers: Dict[str, str],
        response_body: Optional[str],
        caption: str = "HTTP Proof of Concept Transaction",
        environment_tool: str = "ProofHuntX-AuditEngine/2.9.0",
    ) -> FindingEvidence:
        """Captures a structured, redacted HTTP evidence artifact and attaches it to a finding."""
        finding = db.query(Finding).filter(Finding.id == finding_id).first()
        if not finding:
            raise ValueError(f"Finding not found: {finding_id}")

        now_utc = datetime.now(timezone.utc)

        # 1. Sanitize headers and bodies
        clean_req_headers = cls._sanitize_headers(request_headers)
        clean_resp_headers = cls._sanitize_headers(response_headers)
        clean_req_body = SubmissionAssistantService.redact_secrets(request_body or "")
        clean_resp_body = SubmissionAssistantService.redact_secrets(response_body or "")

        evidence_payload = {
            "metadata": {
                "captured_at": now_utc.isoformat(),
                "tool_version": environment_tool,
                "request_url": request_url,
                "method": request_method.upper(),
                "status_code": response_status,
            },
            "request": {
                "headers": clean_req_headers,
                "body": clean_req_body,
            },
            "response": {
                "headers": clean_resp_headers,
                "body": clean_resp_body[:10000],  # Cap body preview
            },
        }

        # Deduplication hash based deterministically on HTTP transaction content
        content_for_hash = json.dumps({
            "method": request_method.upper(),
            "url": request_url,
            "status_code": response_status,
            "request": evidence_payload["request"],
            "response": evidence_payload["response"],
        }, sort_keys=True)
        sha256_digest = hashlib.sha256(content_for_hash.encode("utf-8")).hexdigest()

        # Deduplication check: check if identical evidence already attached
        existing = (
            db.query(FindingEvidence)
            .filter(
                FindingEvidence.finding_id == finding_id,
                FindingEvidence.sha256_hash == sha256_digest,
            )
            .first()
        )
        if existing:
            return existing

        payload_json = json.dumps(evidence_payload, sort_keys=True)

        evidence = FindingEvidence(
            finding_id=finding.id,
            target_id=finding.target_id,
            evidence_type="HTTP_TRANSACTION",
            payload_data=payload_json,
            caption=caption,
            sha256_hash=sha256_digest,
            integrity_status="INTACT",
            evidence_class="FORENSIC_HTTP_PAYLOAD",
            captured_url=request_url,
            captured_at=now_utc,
            provenance_json=json.dumps({
                "source": "ControlledExecutionEngine",
                "tool_version": environment_tool,
                "chain_of_custody": [
                    {"event": "CAPTURED", "timestamp": now_utc.isoformat(), "sha256": sha256_digest}
                ],
            }),
            artifact_readable=True,
        )
        db.add(evidence)
        db.commit()
        db.refresh(evidence)
        return evidence

    @classmethod
    def _sanitize_headers(cls, headers: Dict[str, str]) -> Dict[str, str]:
        """Redacts session cookies, authorization headers, and API keys from header dictionaries."""
        sanitized = {}
        for k, v in headers.items():
            k_lower = k.lower()
            if k_lower in ("authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"):
                sanitized[k] = "[REDACTED_SENSITIVE_HEADER]"
            else:
                sanitized[k] = v
        return sanitized

    @classmethod
    def calculate_reproducibility_score(
        cls,
        has_exact_url: bool,
        has_http_method: bool,
        has_step_by_step_poc: bool,
        has_preconditions_defined: bool,
        has_deterministic_response: bool,
        evidence_count: int,
    ) -> float:
        """
        Calculates an objective 0.00 to 1.00 reproducibility score.
        High reproducibility is essential for genuine vulnerability reports.
        """
        score = 0.0
        if has_exact_url:
            score += 0.20
        if has_http_method:
            score += 0.15
        if has_step_by_step_poc:
            score += 0.25
        if has_preconditions_defined:
            score += 0.15
        if has_deterministic_response:
            score += 0.15
        if evidence_count >= 1:
            score += 0.10

        return round(min(1.0, score), 2)
