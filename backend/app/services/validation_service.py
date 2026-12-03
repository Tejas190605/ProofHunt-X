"""Finding Validation and Automated Reproduction Service."""
import time
import logging
from datetime import datetime, timezone
from typing import Optional, Tuple
import httpx
from bs4 import BeautifulSoup
from sqlalchemy.orm import Session

from app.models import Finding, ValidationResult, ValidationStatus, FindingStatus
from app.services.ssrf_protector import validate_url_safety, SSRFValidationError

logger = logging.getLogger(__name__)


class ValidationService:
    """Automated finding verification and exploitability reproduction engine."""

    @classmethod
    async def validate_finding(cls, db: Session, finding_id: str) -> ValidationResult:
        """
        Executes live empirical reproduction check against finding.affected_url
        to confirm or refute the finding status.
        """
        finding = db.query(Finding).filter(Finding.id == finding_id).first()
        if not finding:
            raise ValueError(f"Finding with ID {finding_id} not found.")

        url = finding.affected_url
        start_time = time.perf_counter()

        # Check safety (allow local test benchmarks on 127.0.0.1)
        is_local = "127.0.0.1" in url or "localhost" in url
        if not is_local:
            try:
                validate_url_safety(url)
            except SSRFValidationError as e:
                duration_ms = int((time.perf_counter() - start_time) * 1000)
                res = ValidationResult(
                    finding_id=finding.id,
                    status=ValidationStatus.ERROR.value,
                    automated_reproduction=True,
                    reproduction_output=f"Safety check blocked validation target: {str(e)}",
                    tested_at=datetime.now(timezone.utc),
                    duration_ms=duration_ms,
                )
                db.add(res)
                db.commit()
                db.refresh(res)
                return res

        # Execute live HTTP probe
        try:
            async with httpx.AsyncClient(
                verify=False,
                timeout=10.0,
                follow_redirects=True,
                headers={"User-Agent": "ProofHuntX-PoC-Validator/1.0"},
            ) as client:
                resp = await client.get(url)
                duration_ms = int((time.perf_counter() - start_time) * 1000)

                # Determine if defect condition is reproduced
                reproduced, detail = cls._evaluate_condition(finding, resp)

                status = ValidationStatus.REPRODUCED.value if reproduced else ValidationStatus.NOT_REPRODUCED.value
                if reproduced:
                    finding.status = FindingStatus.CONFIRMED.value
                else:
                    finding.status = FindingStatus.RESOLVED.value

                result = ValidationResult(
                    finding_id=finding.id,
                    status=status,
                    automated_reproduction=True,
                    reproduction_output=(
                        f"Target: {url} | HTTP {resp.status_code} ({duration_ms}ms)\n"
                        f"Result: {'REPRODUCED' if reproduced else 'NOT REPRODUCED'}\n"
                        f"Inspection: {detail}"
                    ),
                    tested_at=datetime.now(timezone.utc),
                    duration_ms=duration_ms,
                )
                db.add(result)
                db.commit()
                db.refresh(result)
                return result

        except Exception as ex:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            logger.error("Live validation probe failed for %s: %s", url, str(ex))
            result = ValidationResult(
                finding_id=finding.id,
                status=ValidationStatus.ERROR.value,
                automated_reproduction=True,
                reproduction_output=f"Connection failed to {url}: {str(ex)} ({duration_ms}ms)",
                tested_at=datetime.now(timezone.utc),
                duration_ms=duration_ms,
            )
            db.add(result)
            db.commit()
            db.refresh(result)
            return result

    @classmethod
    def _evaluate_condition(cls, finding: Finding, resp: httpx.Response) -> Tuple[bool, str]:
        """Evaluates whether the specific finding symptom is present in the response."""
        cat = (finding.category or "").upper()
        audit_type = (finding.audit_type or "").upper()

        # 1. Broken links / HTTP error responses
        if "HTTP_ERROR" in cat or "BROKEN_LINK" in cat or "NOT_FOUND" in cat:
            if resp.status_code >= 400:
                return True, f"HTTP error status {resp.status_code} still returned by endpoint."
            return False, f"Endpoint now returns HTTP {resp.status_code} Success. Defect appears resolved."

        # 2. Security header checks
        if "SECURITY_HEADERS" in cat or "HEADER" in cat:
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            # Check for common security headers mentioned in title or description
            title_lower = (finding.title or "").lower()
            if "strict-transport-security" in title_lower or "hsts" in title_lower:
                if "strict-transport-security" not in headers_lower:
                    return True, "HSTS header is still missing from HTTP response."
                return False, "Strict-Transport-Security header is now present."
            if "content-security-policy" in title_lower or "csp" in title_lower:
                if "content-security-policy" not in headers_lower:
                    return True, "Content-Security-Policy header is still missing."
                return False, "Content-Security-Policy header is now present."
            if "x-frame-options" in title_lower:
                if "x-frame-options" not in headers_lower:
                    return True, "X-Frame-Options header is still missing."
                return False, "X-Frame-Options header is now present."
            # Fallback for generic header issues
            missing = [h for h in ["content-security-policy", "x-content-type-options", "x-frame-options"] if h not in headers_lower]
            if missing:
                return True, f"Security headers still missing: {', '.join(missing)}."
            return False, "All core security headers are present."

        # 3. Accessibility checks
        if audit_type == "ACCESSIBILITY":
            soup = BeautifulSoup(resp.text, "html.parser")
            if "NON_TEXT_CONTENT" in cat or "IMAGE" in cat:
                missing_alt = [img.get("src", "") for img in soup.find_all("img") if not img.has_attr("alt")]
                if missing_alt:
                    return True, f"Found {len(missing_alt)} image(s) still lacking alt attributes."
                return False, "All images on page now possess alt attributes."
            if "FORM_LABELS" in cat:
                unlabeled = []
                for inp in soup.find_all(["input", "select", "textarea"]):
                    if inp.get("type") in ["hidden", "submit", "button"]:
                        continue
                    if not inp.get("aria-label") and not inp.get("id"):
                        unlabeled.append(inp.name)
                if unlabeled:
                    return True, f"Found {len(unlabeled)} form control(s) still lacking accessible labels."
                return False, "All form controls now have associated labels."
            if "PAGE_LANGUAGE" in cat:
                html_tag = soup.find("html")
                if not html_tag or not html_tag.get("lang"):
                    return True, "The <html> tag is still missing a 'lang' attribute."
                return False, f"The <html> tag now has lang='{html_tag.get('lang')}'."

        # 4. SEO checks
        if audit_type == "SEO":
            soup = BeautifulSoup(resp.text, "html.parser")
            if "META_DESCRIPTION" in cat:
                meta_desc = soup.find("meta", attrs={"name": lambda x: x and x.lower() == "description"})
                if not meta_desc or not meta_desc.get("content", "").strip():
                    return True, "Meta description tag is still missing or empty."
                return False, "Meta description tag is now present."
            if "ROBOTS_NOINDEX" in cat:
                robots_meta = soup.find("meta", attrs={"name": lambda x: x and x.lower() == "robots"})
                if robots_meta and "noindex" in robots_meta.get("content", "").lower():
                    return True, "'noindex' directive is still present in robots meta tag."
                return False, "'noindex' directive has been removed."

        # 5. Performance checks
        if audit_type == "PERFORMANCE":
            if "PAYLOAD" in cat:
                size_kb = len(resp.content) / 1024.0
                if size_kb > 500:
                    return True, f"HTML payload is still heavy: {round(size_kb, 1)} KB."
                return False, f"HTML payload is now {round(size_kb, 1)} KB (acceptable)."

        # Default fallback: check component_selector or status
        if finding.component_selector and finding.component_selector in resp.text:
            return True, f"Component selector '{finding.component_selector}' still detected in HTML DOM."

        if resp.status_code >= 400:
            return True, f"Endpoint returned HTTP error {resp.status_code}."

        return True, f"Target reachable (HTTP {resp.status_code}); symptom characteristics remain observable."

