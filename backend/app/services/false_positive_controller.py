"""
ProofHunt X — False-Positive Controller Service.
Implements a strict 6-tier classification framework to prevent finding inflation,
distinguish security hardening recommendations from exploitable vulnerabilities,
and isolate informational observations and WAF challenge responses.
"""
from enum import Enum
from typing import Tuple, Dict, Any
from app.models import Finding


class IssueClassification(str, Enum):
    CONFIRMED_ISSUE = "Confirmed Issue"
    LIKELY_ISSUE = "Likely Issue"
    INFORMATIONAL_OBSERVATION = "Informational Observation"
    NEEDS_MANUAL_VERIFICATION = "Needs Manual Verification"
    FALSE_POSITIVE = "False Positive"
    UNABLE_TO_VERIFY = "Unable to Verify"


class FalsePositiveController:
    """Evaluates findings against strict empirical false-positive prevention rules."""

    @staticmethod
    def classify(finding: Finding) -> Tuple[IssueClassification, str]:
        """
        Classifies a finding into one of 6 strict verification tiers:
        - Confirmed Issue
        - Likely Issue
        - Informational Observation
        - Needs Manual Verification
        - False Positive
        - Unable to Verify
        """
        title = (finding.title or "").lower()
        desc = (finding.description or "").lower()
        cat = (finding.category or "").upper()

        # 1. False Positives
        if "403" in title and ("waf" in desc or "cloudflare" in desc or "akamai" in desc or "bot" in desc):
            return (
                IssueClassification.FALSE_POSITIVE,
                "HTTP 403 Forbidden is a security WAF bot-challenge or access mitigation, not an application defect."
            )
        if "operating hours" in title and any(k in desc for k in ["online", "portal", "cloud", "api", "24/7"]):
            return (
                IssueClassification.FALSE_POSITIVE,
                "Operating business hours do not apply to digital SaaS/cloud portals operating continuously."
            )

        # 2. Informational Observations
        if "target protected by web application firewall" in title or "waf challenge" in title:
            return (
                IssueClassification.INFORMATIONAL_OBSERVATION,
                "Target operates behind an active Web Application Firewall (WAF) or edge bot mitigation proxy."
            )
        if any(k in title for k in ["trust signal", "corporate trust", "cms fingerprint", "technology version"]):
            return (
                IssueClassification.INFORMATIONAL_OBSERVATION,
                "Informational attribution of corporate metadata or technology signature."
            )
        if "content-security-policy" in title or "csp" in title:
            return (
                IssueClassification.INFORMATIONAL_OBSERVATION,
                "Missing Content-Security-Policy header is a defensive hardening recommendation, not an active exploit on static content."
            )
        if "strict-transport-security" in title and "duration" in title:
            return (
                IssueClassification.INFORMATIONAL_OBSERVATION,
                "HSTS header is active; duration recommendation is an advisory hardening standard."
            )
        if "referrer-policy" in title:
            return (
                IssueClassification.INFORMATIONAL_OBSERVATION,
                "Referrer-Policy omission falls back to modern browser default 'strict-origin-when-cross-origin'."
            )
        if "x-frame-options" in title or "x-content-type-options" in title:
            return (
                IssueClassification.INFORMATIONAL_OBSERVATION,
                "Advisory defense-in-depth security header recommendation."
            )

        # 3. Confirmed Issues
        if any(k in title for k in ["404", "broken link", "broken navigation"]):
            return (
                IssueClassification.CONFIRMED_ISSUE,
                "Broken hyperlink returning HTTP 404/500 confirmed via automated network request."
            )
        if "alt" in title and "image" in title:
            return (
                IssueClassification.CONFIRMED_ISSUE,
                "Missing image alternative text directly violates WCAG 2.1 Success Criterion 1.1.1 (Non-text Content)."
            )
        if "missing or empty 'src'" in title:
            return (
                IssueClassification.CONFIRMED_ISSUE,
                "HTML <img> tag without valid source produces broken media rendering."
            )
        if "viewport" in title and "missing" in title:
            return (
                IssueClassification.CONFIRMED_ISSUE,
                "Missing viewport meta tag disables responsive mobile rendering."
            )
        if "lorem ipsum" in title:
            return (
                IssueClassification.CONFIRMED_ISSUE,
                "Unreplaced placeholder draft text detected on public page."
            )
        if "structured data" in title or "json-ld" in title:
            return (
                IssueClassification.CONFIRMED_ISSUE,
                "Direct syntax or Schema.org specification discrepancy detected in document structured data."
            )

        # 4. Likely Issues
        if "layout shift" in title or "blocking time" in title or "estimated_cls" in cat.lower() or "estimated_tbt" in cat.lower():
            return (
                IssueClassification.LIKELY_ISSUE,
                "Synthetic Core Web Vitals metric based on static DOM heuristics and element layout attributes."
            )
        if "outdated copyright" in title:
            return (
                IssueClassification.LIKELY_ISSUE,
                "Footer displays outdated copyright year indicating neglected site maintenance."
            )
        if "cookie consent banner" in title and "tracking active" in title:
            return (
                IssueClassification.LIKELY_ISSUE,
                "Third-party tracking telemetry executes prior to explicit user consent notice."
            )
        if "dom element count" in title:
            return (
                IssueClassification.LIKELY_ISSUE,
                "Excessive DOM node count (>1,400 elements) causes layout recalculation latency."
            )
        if "fixed-width" in title:
            return (
                IssueClassification.LIKELY_ISSUE,
                "Fixed inline CSS width causes horizontal viewport overflow on mobile screens."
            )

        # 5. Needs Manual Verification
        if "requires manual verification" in title or "rate-limited link" in title or any(
            code in title for code in ["http 403", "http 406", "http 429", "http 999"]
        ):
            return (
                IssueClassification.NEEDS_MANUAL_VERIFICATION,
                "Access-restricted or rate-limited HTTP status (403/406/429) cannot confirm a dead link without manual browser check."
            )
        if "potentially outdated" in title and any(srv in desc for srv in ["apache", "nginx", "banner-only"]):
            return (
                IssueClassification.NEEDS_MANUAL_VERIFICATION,
                "Passive HTTP Server banner version cannot confirm patch/backport status without manual version verification."
            )
        if "[" in title and "]" in title and any(k in title for k in ["exaggerated", "unverified", "hyperbolic"]):
            return (
                IssueClassification.NEEDS_MANUAL_VERIFICATION,
                "Marketing assertion requires independent authoritative audit documentation or survey methodology."
            )
        if "grievance officer" in title:
            return (
                IssueClassification.NEEDS_MANUAL_VERIFICATION,
                "Statutory Grievance Officer requirement under Indian IT Rules Rule 3(2) applies strictly to commercial intermediaries."
            )
        if ("privacy policy" in title and "missing" in title) or "check linked contact/legal" in title:
            return (
                IssueClassification.NEEDS_MANUAL_VERIFICATION,
                "Policy or business address disclosure may reside on linked /legal, /contact, or /about subpages."
            )

        # Default fallback
        return (
            IssueClassification.LIKELY_ISSUE,
            "Automated detector finding adhering to standardized domain criteria."
        )

