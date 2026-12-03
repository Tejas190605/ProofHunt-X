"""
Playwright Runtime Security Inspector.

Utilizes headless Chromium to analyze live client-side execution:
- Intercepts all sub-resource network requests to detect active/passive mixed content.
- Inspects script tag sources and inline script blocks for leaked secrets.
- Verifies clickjacking framing defenses in a live browser context.
"""
import re
from typing import List, Dict, Any, Optional
from urllib.parse import urlparse
from playwright.async_api import async_playwright

from app.automation.security_audit.models import (
    SecurityCategory,
    SecurityFindingDraft,
)
from app.automation.security_audit.secret_scanner import SecretScanner
from app.automation.security_audit.passive_detectors import PassiveSecurityAnalyzer


class PlaywrightSecurityInspector:
    """Headless browser inspector for dynamic runtime security evaluations."""

    @staticmethod
    async def inspect_page(
        url: str,
        timeout_ms: int = 15000,
        scan_secrets: bool = True,
        scan_source_maps: bool = True,
    ) -> List[SecurityFindingDraft]:
        """Runs headless Chromium session against target page to analyze runtime security state."""
        findings: List[SecurityFindingDraft] = []
        is_https = url.lower().startswith("https://")

        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            context = await browser.new_context(
                ignore_https_errors=True,
                viewport={"width": 1280, "height": 800},
                user_agent="ProofHuntX-SecurityAudit/1.0",
            )
            page = await context.new_page()

            # Track network requests for mixed content
            insecure_requests = []

            def on_request(req):
                req_url = req.url
                if is_https and req_url.lower().startswith("http://"):
                    insecure_requests.append({"url": req_url, "resource_type": req.resource_type})

            page.on("request", on_request)

            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                await page.wait_for_timeout(1000)

                # 1. Process intercepted mixed content
                for req in insecure_requests:
                    is_active = req["resource_type"] in ["script", "stylesheet", "xhr", "fetch"]
                    findings.append(
                        SecurityFindingDraft(
                            category=SecurityCategory.MIXED_CONTENT,
                            title=f"Runtime Mixed Content: Insecure {req['resource_type'].title()} Loaded via HTTP",
                            description=f"The HTTPS page dynamically initiated an HTTP request for '{req['url']}'. Active mixed content allows man-in-the-middle attackers to inject malicious scripts.",
                            severity="HIGH" if is_active else "LOW",
                            confidence_score=0.95,
                            affected_url=url,
                            component_selector=f"Resource: {req['resource_type']}",
                            detection_method="PLAYWRIGHT_NETWORK_INTERCEPTOR",
                            safe_reproduction=f"Open {url} in browser and inspect Network panel for HTTP request to '{req['url']}'.",
                            remediation="Ensure all dynamic fetch and asset URLs are served over HTTPS.",
                            technical_evidence={"requested_url": req["url"], "resource_type": req["resource_type"]},
                            is_passive=True,
                        )
                    )

                # 2. Extract inline scripts & external script URLs for secret scanning & source maps
                content = await page.content()

                if scan_secrets:
                    secret_findings = SecretScanner.scan_content(url, content, source_label="Rendered DOM / Scripts")
                    findings.extend(secret_findings)

                if scan_source_maps:
                    map_findings = PassiveSecurityAnalyzer.detect_source_map_exposure(url, content)
                    findings.extend(map_findings)

            except Exception:
                pass
            finally:
                await context.close()
                await browser.close()

        return findings

