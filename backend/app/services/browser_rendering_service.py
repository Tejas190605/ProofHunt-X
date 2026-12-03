"""
ProofHunt X — Phase R / Workstream E: Deterministic Browser Rendering Engine Service.
Integrates Playwright Chromium for authorized client-side rendering, bounded network-idle
and DOM-stability waits, desktop (1280x800) & mobile (375x812) responsive overflow checks,
broken resource detection, valid PNG IHDR verification, and static vs. rendered diffing.
Strictly enforces private-IP / domain allowlists unless `allow_private_lab=True`.
"""
import re
import time
import uuid
import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError

from app.config import settings
from app.services.evidence_vault import EvidenceVaultService
from app.services.ssrf_protector import validate_url_safety, SSRFValidationError

logger = logging.getLogger("proofhuntx.browser_rendering")


class BrowserSecurityViolation(Exception):
    """Raised when navigation violates safe domain allowlists or private IP restrictions."""
    pass


class BrowserRenderingService:
    """
    Deterministic headless Playwright browser automation engine for SPA rendering,
    responsive viewport inspection, and verified PNG screenshot evidence capture.
    """

    DEFAULT_TIMEOUT_MS = 15000
    MAX_SCREENSHOT_DIMENSION = 4096
    DESKTOP_VIEWPORT = {"width": 1280, "height": 800}
    MOBILE_VIEWPORT = {"width": 375, "height": 812}

    @classmethod
    def get_screenshot_dir(cls, custom_dir: Optional[Path] = None, allow_private_lab: bool = False) -> Path:
        if custom_dir is not None:
            d = Path(custom_dir)
        elif allow_private_lab:
            d = Path(getattr(settings, "LAB_EVIDENCE_DIR", "data/lab_evidence")) / "screenshots"
        else:
            d = EvidenceVaultService.get_vault_root() / "screenshots"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @classmethod
    def is_domain_allowed(cls, target_url: str, allowed_domain: Optional[str] = None) -> bool:
        """
        Enforces strict domain allowlisting to prevent unauthorized redirects or SSRF.
        """
        if not allowed_domain:
            return True
        try:
            parsed = urlparse(target_url)
            host = (parsed.hostname or "").lower()
            allowed = allowed_domain.lower().strip()
            if ":" in allowed and not allowed.startswith("["):
                allowed = allowed.split(":", 1)[0]
            host_clean = re.sub(r"^www\.", "", host)
            allowed_clean = re.sub(r"^www\.", "", allowed)
            return host_clean == allowed_clean or host_clean.endswith("." + allowed_clean)
        except Exception:
            return False

    @classmethod
    def _wait_for_stable_dom(
        cls,
        page,
        wait_for_selector: Optional[str] = None,
        network_idle_timeout_ms: int = 2500,
        max_wait_ms: int = 4000,
    ) -> Dict[str, Any]:
        """Waits deterministically for network quiescence, optional selector, and DOM stability."""
        network_idle_reached = False
        try:
            page.wait_for_load_state("networkidle", timeout=network_idle_timeout_ms)
            network_idle_reached = True
        except PlaywrightTimeoutError:
            network_idle_reached = False

        selector_matched = None
        if wait_for_selector:
            try:
                page.wait_for_selector(wait_for_selector, timeout=min(3000, max_wait_ms))
                selector_matched = True
            except PlaywrightTimeoutError:
                selector_matched = False

        # Poll DOM signature twice in succession (min 400ms settle to catch short async hydration timers)
        deadline = time.perf_counter() + (max_wait_ms / 1000.0)
        prev_sig = None
        stable_polls = 0
        polls = 0
        while time.perf_counter() < deadline:
            polls += 1
            try:
                sig = page.evaluate(
                    """() => {
                        const nodes = document.querySelectorAll('*').length;
                        const txt = document.body ? document.body.innerText.trim().length : 0;
                        return nodes + ':' + txt;
                    }"""
                )
            except Exception:
                sig = None
            if sig is not None and sig == prev_sig and polls >= 3:
                stable_polls += 1
                if stable_polls >= 2:
                    break
            else:
                stable_polls = 0
            prev_sig = sig
            page.wait_for_timeout(200)

        return {
            "network_idle_reached": network_idle_reached,
            "selector_matched": selector_matched,
            "dom_stable": stable_polls >= 2,
            "stability_polls": polls,
        }

    @classmethod
    def render_page(
        cls,
        url: str,
        target_domain: Optional[str] = None,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
        capture_screenshot: bool = True,
        allow_private_lab: bool = False,
        viewport: Optional[Dict[str, int]] = None,
        wait_for_selector: Optional[str] = None,
        screenshot_dir: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """
        Renders a page using Playwright Chromium with strict safety constraints.
        Returns rendered DOM, validated PNG screenshot metadata, layout overflow telemetry,
        failed HTTP resources, a11y DOM checks, and performance timing.
        """
        if not allow_private_lab:
            try:
                validate_url_safety(url, require_resolvable=False)
            except SSRFValidationError as e:
                raise BrowserSecurityViolation(f"SSRF Protection Block: {e}")

        if target_domain and not cls.is_domain_allowed(url, target_domain):
            raise BrowserSecurityViolation(
                f"Security Policy Block: URL '{url}' outside authorized domain '{target_domain}'."
            )

        active_viewport = viewport or cls.DESKTOP_VIEWPORT
        vp_label = f"{active_viewport['width']}x{active_viewport['height']}"

        start_time = time.perf_counter()
        console_logs: List[Dict[str, str]] = []
        network_requests: List[Dict[str, Any]] = []
        failed_resources: List[Dict[str, Any]] = []
        response_info: Dict[str, Any] = {}
        screenshot_file_path: Optional[str] = None
        screenshot_sha256: Optional[str] = None
        png_validation: Dict[str, Any] = {}
        wait_telemetry: Dict[str, Any] = {}
        dom_telemetry: Dict[str, Any] = {}

        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                ],
            )
            context = browser.new_context(
                viewport=active_viewport,
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) ProofHuntX-BrowserVerifier/2.1.0 (Ethical Research)",
                ignore_https_errors=True,
            )
            page = context.new_page()
            page.set_default_timeout(timeout_ms)

            page.on("console", lambda msg: console_logs.append({
                "type": msg.type,
                "text": msg.text[:500],
            }))

            def handle_request_failed(req):
                failed_resources.append({
                    "url": req.url[:250],
                    "resource_type": req.resource_type,
                    "error": req.failure or "requestfailed",
                    "status": 0,
                })

            page.on("requestfailed", handle_request_failed)

            def handle_response(response):
                try:
                    if response.url == url or response.request.is_navigation_request():
                        response_info["status"] = response.status
                        response_info["headers"] = dict(response.headers)
                        response_info["url"] = response.url
                    network_requests.append({
                        "url": response.url[:250],
                        "status": response.status,
                        "content_type": response.headers.get("content-type", ""),
                    })
                    if response.status >= 400:
                        failed_resources.append({
                            "url": response.url[:250],
                            "resource_type": response.request.resource_type,
                            "status": response.status,
                            "error": f"HTTP {response.status}",
                        })
                except Exception:
                    pass

            page.on("response", handle_response)

            try:
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                wait_telemetry = cls._wait_for_stable_dom(
                    page,
                    wait_for_selector=wait_for_selector,
                )

                rendered_html = page.content()
                page_title = page.title()
                final_url = page.url

                # Live computed browser telemetry (horizontal overflow, a11y DOM checks)
                try:
                    dom_telemetry = page.evaluate(
                        """() => {
                            const docEl = document.documentElement;
                            const body = document.body;
                            const scrollWidth = Math.max(docEl ? docEl.scrollWidth : 0, body ? body.scrollWidth : 0);
                            const innerWidth = window.innerWidth || (docEl ? docEl.clientWidth : 0);
                            const imgsMissingAlt = Array.from(document.querySelectorAll('img')).filter(
                                img => !img.hasAttribute('alt')
                            ).length;
                            const inputs = Array.from(document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]):not([type="button"])'));
                            const unlabelledInputs = inputs.filter(inp => {
                                const id = inp.getAttribute('id');
                                const hasForLabel = id && document.querySelector('label[for="' + id + '"]');
                                const wrappedLabel = inp.closest('label');
                                const aria = inp.getAttribute('aria-label') || inp.getAttribute('aria-labelledby');
                                return !hasForLabel && !wrappedLabel && !aria;
                            }).length;
                            return {
                                scroll_width: scrollWidth,
                                viewport_width: innerWidth,
                                horizontal_overflow_px: Math.max(0, scrollWidth - innerWidth),
                                has_horizontal_overflow: scrollWidth > innerWidth,
                                imgs_missing_alt: imgsMissingAlt,
                                unlabelled_inputs: unlabelledInputs,
                                missing_lang_attr: !(docEl && docEl.getAttribute('lang')),
                                total_dom_elements: document.querySelectorAll('*').length,
                                rendered_links_count: document.querySelectorAll('a').length
                            };
                        }"""
                    )
                except Exception:
                    dom_telemetry = {}

                # Capture and strictly verify PNG screenshot
                if capture_screenshot:
                    dest_dir = cls.get_screenshot_dir(custom_dir=screenshot_dir, allow_private_lab=allow_private_lab)
                    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                    unique_suffix = uuid.uuid4().hex[:8]
                    domain_clean = re.sub(r"[^\w\-.]", "_", target_domain or urlparse(url).netloc or "target")
                    filename = f"screenshot_{domain_clean}_{vp_label}_{timestamp_str}_{unique_suffix}.png"
                    dest_path = dest_dir / filename

                    screenshot_bytes = page.screenshot(full_page=True, timeout=10000)
                    png_validation = EvidenceVaultService.validate_png_artifact(screenshot_bytes)
                    dest_path.write_bytes(screenshot_bytes)
                    screenshot_file_path = str(dest_path)
                    screenshot_sha256 = hashlib.sha256(screenshot_bytes).hexdigest()

            except PlaywrightTimeoutError as te:
                logger.warning("Browser navigation timeout on %s: %s", url, te)
                rendered_html = page.content() if page else ""
                page_title = page.title() if page else "Timeout"
                final_url = url
                response_info["status"] = 408
                response_info["error"] = f"Navigation Timeout ({timeout_ms}ms exceeded)"
            finally:
                context.close()
                browser.close()

        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

        return {
            "url": url,
            "final_url": final_url,
            "viewport": active_viewport,
            "viewport_label": vp_label,
            "page_title": page_title,
            "status_code": response_info.get("status", 200),
            "headers": response_info.get("headers", {}),
            "rendered_html": rendered_html,
            "duration_ms": duration_ms,
            "wait_telemetry": wait_telemetry,
            "dom_telemetry": dom_telemetry,
            "failed_resources": failed_resources,
            "screenshot_path": screenshot_file_path,
            "screenshot_sha256": screenshot_sha256,
            "png_validation": png_validation,
            "console_logs": console_logs[:50],
            "network_requests_count": len(network_requests),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    @classmethod
    def render_responsive_pair(
        cls,
        url: str,
        target_domain: Optional[str] = None,
        allow_private_lab: bool = False,
        screenshot_dir: Optional[Path] = None,
        capture_screenshot: bool = True,
    ) -> Dict[str, Any]:
        """Captures both Desktop (1280x800) and Mobile (375x812) browser telemetry."""
        desktop = cls.render_page(
            url=url,
            target_domain=target_domain,
            allow_private_lab=allow_private_lab,
            viewport=cls.DESKTOP_VIEWPORT,
            screenshot_dir=screenshot_dir,
            capture_screenshot=capture_screenshot,
        )
        mobile = cls.render_page(
            url=url,
            target_domain=target_domain,
            allow_private_lab=allow_private_lab,
            viewport=cls.MOBILE_VIEWPORT,
            screenshot_dir=screenshot_dir,
            capture_screenshot=capture_screenshot,
        )
        return {
            "url": url,
            "desktop": desktop,
            "mobile": mobile,
            "mobile_overflow_detected": bool(mobile.get("dom_telemetry", {}).get("has_horizontal_overflow")),
            "mobile_overflow_px": mobile.get("dom_telemetry", {}).get("horizontal_overflow_px", 0),
            "desktop_overflow_detected": bool(desktop.get("dom_telemetry", {}).get("has_horizontal_overflow")),
        }

    @classmethod
    def compare_static_vs_rendered(cls, static_html: str, rendered_html: str) -> Dict[str, Any]:
        """
        Compares initial static HTML against post-hydration rendered DOM.
        Detects client-side rendering limitations and JavaScript-injected elements.
        """
        static_soup = BeautifulSoup(static_html or "", "html.parser")
        rendered_soup = BeautifulSoup(rendered_html or "", "html.parser")

        static_elements = len(static_soup.find_all())
        rendered_elements = len(rendered_soup.find_all())
        element_delta = rendered_elements - static_elements

        static_links = len(static_soup.find_all("a"))
        rendered_links = len(rendered_soup.find_all("a"))
        injected_links = max(0, rendered_links - static_links)

        static_scripts = len(static_soup.find_all("script"))
        rendered_scripts = len(rendered_soup.find_all("script"))

        static_forms = len(static_soup.find_all("form"))
        rendered_forms = len(rendered_soup.find_all("form"))

        static_text_len = len(static_soup.get_text(strip=True))
        rendered_text_len = len(rendered_soup.get_text(strip=True))

        is_csr = False
        limitations = []

        if (static_elements <= 10 and rendered_elements > static_elements) or (static_elements < 25 and rendered_elements > 50):
            is_csr = True
            limitations.append("Initial HTML payload is a minimal shell; content depends on client-side JS / Single-Page Application (SPA).")

        if static_text_len < 100 and rendered_text_len > 200:
            is_csr = True
            limitations.append("Text content is dynamically populated after client-side hydration.")

        if not static_soup.find("meta", {"name": "viewport"}) and rendered_soup.find("meta", {"name": "viewport"}):
            limitations.append("Viewport meta tag was dynamically injected via JavaScript.")

        if not static_soup.find("title") and rendered_soup.find("title"):
            limitations.append("Page title was dynamically set via document.title.")

        if (element_delta >= 5 and rendered_text_len >= max(200, static_text_len * 2)) or injected_links >= 2:
            is_csr = True
            limitations.append(
                f"Client-side hydration expanded rendered DOM (+{element_delta} elements, +{injected_links} links, {static_text_len}->{rendered_text_len} text chars)."
            )

        return {
            "static_element_count": static_elements,
            "rendered_element_count": rendered_elements,
            "element_delta": element_delta,
            "is_client_side_rendered": is_csr,
            "static_links_count": static_links,
            "rendered_links_count": rendered_links,
            "injected_links_count": injected_links,
            "static_scripts_count": static_scripts,
            "rendered_scripts_count": rendered_scripts,
            "static_forms_count": static_forms,
            "rendered_forms_count": rendered_forms,
            "static_text_length": static_text_len,
            "rendered_text_length": rendered_text_len,
            "limitations_detected": limitations,
        }
