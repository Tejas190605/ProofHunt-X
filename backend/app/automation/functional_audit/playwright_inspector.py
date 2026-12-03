"""Playwright browser inspector for client-side JavaScript, responsive layout, images, and buttons."""
import logging
from typing import List, Dict, Any, Optional
from playwright.async_api import async_playwright, Page, Browser, Error as PlaywrightError

from app.automation.functional_audit.models import (
    FunctionalFindingDraft,
    FunctionalCategory,
    FunctionalAuditConfig,
)

logger = logging.getLogger(__name__)


class PlaywrightInspector:
    """Headless Chromium runtime inspector for live DOM, JS errors, overflow, and interactive checks."""

    def __init__(self, config: FunctionalAuditConfig):
        self.config = config

    async def inspect_pages(self, urls: List[str]) -> List[FunctionalFindingDraft]:
        """Launch headless Chromium and execute browser-level functional checks."""
        findings: List[FunctionalFindingDraft] = []
        if not urls:
            return findings

        # Limit Playwright interactive inspections to top pages to avoid excessive resource usage
        target_urls = urls[:min(len(urls), 10)]

        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(
                    headless=True,
                    args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
                )
                try:
                    for url in target_urls:
                        page_findings = await self._inspect_single_url(browser, url)
                        findings.extend(page_findings)
                finally:
                    await browser.close()
        except Exception as e:
            logger.warning("Playwright inspection failed to launch or run: %s", e)

        return findings

    async def _inspect_single_url(self, browser: Browser, url: str) -> List[FunctionalFindingDraft]:
        """Inspect a single URL in desktop and mobile viewports."""
        findings: List[FunctionalFindingDraft] = []
        js_errors: List[str] = []
        console_errors: List[str] = []

        context = await browser.new_context(
            viewport={"width": 1280, "height": 800},
            user_agent=self.config.user_agent,
        )
        page: Page = await context.new_page()

        # Wire up listeners for uncaught exceptions and console errors
        page.on("pageerror", lambda err: js_errors.append(str(err)))
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)

        try:
            # 1. Page Load & Unexpected Loading Failures (Module 16)
            try:
                resp = await page.goto(url, wait_until="load", timeout=int(self.config.timeout_seconds * 1000))
                await page.wait_for_timeout(500)  # Brief pause for initial hydration
            except PlaywrightError as pe:
                findings.append(FunctionalFindingDraft(
                    title="Unexpected Page Loading / Render Failure in Headless Browser",
                    description=f"Chromium engine failed to load or render page: {str(pe)}",
                    category=FunctionalCategory.PAGE_LOAD_FAILURE,
                    affected_url=url,
                    detection_method="Playwright Navigation Monitor",
                    severity="HIGH",
                    confidence_score=1.0,
                    reproduction_steps=f"1. Navigate to {url} in standard Chromium browser\n2. Page encounters load exception: {str(pe)}",
                    remediation_guidance="Inspect frontend scripts, heavy asset blocking, or server timeouts.",
                    raw_details={"error": str(pe)},
                ))
                await context.close()
                return findings

            # 2. JavaScript Runtime Errors (Module 08)
            if js_errors:
                unique_errors = list(set(js_errors))
                for err_msg in unique_errors[:3]:
                    findings.append(FunctionalFindingDraft(
                        title=f"Uncaught JavaScript Exception: {err_msg[:60]}",
                        description=f"Unhandled browser runtime script error occurred on page load: {err_msg}",
                        category=FunctionalCategory.JAVASCRIPT_ERROR,
                        affected_url=url,
                        detection_method="Browser window.onerror Listener",
                        severity="HIGH",
                        confidence_score=1.0,
                        reproduction_steps=f"1. Open {url} in browser\n2. Open DevTools Console\n3. Observe unhandled exception: {err_msg}",
                        remediation_guidance="Fix client-side JavaScript bug and wrap volatile operations in try/catch blocks.",
                        raw_details={"js_error": err_msg},
                    ))

            # 3. Broken Images (natural dimensions = 0) (Module 03)
            broken_images = await page.evaluate("""() => {
                const broken = [];
                document.querySelectorAll('img').forEach((img, idx) => {
                    const src = img.currentSrc || img.src || '';
                    if (!src || (img.complete && (img.naturalWidth === 0 || img.naturalHeight === 0))) {
                        // Ignore transparent tracking 1x1 pixels
                        const w = img.width || 0;
                        const h = img.height || 0;
                        if (w > 2 || h > 2 || (!w && !h)) {
                            broken.push({
                                src: src,
                                alt: img.alt || '',
                                selector: img.id ? `#${img.id}` : `img:nth-of-type(${idx+1})`
                            });
                        }
                    }
                });
                return broken;
            }""")

            for b_img in broken_images[:5]:
                findings.append(FunctionalFindingDraft(
                    title=f"Broken Image Rendering (Zero Natural Dimensions)",
                    description=f"Image element '{b_img.get('src')}' failed to render and has naturalWidth=0.",
                    category=FunctionalCategory.BROKEN_IMAGE,
                    affected_url=url,
                    component_selector=b_img.get("selector"),
                    detection_method="DOM Image Natural Dimensions Inspector",
                    severity="MEDIUM",
                    confidence_score=1.0,
                    reproduction_steps=f"1. Navigate to {url}\n2. Inspect element '{b_img.get('selector')}'\n3. Notice image fails to render pixels.",
                    remediation_guidance="Ensure target image asset is accessible and formatted in standard web format.",
                    raw_details=b_img,
                ))

            # 4. Broken Buttons & Dead Interactive Elements (Module 15)
            broken_buttons = await page.evaluate("""() => {
                const results = [];
                const buttons = document.querySelectorAll('button, [role="button"], input[type="button"]');
                buttons.forEach((btn, idx) => {
                    const text = btn.innerText || btn.getAttribute('aria-label') || btn.value || `Button[${idx}]`;
                    const hasClickAttr = btn.hasAttribute('onclick');
                    const onclickVal = btn.getAttribute('onclick') || '';
                    const isSubmitInForm = btn.type === 'submit' && btn.closest('form');
                    
                    // Dead javascript:void(0) or empty click
                    if (onclickVal.includes('void(0)') || onclickVal.trim() === '#') {
                        results.push({
                            text: text.slice(0, 40),
                            selector: btn.id ? `#${btn.id}` : `button:nth-of-type(${idx+1})`,
                            reason: 'Button onclick points to dead void(0) placeholder'
                        });
                    }
                });
                return results;
            }""")

            for b_btn in broken_buttons[:3]:
                findings.append(FunctionalFindingDraft(
                    title=f"Dead / Broken Interactive Button ({b_btn['text']})",
                    description=f"Button element has placeholder action ({b_btn['reason']}) with no functional handler.",
                    category=FunctionalCategory.BROKEN_BUTTON,
                    affected_url=url,
                    component_selector=b_btn.get("selector"),
                    detection_method="Interactive Element Action Inspector",
                    severity="LOW",
                    confidence_score=0.9,
                    reproduction_steps=f"1. Navigate to {url}\n2. Click button '{b_btn['text']}'\n3. Observe no action or response.",
                    remediation_guidance="Attach valid click handler or remove dummy placeholder button.",
                    raw_details=b_btn,
                ))

            # 5. Broken Search Inputs (Module 14)
            search_issues = await page.evaluate("""() => {
                const results = [];
                const searchInputs = document.querySelectorAll('input[type="search"], input[name="search"], input[name="q"]');
                searchInputs.forEach((input, idx) => {
                    const form = input.closest('form');
                    if (!form && !input.getAttribute('onkeydown') && !input.getAttribute('onchange')) {
                        results.push({
                            selector: input.id ? `#${input.id}` : `input[type="search"]:nth-of-type(${idx+1})`,
                            reason: 'Search input is outside any <form> and has no attached event handler'
                        });
                    }
                });
                return results;
            }""")

            for s_issue in search_issues:
                findings.append(FunctionalFindingDraft(
                    title="Non-Functional Search Input Field",
                    description=f"Search input field cannot submit queries: {s_issue['reason']}.",
                    category=FunctionalCategory.BROKEN_SEARCH,
                    affected_url=url,
                    component_selector=s_issue.get("selector"),
                    detection_method="Interactive Search Form Inspector",
                    severity="LOW",
                    confidence_score=0.9,
                    reproduction_steps=f"1. Open {url}\n2. Type query into search field '{s_issue.get('selector')}'\n3. Notice pressing Enter does not trigger search.",
                    remediation_guidance="Wrap search input in a form with action URL or attach JavaScript search event listener.",
                    raw_details=s_issue,
                ))

            # 6. Responsive Layout Overflow Test (Mobile 375x667) (Module 12)
            if self.config.check_responsive:
                await page.set_viewport_size({"width": 375, "height": 667})
                await page.wait_for_timeout(300)

                overflow_data = await page.evaluate("""() => {
                    const scrollW = document.documentElement.scrollWidth;
                    const clientW = window.innerWidth;
                    if (scrollW > clientW + 3) {
                        const culprits = [];
                        document.querySelectorAll('*').forEach((el) => {
                            const rect = el.getBoundingClientRect();
                            if (rect.right > clientW + 5 && rect.width > 20) {
                                culprits.push({
                                    tag: el.tagName.toLowerCase(),
                                    id: el.id || '',
                                    className: (el.className || '').toString().slice(0, 50),
                                    right: Math.round(rect.right),
                                    width: Math.round(rect.width)
                                });
                            }
                        });
                        return {
                            hasOverflow: true,
                            scrollWidth: scrollW,
                            clientWidth: clientW,
                            culprits: culprits.slice(0, 3)
                        };
                    }
                    return { hasOverflow: false };
                }""")

                if overflow_data.get("hasOverflow"):
                    findings.append(FunctionalFindingDraft(
                        title="Mobile Responsive Layout Horizontal Scrollbar Overflow",
                        description=f"Page width ({overflow_data['scrollWidth']}px) exceeds mobile viewport (375px), causing horizontal scrollbar.",
                        category=FunctionalCategory.RESPONSIVE_OVERFLOW,
                        affected_url=url,
                        detection_method="Mobile Viewport Scroll Dimension Analyzer",
                        severity="MEDIUM",
                        confidence_score=1.0,
                        reproduction_steps=f"1. Open {url} in mobile resolution (375x667)\n2. Observe page horizontally scrolls by {overflow_data['scrollWidth'] - overflow_data['clientWidth']}px.",
                        remediation_guidance="Apply 'max-width: 100%' and 'overflow-x: hidden' or fix wide elements on mobile viewports.",
                        raw_details=overflow_data,
                    ))

        except Exception as e:
            logger.debug("Page interactive check failed for %s: %s", url, e)
        finally:
            await context.close()

        return findings

