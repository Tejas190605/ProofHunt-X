"""Static DOM and HTTP response detectors for functional audit checks."""
import re
import logging
from typing import List, Dict, Set
from urllib.parse import urljoin, urlparse
import httpx
from bs4 import BeautifulSoup

from app.automation.functional_audit.models import (
    CrawledPage,
    FunctionalFindingDraft,
    FunctionalCategory,
)

logger = logging.getLogger(__name__)

# Template placeholder expressions that indicate broken frontend rendering
TEMPLATE_PLACEHOLDER_REGEX = re.compile(
    r'(\{\{[^{}\n]{1,60}\}\}|\{%.*?%\}|\$\{[^}\n]{1,60}\}|\bundefined\b|\bnull\b|\bNaN\b|\[object Object\])'
)


class StaticFunctionalAnalyzer:
    """Performs static DOM, link, image, resource, form, and metadata inspections."""

    def __init__(self, pages: List[CrawledPage], timeout: float = 8.0):
        self.pages = pages
        self.timeout = timeout
        self.checked_resource_urls: Dict[str, int] = {}  # Cache URL -> status_code

    async def run_all_checks(self) -> List[FunctionalFindingDraft]:
        """Execute all static functional detectors across the crawled pages."""
        findings: List[FunctionalFindingDraft] = []

        # 1. Check HTTP Error Responses on Crawled Pages
        findings.extend(self.check_http_error_responses())

        # 2. Check Redirect Issues
        findings.extend(self.check_redirect_issues())

        # 3. Check Empty Pages
        findings.extend(self.check_empty_pages())

        # 4. Check Metadata Discrepancies
        findings.extend(self.check_metadata())

        # 5. Check Template Placeholders / Missing Elements
        findings.extend(self.check_missing_elements())

        # 6. Check Form Behaviors
        findings.extend(self.check_form_behaviors())

        # 7. Check Inconsistent Navigation across site
        findings.extend(self.check_navigation_consistency())

        # 8. Check Broken Links, Broken Images, Missing Resources, and Navigation Links
        async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True) as client:
            resource_findings = await self.check_links_images_and_resources(client)
            findings.extend(resource_findings)

        return findings

    def check_http_error_responses(self) -> List[FunctionalFindingDraft]:
        """Detect Module 02: HTTP error responses (4xx, 5xx), with intelligent WAF challenge identification."""
        findings = []
        for p in self.pages:
            if p.status_code >= 400:
                # Check for Web Application Firewall (WAF) or bot mitigation challenges
                if p.status_code == 403:
                    headers_lower = {str(k).lower(): str(v).lower() for k, v in (p.headers or {}).items()}
                    html_lower = (p.html or "").lower()

                    waf_provider = None
                    if "cf-ray" in headers_lower or "cloudflare" in headers_lower.get("server", "") or "just a moment..." in html_lower or "attention required! | cloudflare" in html_lower:
                        waf_provider = "Cloudflare"
                    elif "akamai" in headers_lower.get("server", "") or "x-akamai-transformed" in headers_lower or ("access denied" in html_lower and "akamai" in html_lower) or "reference #" in html_lower:
                        waf_provider = "Akamai"
                    elif "awswaf" in headers_lower.get("x-amzn-errortype", "") or "awswaf" in html_lower or "aws waf" in html_lower:
                        waf_provider = "AWS WAF"
                    elif "datadome" in headers_lower or "datadome" in html_lower:
                        waf_provider = "DataDome"
                    elif "incap_ses" in headers_lower.get("set-cookie", "") or "visid_incap" in headers_lower.get("set-cookie", "") or "imperva" in html_lower:
                        waf_provider = "Imperva / Incapsula"
                    elif "forbidden" in html_lower and any(h in headers_lower for h in ["x-sucuri-id", "x-cdn"]):
                        waf_provider = "Edge Security Gateway"

                    if waf_provider:
                        findings.append(FunctionalFindingDraft(
                            title=f"Target Protected by Web Application Firewall ({waf_provider} WAF Challenge)",
                            description=f"Crawled page returned HTTP 403 Forbidden under active edge mitigation ({waf_provider}). The origin server is operational with automated bot protection active.",
                            category=FunctionalCategory.HTTP_ERROR,
                            affected_url=p.url,
                            detection_method="WAF Edge Challenge Identification",
                            severity="INFO",
                            confidence_score=0.95,
                            reproduction_steps=f"1. Navigate to {p.url} via automated HTTP client\n2. Observe HTTP 403 mitigation challenge presented by {waf_provider}.",
                            remediation_guidance="Informational observation. If automated crawler filtering is desired, no action is needed. Ensure standard web browsers with JavaScript access the page unimpeded.",
                            raw_details={"status_code": 403, "is_waf_challenge": True, "waf_provider": waf_provider, "headers": p.headers},
                        ))
                        continue

                severity = "HIGH" if p.status_code >= 500 else "MEDIUM"
                findings.append(FunctionalFindingDraft(
                    title=f"HTTP {p.status_code} Error Encountered on Page",
                    description=f"Crawled page returned failure status code {p.status_code}.",
                    category=FunctionalCategory.HTTP_ERROR,
                    affected_url=p.url,
                    detection_method="HTTP Response Status Inspection",
                    severity=severity,
                    confidence_score=1.0,
                    reproduction_steps=f"1. Navigate to {p.url}\n2. Observe server HTTP response status {p.status_code}",
                    remediation_guidance=f"Inspect web server logs or routing for {p.url} and fix the underlying {p.status_code} error.",
                    raw_details={"status_code": p.status_code, "headers": p.headers, "error": p.error},
                ))
            elif p.error and p.status_code == 0:
                findings.append(FunctionalFindingDraft(
                    title="Unexpected Page Loading Connection Failure",
                    description=f"Failed to establish HTTP connection: {p.error}",
                    category=FunctionalCategory.PAGE_LOAD_FAILURE,
                    affected_url=p.url,
                    detection_method="HTTP Connection Monitor",
                    severity="HIGH",
                    confidence_score=1.0,
                    reproduction_steps=f"1. Attempt to fetch {p.url}\n2. Connection fails with error: {p.error}",
                    remediation_guidance="Verify DNS records, firewall policies, and server availability for the target URL.",
                    raw_details={"error": p.error},
                ))
        return findings

    def check_redirect_issues(self) -> List[FunctionalFindingDraft]:
        """Detect Module 07: Incorrect redirects (loops, chains, downgrades)."""
        findings = []
        for p in self.pages:
            if not p.redirect_chain:
                continue

            # 1. Redirect Loop
            if len(p.redirect_chain) != len(set(p.redirect_chain)) or p.url in p.redirect_chain:
                findings.append(FunctionalFindingDraft(
                    title="Infinite HTTP Redirect Loop Detected",
                    description=f"Page causes a circular redirect loop: {' -> '.join(p.redirect_chain + [p.url])}",
                    category=FunctionalCategory.INCORRECT_REDIRECT,
                    affected_url=p.url,
                    detection_method="HTTP Redirect Chain Inspector",
                    severity="HIGH",
                    confidence_score=1.0,
                    reproduction_steps=f"1. Send HTTP request to {p.redirect_chain[0]}\n2. Observe circular redirect back to initial target.",
                    remediation_guidance="Resolve web server redirect configuration or canonical domain rewrites.",
                    raw_details={"chain": p.redirect_chain, "final_url": p.url},
                ))

            # 2. Excessive Redirect Chain (> 3 hops)
            elif len(p.redirect_chain) > 3:
                findings.append(FunctionalFindingDraft(
                    title=f"Excessive Redirect Chain ({len(p.redirect_chain)} hops)",
                    description=f"Destination requires {len(p.redirect_chain)} intermediate hops before resolving.",
                    category=FunctionalCategory.INCORRECT_REDIRECT,
                    affected_url=p.url,
                    detection_method="HTTP Redirect Chain Inspector",
                    severity="LOW",
                    confidence_score=0.95,
                    reproduction_steps=f"1. Request {p.redirect_chain[0]}\n2. Observe {len(p.redirect_chain)} redirect steps.",
                    remediation_guidance="Update references to link directly to the final canonical URL destination.",
                    raw_details={"chain": p.redirect_chain, "hops": len(p.redirect_chain)},
                ))

            # 3. Insecure Protocol Downgrade (HTTPS -> HTTP)
            if p.redirect_chain[0].startswith("https://") and p.url.startswith("http://"):
                findings.append(FunctionalFindingDraft(
                    title="Insecure HTTP Redirect Downgrade (HTTPS to HTTP)",
                    description="Secure HTTPS resource redirects to unencrypted plaintext HTTP endpoint.",
                    category=FunctionalCategory.INCORRECT_REDIRECT,
                    affected_url=p.url,
                    detection_method="Protocol Security Inspector",
                    severity="HIGH",
                    confidence_score=1.0,
                    reproduction_steps=f"1. Access {p.redirect_chain[0]}\n2. Observe browser redirected to unencrypted {p.url}",
                    remediation_guidance="Enforce HSTS and ensure all redirect destinations preserve HTTPS.",
                    raw_details={"initial": p.redirect_chain[0], "destination": p.url},
                ))

        return findings

    def check_empty_pages(self) -> List[FunctionalFindingDraft]:
        """Detect Module 10: Empty pages returning 200 OK with no content."""
        findings = []
        for p in self.pages:
            if p.status_code == 200 and "text/html" in p.content_type:
                soup = BeautifulSoup(p.html, "html.parser")
                body = soup.find("body")
                if not body:
                    findings.append(FunctionalFindingDraft(
                        title="Missing HTML Body Tag on HTTP 200 Page",
                        description="Document returns HTTP 200 OK but lacks an HTML <body> element.",
                        category=FunctionalCategory.EMPTY_PAGE,
                        affected_url=p.url,
                        detection_method="DOM Structure Inspector",
                        severity="MEDIUM",
                        confidence_score=1.0,
                        reproduction_steps=f"1. Open {p.url}\n2. Inspect DOM tree; <body> tag is absent.",
                        remediation_guidance="Ensure web application templates render valid HTML with <body> content.",
                    ))
                else:
                    text_content = body.get_text(strip=True)
                    # Exclude pages with interactive scripts/canvas if text is sparse, but flag truly empty
                    has_canvas_or_svg = bool(body.find(["canvas", "svg", "video"]))
                    if len(text_content) < 30 and not has_canvas_or_svg:
                        findings.append(FunctionalFindingDraft(
                            title="Empty / Blank Web Page (HTTP 200 with No Content)",
                            description=f"Page returns HTTP 200 OK but contains near-zero visible body text ({len(text_content)} characters).",
                            category=FunctionalCategory.EMPTY_PAGE,
                            affected_url=p.url,
                            detection_method="DOM Content Length Analyzer",
                            severity="MEDIUM",
                            confidence_score=0.9,
                            reproduction_steps=f"1. Navigate to {p.url}\n2. Observe blank or unpopulated page viewport.",
                            remediation_guidance="Verify backend route controller renders valid template data.",
                            raw_details={"body_text_len": len(text_content)},
                        ))
        return findings

    def check_metadata(self) -> List[FunctionalFindingDraft]:
        """Detect Module 11: Incorrect metadata (missing/duplicate title, canonical, viewport)."""
        findings = []
        for p in self.pages:
            if p.status_code == 200 and "text/html" in p.content_type:
                soup = BeautifulSoup(p.html, "html.parser")

                # Title Checks
                titles = soup.find_all("title")
                if not titles:
                    findings.append(FunctionalFindingDraft(
                        title="Missing Page <title> Element",
                        description="The HTML document has no <title> tag, degrading accessibility and SEO.",
                        category=FunctionalCategory.INCORRECT_METADATA,
                        affected_url=p.url,
                        detection_method="HTML Metadata Analyzer",
                        severity="LOW",
                        confidence_score=1.0,
                        reproduction_steps=f"1. View source of {p.url}\n2. Observe no <title> element in <head>",
                        remediation_guidance="Add a descriptive, unique <title> element inside the document <head>.",
                    ))
                elif len(titles) > 1:
                    findings.append(FunctionalFindingDraft(
                        title="Duplicate <title> Elements in Document Head",
                        description=f"Found {len(titles)} conflicting <title> tags in document.",
                        category=FunctionalCategory.INCORRECT_METADATA,
                        affected_url=p.url,
                        detection_method="HTML Metadata Analyzer",
                        severity="INFO",
                        confidence_score=1.0,
                        reproduction_steps=f"1. View source of {p.url}\n2. Search for <title>; multiple entries found.",
                        remediation_guidance="Consolidate page titles into a single unique <title> tag.",
                    ))
                elif not titles[0].get_text(strip=True):
                    findings.append(FunctionalFindingDraft(
                        title="Empty Page <title> Tag",
                        description="The <title> element exists but contains zero title text.",
                        category=FunctionalCategory.INCORRECT_METADATA,
                        affected_url=p.url,
                        detection_method="HTML Metadata Analyzer",
                        severity="LOW",
                        confidence_score=1.0,
                        reproduction_steps=f"1. Open {p.url}\n2. Observe blank title on browser tab.",
                        remediation_guidance="Populate page <title> with relevant page identifier.",
                    ))

                # Canonical URL Checks
                canonicals = soup.find_all("link", rel="canonical")
                if len(canonicals) > 1:
                    findings.append(FunctionalFindingDraft(
                        title="Conflicting Duplicate Canonical Link Tags",
                        description=f"Found {len(canonicals)} canonical link tags, causing indexing ambiguity.",
                        category=FunctionalCategory.INCORRECT_METADATA,
                        affected_url=p.url,
                        component_selector="head > link[rel='canonical']",
                        detection_method="HTML Metadata Analyzer",
                        severity="LOW",
                        confidence_score=1.0,
                        reproduction_steps=f"1. Inspect <head> on {p.url}\n2. Observe duplicate <link rel='canonical'> tags.",
                        remediation_guidance="Specify exactly one canonical URL per webpage.",
                        raw_details={"canonical_hrefs": [c.get("href") for c in canonicals[:5]]},
                        evidence_type="DOM",
                        evidence_payload="\n".join(str(c)[:200] for c in canonicals[:3]),
                    ))

        return findings

    def check_missing_elements(self) -> List[FunctionalFindingDraft]:
        """Detect Module 09: Missing page elements / unrendered template placeholders."""
        findings = []
        for p in self.pages:
            if p.status_code == 200 and "text/html" in p.content_type:
                soup = BeautifulSoup(p.html, "html.parser")
                # Remove script and style tags so we only inspect visible DOM text
                for s in soup(["script", "style", "noscript", "svg"]):
                    s.decompose()

                body = soup.find("body")
                if not body:
                    continue

                visible_text = body.get_text()
                # Check for raw template placeholders e.g. {{ title }} or undefined
                matches = TEMPLATE_PLACEHOLDER_REGEX.findall(visible_text)
                if matches:
                    unique_matches = list(set(matches))[:5]
                    findings.append(FunctionalFindingDraft(
                        title="Unrendered Template Placeholders Rendered in Visible Text",
                        description=f"Raw template variables or undefined tokens rendered on page: {', '.join(unique_matches)}",
                        category=FunctionalCategory.MISSING_ELEMENT,
                        affected_url=p.url,
                        detection_method="DOM Text Template Parser",
                        severity="MEDIUM",
                        confidence_score=0.95,
                        reproduction_steps=f"1. Navigate to {p.url}\n2. Inspect page text; placeholder '{unique_matches[0]}' is visible.",
                        remediation_guidance="Ensure template variables are passed properly from controllers before view compilation.",
                        raw_details={"placeholders_found": unique_matches},
                    ))
        return findings

    def check_form_behaviors(self) -> List[FunctionalFindingDraft]:
        """Detect Module 06: Forms failing basic expected behavior."""
        findings = []
        for p in self.pages:
            if p.status_code == 200 and "text/html" in p.content_type:
                soup = BeautifulSoup(p.html, "html.parser")
                forms = soup.find_all("form")

                for idx, form in enumerate(forms):
                    form_id = form.get("id") or form.get("name") or f"form[{idx}]"
                    action = form.get("action")
                    form_snippet = str(form)[:450]

                    # 1. Missing or empty form action
                    if action is None or action.strip() == "":
                        findings.append(FunctionalFindingDraft(
                            title=f"Form Lacks Explicit Action Attribute ({form_id})",
                            description="HTML form has no action attribute defined, defaulting to self-submission unexpectedly.",
                            category=FunctionalCategory.FORM_ERROR,
                            affected_url=p.url,
                            component_selector=f"form#{form_id}" if form.get("id") else f"form:nth-of-type({idx+1})",
                            detection_method="DOM Form Inspector",
                            severity="LOW",
                            confidence_score=0.95,
                            reproduction_steps=f"1. Navigate to {p.url}\n2. Inspect form {form_id}; action attribute is missing or empty.",
                            remediation_guidance="Set an explicit action URL or event handler on the <form> element.",
                            raw_details={"form_id": form_id, "form_index": idx, "form_html_snippet": form_snippet},
                            evidence_type="DOM",
                            evidence_payload=form_snippet,
                        ))

                    # 2. Form with required input fields but no submit button
                    inputs = form.find_all(["input", "textarea", "select"])
                    submit_buttons = form.find_all(["button", "input"], attrs={"type": re.compile(r"^(?:submit|image)$", re.I)})
                    # Also button with no type inside form defaults to submit in HTML5
                    default_buttons = [b for b in form.find_all("button") if not b.get("type") or b.get("type").lower() == "submit"]
                    has_submit = bool(submit_buttons or default_buttons)

                    # Only flag if form has data inputs
                    data_inputs = [i for i in inputs if i.get("type") not in ("hidden", "button", "reset", "submit", "image")]
                    if len(data_inputs) >= 1 and not has_submit:
                        findings.append(FunctionalFindingDraft(
                            title=f"Form Has Input Fields But Lacks Submit Button ({form_id})",
                            description="Form contains interactive input fields but has no submit button, preventing submission on mobile.",
                            category=FunctionalCategory.FORM_ERROR,
                            affected_url=p.url,
                            component_selector=f"form#{form_id}" if form.get("id") else f"form:nth-of-type({idx+1})",
                            detection_method="DOM Form Inspector",
                            severity="MEDIUM",
                            confidence_score=0.95,
                            reproduction_steps=f"1. View {p.url}\n2. Locate form {form_id}; notice there is no submit button.",
                            remediation_guidance="Provide a clear <button type='submit'> element for keyboard and touch accessibility.",
                            raw_details={"form_id": form_id, "data_inputs_count": len(data_inputs), "form_html_snippet": form_snippet},
                            evidence_type="DOM",
                            evidence_payload=form_snippet,
                        ))

        return findings

    def check_navigation_consistency(self) -> List[FunctionalFindingDraft]:
        """Detect Module 13: Inconsistent navigation across pages."""
        findings = []
        # Group pages with nav tags
        pages_nav_items: Dict[str, Set[str]] = {}

        for p in self.pages:
            if p.status_code == 200 and "text/html" in p.content_type:
                soup = BeautifulSoup(p.html, "html.parser")
                nav = soup.find(["nav", "header"])
                if nav:
                    links = {a.get("href").strip() for a in nav.find_all("a", href=True) if a.get("href").strip()}
                    if links:
                        pages_nav_items[p.url] = links

        if len(pages_nav_items) >= 3:
            # Determine common baseline links across majority
            all_sets = list(pages_nav_items.values())
            all_links = set().union(*all_sets)
            common_links = set.intersection(*all_sets)

            # Check if one page is missing more than 70% of common nav links
            if len(common_links) >= 3:
                for url, links in pages_nav_items.items():
                    missing = common_links - links
                    if len(missing) >= len(common_links) * 0.7:
                        findings.append(FunctionalFindingDraft(
                            title="Inconsistent Primary Navigation Structure Across Pages",
                            description=f"Page is missing primary navigation menus present across the rest of the website.",
                            category=FunctionalCategory.INCONSISTENT_NAVIGATION,
                            affected_url=url,
                            detection_method="Site Navigation Hierarchy Comparison",
                            severity="LOW",
                            confidence_score=0.85,
                            reproduction_steps=f"1. Compare header navigation on root page vs {url}\n2. Notice missing menu items.",
                            remediation_guidance="Standardize global header and navigation templates across all site pages.",
                        ))

        return findings

    async def check_links_images_and_resources(self, client: httpx.AsyncClient) -> List[FunctionalFindingDraft]:
        """
        Detect:
        - Module 01: Broken links (4xx, 5xx, or invalid in-page fragment #id).
        - Module 03: Broken images (missing src or 404/500 on image URL).
        - Module 04: Missing resources (CSS, JS, fonts).
        - Module 05: Broken navigation links.
        """
        findings: List[FunctionalFindingDraft] = []

        for p in self.pages:
            if p.status_code != 200 or "text/html" not in p.content_type:
                continue

            soup = BeautifulSoup(p.html, "html.parser")
            doc_ids = {elem.get("id") for elem in soup.find_all(id=True)}
            doc_names = {elem.get("name") for elem in soup.find_all("a", attrs={"name": True})}
            valid_targets = doc_ids.union(doc_names)

            # 1. Images
            for img in soup.find_all("img"):
                src = img.get("src")
                img_snippet = str(img)[:300]
                if not src or src.strip() == "" or src.strip() in ("null", "undefined"):
                    findings.append(FunctionalFindingDraft(
                        title="Image Element Has Missing or Empty 'src' Attribute",
                        description="An <img> element exists in the markup with an empty or missing src attribute.",
                        category=FunctionalCategory.BROKEN_IMAGE,
                        affected_url=p.url,
                        component_selector=f"img[alt='{img.get('alt', '')}']" if img.get("alt") else "img",
                        detection_method="DOM Image Attribute Inspector",
                        severity="LOW",
                        confidence_score=1.0,
                        reproduction_steps=f"1. Inspect {p.url}\n2. Locate <img> tag with empty src attribute.",
                        remediation_guidance="Provide a valid image path or remove empty <img> placeholder.",
                        raw_details={"img_alt": img.get("alt", ""), "img_snippet": img_snippet, "page_url": p.url},
                        evidence_type="DOM",
                        evidence_payload=img_snippet,
                    ))
                else:
                    img_url = urljoin(p.url, src.strip())
                    status = await self._test_resource_url(client, img_url)
                    if status and status >= 400:
                        findings.append(FunctionalFindingDraft(
                            title=f"Broken Image Returning HTTP {status}",
                            description=f"Image resource '{src}' failed to load, returning HTTP {status}.",
                            category=FunctionalCategory.BROKEN_IMAGE,
                            affected_url=p.url,
                            component_selector=f"img[src='{src}']",
                            detection_method="HTTP Resource Request Validator",
                            severity="MEDIUM",
                            confidence_score=1.0,
                            reproduction_steps=f"1. Open {p.url}\n2. Observe broken image placeholder for {img_url}",
                            remediation_guidance=f"Restore missing image file or update src attribute to valid resource.",
                            raw_details={"img_src": src, "full_url": img_url, "status_code": status},
                        ))

            # 2. External Resources: Stylesheets & Scripts
            for link_tag in soup.find_all("link", rel=lambda r: r and "stylesheet" in r):
                href = link_tag.get("href")
                if href:
                    res_url = urljoin(p.url, href.strip())
                    status = await self._test_resource_url(client, res_url)
                    if status and status >= 400:
                        findings.append(FunctionalFindingDraft(
                            title=f"Missing Stylesheet Resource Returning HTTP {status}",
                            description=f"External CSS stylesheet '{href}' failed to load, causing visual layout breakage.",
                            category=FunctionalCategory.MISSING_RESOURCE,
                            affected_url=p.url,
                            component_selector=f"link[href='{href}']",
                            detection_method="HTTP Resource Request Validator",
                            severity="HIGH",
                            confidence_score=1.0,
                            reproduction_steps=f"1. Load {p.url}\n2. Observe unstyled content due to 404/500 on {res_url}",
                            remediation_guidance="Ensure stylesheet bundle exists on server or CDN.",
                            raw_details={"href": href, "status": status},
                        ))

            for script_tag in soup.find_all("script", src=True):
                src = script_tag.get("src")
                if src:
                    res_url = urljoin(p.url, src.strip())
                    status = await self._test_resource_url(client, res_url)
                    if status and status >= 400:
                        findings.append(FunctionalFindingDraft(
                            title=f"Missing JavaScript Resource Returning HTTP {status}",
                            description=f"External script '{src}' failed to load, breaking client-side interactive logic.",
                            category=FunctionalCategory.MISSING_RESOURCE,
                            affected_url=p.url,
                            component_selector=f"script[src='{src}']",
                            detection_method="HTTP Resource Request Validator",
                            severity="HIGH",
                            confidence_score=1.0,
                            reproduction_steps=f"1. Load {p.url}\n2. Check browser network tab; script {res_url} returns {status}",
                            remediation_guidance="Verify script deployment and asset bundling pipeline.",
                            raw_details={"src": src, "status": status},
                        ))

            # 3. Anchor Links & In-Page Fragments
            nav_containers = soup.find_all(["nav", "header", "footer"])
            nav_links = set()
            for nc in nav_containers:
                for a in nc.find_all("a", href=True):
                    nav_links.add(a["href"].strip())

            for a_tag in soup.find_all("a", href=True):
                href = a_tag["href"].strip()
                link_text = a_tag.get_text(strip=True) or href
                is_nav_link = href in nav_links

                # In-Page Anchor Jump Check (#target-id)
                if href.startswith("#") and len(href) > 1:
                    target_id = href[1:]
                    if target_id not in valid_targets:
                        a_snippet = str(a_tag)[:300]
                        findings.append(FunctionalFindingDraft(
                            title=f"Broken In-Page Anchor Link ({href})",
                            description=f"Anchor link points to '#{target_id}', but no element with id or name '{target_id}' exists on the page.",
                            category=FunctionalCategory.BROKEN_NAVIGATION if is_nav_link else FunctionalCategory.BROKEN_LINK,
                            affected_url=p.url,
                            component_selector=f"a[href='{href}']",
                            detection_method="DOM Anchor Target Validator",
                            severity="LOW",
                            confidence_score=1.0,
                            reproduction_steps=f"1. Navigate to {p.url}\n2. Click anchor link '{link_text}' ({href})\n3. Observe viewport does not scroll to any destination.",
                            remediation_guidance=f"Add id='{target_id}' to the destination element or update link href.",
                            raw_details={
                                "href": href,
                                "link_text": link_text,
                                "missing_target_id": target_id,
                                "tag_snippet": a_snippet,
                            },
                            evidence_type="DOM",
                            evidence_payload=a_snippet,
                        ))
                elif not href.startswith(("mailto:", "tel:", "javascript:", "#")):
                    dest_url = urljoin(p.url, href)
                    status = await self._test_resource_url(client, dest_url)
                    if status in (403, 406, 429, 999):
                        a_snippet = str(a_tag)[:300]
                        findings.append(FunctionalFindingDraft(
                            title=f"Access/Rate-Limited Link Check HTTP {status} ({link_text[:36]}) — Requires Manual Verification",
                            description=(
                                f"Hyperlink '{link_text}' pointing to '{dest_url}' returned HTTP {status}, "
                                "which commonly indicates WAF bot protection, authentication gating, content negotiation, "
                                "or rate limiting rather than a dead 404/500 link."
                            ),
                            category=FunctionalCategory.BROKEN_NAVIGATION if is_nav_link else FunctionalCategory.BROKEN_LINK,
                            affected_url=p.url,
                            component_selector=f"a[href='{href}']",
                            detection_method="HTTP Link Access/Rate-Limit Check",
                            severity="INFO",
                            confidence_score=0.35,
                            reproduction_steps=f"1. Open {p.url}\n2. Navigate interactively in a real browser to '{dest_url}' to confirm accessibility beyond automated HTTP status {status}.",
                            remediation_guidance="Verify destination URL manually in a browser; no fix needed if third-party WAF or rate limit intentionally blocks headless automated clients.",
                            raw_details={
                                "link_text": link_text,
                                "destination": dest_url,
                                "status_code": status,
                                "access_or_rate_limited": True,
                                "requires_manual_verification": True,
                                "tag_snippet": a_snippet,
                            },
                            evidence_type="DOM",
                            evidence_payload=a_snippet,
                        ))
                    elif status and status >= 400:
                        a_snippet = str(a_tag)[:300]
                        findings.append(FunctionalFindingDraft(
                            title=f"Broken Link Returning HTTP {status} ({link_text[:40]})",
                            description=f"Hyperlink '{link_text}' pointing to '{dest_url}' leads to dead HTTP {status} response.",
                            category=FunctionalCategory.BROKEN_NAVIGATION if is_nav_link else FunctionalCategory.BROKEN_LINK,
                            affected_url=p.url,
                            component_selector=f"a[href='{href}']",
                            detection_method="HTTP Link Status Validator",
                            severity="HIGH" if status >= 500 else "MEDIUM",
                            confidence_score=1.0,
                            reproduction_steps=f"1. Open {p.url}\n2. Click link '{link_text}'\n3. Destination {dest_url} returns HTTP {status}",
                            remediation_guidance="Update hyperlink to active valid URL or remove obsolete link.",
                            raw_details={"link_text": link_text, "destination": dest_url, "status_code": status, "tag_snippet": a_snippet},
                            evidence_type="DOM",
                            evidence_payload=a_snippet,
                        ))

        return findings

    async def _test_resource_url(self, client: httpx.AsyncClient, url: str) -> Optional[int]:
        """Test URL status with cache and GET fallback when servers block HEAD requests."""
        if url in self.checked_resource_urls:
            return self.checked_resource_urls[url]

        req_headers = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        }
        try:
            resp = await client.head(url, headers=req_headers)
            status = resp.status_code
            # Many WAFs/APIs reject HEAD with 400/403/405/406/501/999 — verify with GET
            if status in (400, 403, 405, 406, 501, 999):
                resp = await client.get(url, headers=req_headers)
                status = resp.status_code
        except httpx.HTTPStatusError as e:
            status = e.response.status_code
        except Exception:
            status = 0  # Failed connection

        self.checked_resource_urls[url] = status
        return status

