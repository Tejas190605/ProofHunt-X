"""DOM and HTTP Performance Detectors."""
from typing import List, Dict
from bs4 import BeautifulSoup
from app.automation.performance_audit.models import PerformanceFindingDraft


class PerformanceDetector:
    """Analyzes response metrics, payload sizes, render-blocking tags, and DOM complexity."""

    def __init__(
        self,
        html_content: str,
        url: str,
        response_time_ms: float,
        payload_bytes: int,
        headers: Dict[str, str],
    ):
        self.html = html_content
        self.url = url
        self.response_time_ms = response_time_ms
        self.payload_bytes = payload_bytes
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.soup = BeautifulSoup(html_content, "html.parser")

    def run_all_checks(self) -> List[PerformanceFindingDraft]:
        """Runs all performance evaluations."""
        findings: List[PerformanceFindingDraft] = []
        findings.extend(self.check_server_response_latency())
        findings.extend(self.check_payload_size())
        findings.extend(self.check_dom_node_count())
        findings.extend(self.check_render_blocking_resources())
        findings.extend(self.check_caching_headers())
        findings.extend(self.check_compression())
        findings.extend(self.check_inline_heavy_assets())
        findings.extend(self.check_core_web_vitals_estimation())
        return findings

    def check_server_response_latency(self) -> List[PerformanceFindingDraft]:
        """Checks Time to First Byte (TTFB) and server response latency."""
        findings = []
        if self.response_time_ms > 3000:
            findings.append(
                PerformanceFindingDraft(
                    category="SERVER_LATENCY_CRITICAL",
                    title=f"Critical Server Response Latency ({round(self.response_time_ms)}ms)",
                    description=(
                        f"The server took {round(self.response_time_ms)}ms to return the initial HTML document. "
                        "Initial response times exceeding 3000ms indicate severe backend bottleneck, database lock, or unoptimized server stack."
                    ),
                    severity="HIGH",
                    affected_url=self.url,
                    component_selector="Network / TTFB",
                    reproduction_steps=[
                        f"Execute HTTP GET request to {self.url}",
                        f"Measure response latency: observed {round(self.response_time_ms)}ms.",
                    ],
                    remediation_guidance="Implement server-side page caching (Redis, Varnish), optimize slow database queries, or scale application instances.",
                    impact_analysis="Users experience substantial lag before any content renders, causing high bounce rates and poor Core Web Vitals (LCP).",
                    raw_details={"response_time_ms": self.response_time_ms, "measurement_type": "DIRECT_MEASUREMENT"},
                )
            )
        elif self.response_time_ms > 1200:
            findings.append(
                PerformanceFindingDraft(
                    category="SERVER_LATENCY_SLOW",
                    title=f"Slow Server Response Time ({round(self.response_time_ms)}ms)",
                    description=(
                        f"Initial server response took {round(self.response_time_ms)}ms. "
                        "Google Lighthouse and Core Web Vitals recommend keeping TTFB under 600ms."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="Network / TTFB",
                    reproduction_steps=[
                        f"Measure HTTP response duration to {self.url}: {round(self.response_time_ms)}ms.",
                    ],
                    remediation_guidance="Enable edge CDN caching (Cloudflare, Fastly) and optimize server processing pipelines.",
                    impact_analysis="Delays Largest Contentful Paint (LCP) and degrades mobile user experience.",
                    raw_details={"response_time_ms": self.response_time_ms, "measurement_type": "DIRECT_MEASUREMENT"},
                )
            )
        return findings

    def check_payload_size(self) -> List[PerformanceFindingDraft]:
        """Checks if the raw HTML document exceeds recommended size thresholds."""
        findings = []
        size_kb = self.payload_bytes / 1024.0

        if size_kb > 2048:  # 2MB
            findings.append(
                PerformanceFindingDraft(
                    category="EXCESSIVE_PAYLOAD_SIZE",
                    title=f"Massive Initial HTML Document Size ({round(size_kb, 1)} KB)",
                    description=(
                        f"The initial HTML response is {round(size_kb, 1)} KB (> 2MB). "
                        "HTML documents over 1MB dramatically increase download time, memory consumption, and DOM parsing delay."
                    ),
                    severity="HIGH",
                    affected_url=self.url,
                    component_selector="document",
                    reproduction_steps=[
                        f"Inspect Content-Length / transfer size for {self.url}: {round(size_kb, 1)} KB.",
                    ],
                    remediation_guidance="Enable Gzip/Brotli compression and offload embedded inline scripts, inline base64 images, or heavy serialized JSON state to asynchronous external endpoints.",
                    impact_analysis="Severely degrades performance on mobile connections and low-powered mobile devices.",
                    raw_details={"size_bytes": self.payload_bytes, "size_kb": size_kb},
                )
            )
        elif size_kb > 500:  # 500KB
            findings.append(
                PerformanceFindingDraft(
                    category="LARGE_PAYLOAD_SIZE",
                    title=f"Large HTML Document Payload ({round(size_kb, 1)} KB)",
                    description=(
                        f"The HTML document is {round(size_kb, 1)} KB. "
                        "Recommended HTML size for modern web applications is under 150-250 KB."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="document",
                    reproduction_steps=[
                        f"Fetch {self.url} and observe payload size: {round(size_kb, 1)} KB.",
                    ],
                    remediation_guidance="Minify HTML and remove unnecessary comments or large inline data scripts.",
                    impact_analysis="Increases bandwidth consumption and delay to First Contentful Paint.",
                    raw_details={"size_bytes": self.payload_bytes, "size_kb": size_kb},
                )
            )
        return findings

    def check_dom_node_count(self) -> List[PerformanceFindingDraft]:
        """Checks for excessive DOM complexity (> 800 or > 1500 elements)."""
        findings = []
        all_elements = self.soup.find_all()
        node_count = len(all_elements)

        if node_count > 1500:
            findings.append(
                PerformanceFindingDraft(
                    category="EXCESSIVE_DOM_SIZE",
                    title=f"Excessive DOM Complexity ({node_count} DOM nodes)",
                    description=(
                        f"The document contains {node_count} DOM elements (> 1,500 recommended ceiling). "
                        "A bloated DOM tree increases page memory usage, slows style recalculations, and causes rendering jank."
                    ),
                    severity="HIGH",
                    affected_url=self.url,
                    component_selector="document.body",
                    reproduction_steps=[
                        f"Count total DOM elements on {self.url}: observed {node_count} nodes.",
                    ],
                    remediation_guidance="Implement virtualized lists for large datasets, paginate repetitive content, and remove redundant container wrappers.",
                    impact_analysis="Browser engine struggles with layout reflows, causing stuttering during scrolling and user interactions.",
                    raw_details={"node_count": node_count},
                )
            )
        elif node_count > 800:
            findings.append(
                PerformanceFindingDraft(
                    category="HIGH_DOM_SIZE",
                    title=f"High DOM Element Count ({node_count} nodes)",
                    description=(
                        f"The page has {node_count} DOM nodes. Lighthouse warns when DOM size exceeds 800 elements."
                    ),
                    severity="LOW",
                    affected_url=self.url,
                    component_selector="document.body",
                    reproduction_steps=[
                        f"Measure element count on {self.url}: {node_count} elements.",
                    ],
                    remediation_guidance="Audit component hierarchy and prune deeply nested div wrappers.",
                    impact_analysis="Increases memory consumption on mobile devices.",
                    raw_details={"node_count": node_count},
                )
            )
        return findings

    def check_render_blocking_resources(self) -> List[PerformanceFindingDraft]:
        """Checks for external scripts in <head> without async or defer."""
        findings = []
        head = self.soup.find("head")
        if not head:
            return findings

        blocking_scripts = []
        for script in head.find_all("script", src=True):
            is_async = script.has_attr("async")
            is_defer = script.has_attr("defer")
            is_module = script.get("type") == "module"
            if not is_async and not is_defer and not is_module:
                blocking_scripts.append(script.get("src"))

        if blocking_scripts:
            findings.append(
                PerformanceFindingDraft(
                    category="RENDER_BLOCKING_SCRIPTS",
                    title=f"Render-Blocking Scripts in <head> ({len(blocking_scripts)} script(s))",
                    description=(
                        f"Found {len(blocking_scripts)} synchronous <script> tag(s) in the <head> element without 'async' or 'defer'. "
                        "The browser parser must pause HTML construction and wait for each script to download and execute."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="head > script:not([defer]):not([async])",
                    reproduction_steps=[
                        f"Inspect <head> on {self.url}",
                        f"Synchronous scripts: {', '.join(blocking_scripts[:3])}",
                    ],
                    remediation_guidance="Add 'defer' or 'async' attribute to non-critical scripts, or place them before the closing </body> tag.",
                    impact_analysis="Significantly delays First Contentful Paint (FCP) and First Meaningful Paint.",
                    raw_details={"blocking_scripts": blocking_scripts[:10]},
                )
            )
        return findings

    def check_caching_headers(self) -> List[PerformanceFindingDraft]:
        """Checks for missing Cache-Control headers on the response."""
        findings = []
        cache_control = self.headers.get("cache-control", "")
        if not cache_control:
            findings.append(
                PerformanceFindingDraft(
                    category="MISSING_CACHE_CONTROL",
                    title="Missing 'Cache-Control' HTTP Header",
                    description=(
                        "The server response did not include a 'Cache-Control' header. "
                        "Without explicit caching instructions, browsers and intermediary proxies cannot safely cache assets, forcing repeated full downloads."
                    ),
                    severity="LOW",
                    affected_url=self.url,
                    component_selector="HTTP Response Headers",
                    reproduction_steps=[
                        f"Inspect HTTP response headers for {self.url}",
                        "Observe that 'Cache-Control' header is omitted.",
                    ],
                    remediation_guidance="Configure web server to return appropriate Cache-Control directives (e.g., 'public, max-age=3600').",
                    impact_analysis="Repeat visitors will experience slower load times because assets cannot be retrieved from browser cache.",
                    raw_details={"headers": dict(self.headers)},
                )
            )
        return findings

    MIN_COMPRESSION_BYTES = 8192  # Ignore small HTML responses (<8 KB) where gzip yields minimal practical gain

    def check_compression(self) -> List[PerformanceFindingDraft]:
        """Checks if medium/large text/html responses utilize gzip or brotli compression."""
        findings = []
        # Skip small payloads (<8KB) and massive payloads (>2MB) already covered by EXCESSIVE_PAYLOAD_SIZE
        if self.payload_bytes < self.MIN_COMPRESSION_BYTES or self.payload_bytes > 2048 * 1024:
            return findings
        content_encoding = self.headers.get("content-encoding", "").lower()
        if not any(comp in content_encoding for comp in ["gzip", "br", "deflate"]):
            findings.append(
                PerformanceFindingDraft(
                    category="UNCOMPRESSED_RESPONSE",
                    title="Missing HTTP Text Compression (Gzip / Brotli)",
                    description=(
                        f"The {round(self.payload_bytes / 1024.0, 1)} KB response was delivered uncompressed "
                        "(missing 'Content-Encoding: gzip' or 'br'). Enabling text compression typically reduces HTML transfer size by 60% to 80%."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="HTTP Headers / Content-Encoding",
                    reproduction_steps=[
                        f"Request {self.url} with Accept-Encoding: gzip, br",
                        f"Observe Content-Encoding header: '{content_encoding or 'None'}' for {self.payload_bytes} byte response.",
                    ],
                    remediation_guidance="Enable Gzip or Brotli compression on your web server / CDN for text/html, application/javascript, and text/css.",
                    impact_analysis="Wastes network bandwidth and increases page transfer latency, particularly on mobile connections.",
                    raw_details={"content_encoding": content_encoding, "payload_bytes": self.payload_bytes},
                )
            )
        return findings

    def check_inline_heavy_assets(self) -> List[PerformanceFindingDraft]:
        """Checks for massive embedded base64 data URIs in HTML."""
        findings = []
        data_uris = self.soup.find_all(src=lambda x: x and x.startswith("data:"))
        heavy_uris = [d.get("src") for d in data_uris if len(d.get("src", "")) > 100000]  # > 100KB base64

        if heavy_uris:
            findings.append(
                PerformanceFindingDraft(
                    category="HEAVY_INLINE_BASE64",
                    title=f"Large Inline Base64 Asset(s) Detected ({len(heavy_uris)} asset(s))",
                    description=(
                        f"Found {len(heavy_uris)} embedded base64 data URI(s) exceeding 100 KB in size. "
                        "Base64 encoding increases asset file size by 33% and cannot be cached independently from the HTML document."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="img[src^='data:'], script[src^='data:']",
                    reproduction_steps=[
                        f"Inspect DOM elements on {self.url} with data: URIs.",
                    ],
                    remediation_guidance="Serve images and assets as external files with caching headers rather than inlining large base64 strings.",
                    impact_analysis="Bloats HTML document size and prevents browser from parallelizing asset downloads.",
                    raw_details={"heavy_uris_count": len(heavy_uris)},
                )
            )
        return findings

    def check_core_web_vitals_estimation(self) -> List[PerformanceFindingDraft]:
        """Evaluates synthetic Core Web Vitals risk factors (CLS, TBT) via static DOM analysis."""
        findings = []

        # 1. Cumulative Layout Shift (CLS) Risk: Images lacking explicit width/height
        images = self.soup.find_all("img")
        unbounded_images = [
            img.get("src", "unspecified")
            for img in images
            if not img.get("width") and not img.get("height") and not (
                img.get("style") and ("width" in img["style"] or "height" in img["style"])
            )
        ]
        if len(unbounded_images) >= 3:
            sample_imgs = unbounded_images[:3]
            findings.append(
                PerformanceFindingDraft(
                    category="ESTIMATED_CLS_RISK",
                    title=f"Cumulative Layout Shift Risk: Missing Image Dimensions ({len(unbounded_images)} images)",
                    description=(
                        f"Detected {len(unbounded_images)} image(s) lacking explicit width and height attributes. "
                        "Without specified dimensions, the browser cannot allocate layout space before download, "
                        "causing visible content shifting and degrading Cumulative Layout Shift (CLS) scores."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="img:not([width]):not([height])",
                    reproduction_steps=[
                        f"Inspect <img> elements on {self.url}",
                        f"Unbounded elements without aspect ratio: {', '.join(sample_imgs)}",
                    ],
                    remediation_guidance="Set explicit width and height attributes or CSS aspect-ratio on all <img> and <video> tags to reserve layout space.",
                    impact_analysis="Degrades Core Web Vitals CLS metric, causing disruptive visual jumps during page load.",
                    raw_details={
                        "measurement_type": "SYNTHETIC_ESTIMATE",
                        "metric": "Estimated CLS Risk",
                        "unbounded_image_count": len(unbounded_images),
                        "sample_images": sample_imgs,
                    },
                )
            )

        # 2. Total Blocking Time (TBT) Risk: Excessive synchronous head scripts
        head = self.soup.find("head")
        if head:
            blocking_scripts = [
                s.get("src", "inline")
                for s in head.find_all("script")
                if not s.has_attr("async") and not s.has_attr("defer") and s.get("type") != "module"
            ]
            if len(blocking_scripts) >= 4:
                findings.append(
                    PerformanceFindingDraft(
                        category="ESTIMATED_TBT_RISK",
                        title=f"Total Blocking Time Risk: Heavy Synchronous Script Chain ({len(blocking_scripts)} scripts)",
                        description=(
                            f"The document <head> loads {len(blocking_scripts)} synchronous scripts sequentially. "
                            "This blocks main-thread parsing and inflates synthetic Total Blocking Time (TBT) before user interaction."
                        ),
                        severity="MEDIUM",
                        affected_url=self.url,
                        component_selector="head > script",
                        reproduction_steps=[
                            f"Inspect script loading order in <head> for {self.url}.",
                        ],
                        remediation_guidance="Defer non-critical scripts, use modern JavaScript modules (type='module'), or leverage web workers for CPU-intensive tasks.",
                        impact_analysis="Impairs First Input Delay (FID) and Interaction to Next Paint (INP) responsiveness.",
                        raw_details={
                            "measurement_type": "SYNTHETIC_ESTIMATE",
                            "metric": "Estimated TBT Risk",
                            "blocking_script_count": len(blocking_scripts),
                        },
                    )
                )

        return findings


