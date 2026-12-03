"""Detectors for Technology Stack Intelligence & Software Fingerprinting."""
import re
from typing import List, Dict, Any, Tuple
from bs4 import BeautifulSoup
from app.automation.tech_intelligence_audit.models import (
    TechIntelligenceCategory,
    TechIntelligenceFindingDraft,
    DetectedTechnology,
)


class TechIntelligenceDetector:
    """Fingerprints software stack, frameworks, CMS, servers, and detects software version exposure."""

    def __init__(self, target_url: str, headers: Dict[str, str], html_content: str):
        self.target_url = target_url
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.html = html_content
        self.soup = BeautifulSoup(html_content, "html.parser")

    def run_all(self) -> Tuple[List[DetectedTechnology], List[TechIntelligenceFindingDraft]]:
        techs: List[DetectedTechnology] = []
        findings: List[TechIntelligenceFindingDraft] = []

        # 1. Inspect HTTP Headers
        server_header = self.headers.get("server", "")
        if server_header:
            m = re.match(r"^([a-zA-Z0-9_\-]+)(?:/([0-9\.]+))?", server_header)
            s_name = m.group(1) if m else server_header
            s_ver = m.group(2) if m else None
            techs.append(DetectedTechnology(
                name=s_name,
                category="Web Server",
                version=s_ver,
                confidence_score=0.95,
                detection_source="HTTP Server Header",
                raw_evidence=server_header,
            ))
            if s_ver:
                findings.append(TechIntelligenceFindingDraft(
                    category=TechIntelligenceCategory.VERSION_DISCLOSURE,
                    title=f"Detailed Web Server Version Disclosure in Headers ({server_header})",
                    description=f"Server broadcasts exact software version '{server_header}' in HTTP response headers.",
                    severity="LOW",
                    affected_url=self.target_url,
                    component_selector="Headers: Server",
                    remediation_guidance="Disable version tokens in server config (e.g. `ServerTokens Prod` in Apache, `server_tokens off;` in Nginx).",
                    impact_analysis="Enables targeted exploitation by automated vulnerability scanners indexing known CVEs.",
                    raw_details={"header": "Server", "value": server_header},
                ))

        x_powered = self.headers.get("x-powered-by", "")
        if x_powered:
            techs.append(DetectedTechnology(
                name=x_powered.split("/")[0],
                category="Runtime / Framework",
                version=x_powered.split("/")[1] if "/" in x_powered else None,
                confidence_score=0.98,
                detection_source="X-Powered-By Header",
                raw_evidence=x_powered,
            ))
            findings.append(TechIntelligenceFindingDraft(
                category=TechIntelligenceCategory.VERSION_DISCLOSURE,
                title=f"X-Powered-By Technology Version Disclosure ({x_powered})",
                description=f"Backend exposes underlying application runtime '{x_powered}' via HTTP response headers.",
                severity="LOW",
                affected_url=self.target_url,
                component_selector="Headers: X-Powered-By",
                remediation_guidance="Remove the `X-Powered-By` header in application or proxy settings.",
                impact_analysis="Provides attackers with precise technology fingerprints to refine payload delivery.",
                raw_details={"header": "X-Powered-By", "value": x_powered},
            ))

        # Cloudflare / CDN detection
        cf_ray = self.headers.get("cf-ray")
        if cf_ray:
            techs.append(DetectedTechnology(
                name="Cloudflare",
                category="CDN / Reverse Proxy",
                confidence_score=1.0,
                detection_source="CF-Ray Header",
                raw_evidence=cf_ray,
            ))

        # 2. Inspect Meta Generator
        generators = self.soup.find_all("meta", attrs={"name": re.compile(r"^generator$", re.I)})
        for gen in generators:
            content = gen.get("content", "").strip()
            if content:
                m_gen = re.match(r"^([a-zA-Z0-9_\-\s]+?)(?:\s+([0-9\.]+))?$", content)
                c_name = m_gen.group(1).strip() if m_gen else content
                c_ver = m_gen.group(2) if m_gen else None
                techs.append(DetectedTechnology(
                    name=c_name,
                    category="CMS",
                    version=c_ver,
                    confidence_score=0.98,
                    detection_source="Meta Generator Tag",
                    raw_evidence=content,
                ))
                if c_ver:
                    findings.append(TechIntelligenceFindingDraft(
                        category=TechIntelligenceCategory.VERSION_DISCLOSURE,
                        title=f"Public CMS Version Fingerprint in HTML Generator Meta ({content})",
                        description=f"HTML source includes generator meta tag revealing CMS version: '{content}'.",
                        severity="LOW",
                        affected_url=self.target_url,
                        component_selector="meta[name='generator']",
                        remediation_guidance="Disable or filter the meta generator tag in theme or CMS configuration.",
                        impact_analysis="Reveals software build numbers directly to web scrapers seeking unpatched components.",
                        raw_details={"generator": content},
                    ))

        # 3. Inspect Scripts and Stylesheets
        script_srcs = [s.get("src", "") for s in self.soup.find_all("script", src=True)]
        link_hrefs = [l.get("href", "") for l in self.soup.find_all("link", href=True)]
        all_asset_urls = script_srcs + link_hrefs

        # WordPress detection
        if any("wp-content" in u or "wp-includes" in u for u in all_asset_urls):
            if not any(t.name.lower() == "wordpress" for t in techs):
                techs.append(DetectedTechnology(
                    name="WordPress",
                    category="CMS",
                    confidence_score=0.95,
                    detection_source="Asset Path Structure (wp-content)",
                ))

        # React detection
        if any("react" in u.lower() for u in script_srcs) or self.soup.find(attrs={"data-reactroot": True}):
            techs.append(DetectedTechnology(
                name="React",
                category="JavaScript Framework",
                confidence_score=0.90,
                detection_source="Script URL / data-reactroot",
            ))

        # jQuery detection
        jquery_src = next((u for u in script_srcs if "jquery" in u.lower()), None)
        if jquery_src:
            m_jq = re.search(r"jquery[.-]([0-9\.]+)(?:\.min)?\.js", jquery_src, re.I)
            jq_ver = m_jq.group(1) if m_jq else None
            techs.append(DetectedTechnology(
                name="jQuery",
                category="JavaScript Library",
                version=jq_ver,
                confidence_score=0.95,
                detection_source="Script Tag",
                raw_evidence=jquery_src[:100],
            ))
            if jq_ver and (jq_ver.startswith("1.") or jq_ver.startswith("2.")):
                findings.append(TechIntelligenceFindingDraft(
                    category=TechIntelligenceCategory.OBSOLETE_LIBRARY,
                    title=f"Obsolete & Vulnerable Legacy jQuery Version in Production ({jq_ver})",
                    description=f"Page loads legacy jQuery v{jq_ver}. jQuery 1.x and 2.x are end-of-life and contain known Cross-Site Scripting (CVE-2015-9251, CVE-2020-11022) vulnerabilities.",
                    severity="MEDIUM",
                    affected_url=self.target_url,
                    component_selector=f"script[src*='jquery']",
                    remediation_guidance="Upgrade jQuery to latest 3.7.x release or migrate to modern native JavaScript APIs.",
                    impact_analysis="Exposes end-users to prototype pollution and DOM-based XSS attacks via legacy selector parsing bugs.",
                    raw_details={"jquery_version": jq_ver, "src": jquery_src},
                ))

        # Google Analytics / GTM
        if any("gtm.js" in u or "googletagmanager.com" in u for u in script_srcs):
            techs.append(DetectedTechnology(
                name="Google Tag Manager",
                category="Analytics & Tag Management",
                confidence_score=0.99,
                detection_source="Script Tag",
            ))
        if any("gtag/js" in u or "google-analytics.com/analytics.js" in u for u in script_srcs):
            techs.append(DetectedTechnology(
                name="Google Analytics",
                category="Analytics",
                confidence_score=0.99,
                detection_source="Script Tag",
            ))

        # Bootstrap detection
        if any("bootstrap" in u.lower() for u in all_asset_urls):
            techs.append(DetectedTechnology(
                name="Bootstrap",
                category="CSS Framework",
                confidence_score=0.90,
                detection_source="CSS/JS Asset Path",
            ))

        # Tailwind CSS
        if self.soup.find(class_=re.compile(r"\b(?:flex|grid|p-\d|m-\d|text-center|bg-)\b")):
            techs.append(DetectedTechnology(
                name="Tailwind CSS",
                category="CSS Framework",
                confidence_score=0.80,
                detection_source="Utility Class Patterns",
            ))

        # Deduplicate detected technologies by name
        seen_names = set()
        unique_techs = []
        for t in techs:
            norm_name = t.name.strip().title()
            if norm_name not in seen_names:
                seen_names.add(norm_name)
                unique_techs.append(t)

        return unique_techs, findings

