"""Detectors for Content Quality & Editorial Integrity."""
import re
from typing import List, Dict, Any, Set
from bs4 import BeautifulSoup
from app.automation.content_quality_audit.models import (
    ContentQualityCategory,
    ContentQualityFindingDraft,
)


class ContentQualityDetector:
    """Detects placeholder copy, stale copyright notices, duplicate text, and broken anchor links."""

    LOREM_PATTERNS = [
        r"lorem\s+ipsum",
        r"dolor\s+sit\s+amet",
        r"consectetur\s+adipiscing",
        r"sed\s+do\s+eiusmod",
        r"sample\s+text",
        r"insert\s+(?:text|title|heading|content)\s+here",
        r"coming\s+soon\s+page",
        r"placeholder\s+text",
    ]

    def __init__(self, target_url: str, html_content: str):
        self.target_url = target_url
        self.soup = BeautifulSoup(html_content, "html.parser")
        self.html = html_content

    def run_all(self) -> List[ContentQualityFindingDraft]:
        findings: List[ContentQualityFindingDraft] = []
        findings.extend(self.check_placeholder_text())
        findings.extend(self.check_outdated_copyright())
        findings.extend(self.check_duplicate_paragraphs())
        findings.extend(self.check_broken_internal_anchors())
        findings.extend(self.check_generic_alt_text())
        return findings

    def check_placeholder_text(self) -> List[ContentQualityFindingDraft]:
        """Detect Lorem Ipsum or dummy placeholder text in visible page copy."""
        findings = []
        text_corpus = self.soup.get_text(separator=" ", strip=True).lower()
        matched_patterns = []
        for pat in self.LOREM_PATTERNS:
            if re.search(pat, text_corpus, re.I):
                matched_patterns.append(pat.replace("\\s+", " "))

        if matched_patterns:
            findings.append(
                ContentQualityFindingDraft(
                    category=ContentQualityCategory.PLACEHOLDER_TEXT,
                    title="Unpublished Placeholder / Dummy Copy in Production Content",
                    description=f"Detected unfinished dummy text matching patterns: {', '.join(matched_patterns)}. Indicates unreviewed template content or incomplete page authoring.",
                    severity="MEDIUM",
                    affected_url=self.target_url,
                    remediation_guidance="Replace all placeholder passages with verified, domain-specific organization content before deploying.",
                    impact_analysis="Damages brand credibility, diminishes visitor trust, and negatively impacts organic search ranking.",
                    raw_details={"matched_patterns": matched_patterns},
                )
            )
        return findings

    def check_outdated_copyright(self) -> List[ContentQualityFindingDraft]:
        """Detect stale copyright notices in footer (e.g. copyright <= 2022 on a live site)."""
        findings = []
        footer = self.soup.find("footer") or self.soup.find(["div", "section", "p"], class_=re.compile(r"footer|copyright|bottom", re.I))
        search_scope = footer.get_text() if footer else self.html

        # Match copyright patterns e.g. "© 2018", "&copy; 2019-2021", "Copyright 2020" (stale year <= 2022)
        match = re.search(r"(?:©|&copy;|copyright)\s*(?:20\d{2}\s*[-–]\s*)?(19\d{2}|20(?:0\d|1\d|2[0-2]))\b", search_scope, re.I)
        if match:
            stale_year = match.group(1)
            findings.append(
                ContentQualityFindingDraft(
                    category=ContentQualityCategory.OUTDATED_COPYRIGHT,
                    title=f"Outdated Copyright Notice Year ({stale_year}) in Site Footer",
                    description=f"The site's copyright declaration displays year {stale_year}, suggesting lack of active administrative maintenance or abandoned codebases.",
                    severity="LOW",
                    affected_url=self.target_url,
                    component_selector="footer",
                    remediation_guidance="Update the copyright declaration to dynamically output the current calendar year or update the template.",
                    impact_analysis="Visitors and prospective partners may perceive the business as inactive or defunct.",
                    raw_details={"detected_year": stale_year, "context": match.group(0)},
                )
            )
        return findings

    def check_duplicate_paragraphs(self) -> List[ContentQualityFindingDraft]:
        """Detect identical multi-sentence paragraphs repeated across the page."""
        findings = []
        paragraphs = [p.get_text(strip=True) for p in self.soup.find_all("p") if len(p.get_text(strip=True)) > 80]
        seen_p: Dict[str, int] = {}
        for p in paragraphs:
            norm = " ".join(p.split()).lower()
            seen_p[norm] = seen_p.get(norm, 0) + 1

        duplicates = [p for p, count in seen_p.items() if count > 1]
        if duplicates:
            sample_dup = duplicates[0][:100] + "..."
            findings.append(
                ContentQualityFindingDraft(
                    category=ContentQualityCategory.DUPLICATE_PARAGRAPHS,
                    title=f"Substantial Paragraph Duplication ({len(duplicates)} instances)",
                    description=f"Detected repeated identical paragraphs on the page. Sample: '{sample_dup}'",
                    severity="LOW",
                    affected_url=self.target_url,
                    remediation_guidance="Consolidate repetitive content blocks into a single coherent section.",
                    impact_analysis="Increases page bloat and triggers search engine duplicate content penalties.",
                    raw_details={"duplicate_count": len(duplicates)},
                )
            )
        return findings

    def check_broken_internal_anchors(self) -> List[ContentQualityFindingDraft]:
        """Detect dead on-page fragment anchors (e.g. href='#services' where id='services' is missing)."""
        findings = []
        links = self.soup.find_all("a", href=True)
        # Collect all element IDs on the page
        element_ids: Set[str] = {el.get("id") for el in self.soup.find_all(id=True) if el.get("id")}

        dead_anchors = []
        empty_hrefs = 0
        for link in links:
            href = link["href"].strip()
            if href in ("#", ""):
                empty_hrefs += 1
            elif href.startswith("#") and len(href) > 1:
                anchor_target = href[1:]
                if anchor_target not in element_ids:
                    dead_anchors.append(href)

        if dead_anchors:
            findings.append(
                ContentQualityFindingDraft(
                    category=ContentQualityCategory.BROKEN_INTERNAL_ANCHOR,
                    title=f"Broken In-Page Anchor Links ({len(dead_anchors)} missing targets)",
                    description=f"Links reference non-existent element IDs on the page: {', '.join(dead_anchors[:5])}. Clicking them leads nowhere.",
                    severity="LOW",
                    affected_url=self.target_url,
                    remediation_guidance="Ensure every anchor link `#target` has a corresponding element with `id='target'`.",
                    impact_analysis="Frustrates users attempting to navigate to specific sections via in-page table of contents or jump links.",
                    raw_details={"dead_anchors": dead_anchors[:10]},
                )
            )

        if empty_hrefs > 5:
            findings.append(
                ContentQualityFindingDraft(
                    category=ContentQualityCategory.BROKEN_INTERNAL_ANCHOR,
                    title=f"Excessive Empty Action Anchors ({empty_hrefs} href='#' tags)",
                    description=f"Identified {empty_hrefs} <a> tags with empty or placeholder `href='#'` targets without proper button semantics.",
                    severity="INFO",
                    affected_url=self.target_url,
                    remediation_guidance="Replace dummy link elements with semantic <button type='button'> elements.",
                    impact_analysis="Confuses screen readers and causes unintended page jumps to the top when clicked.",
                    raw_details={"empty_href_count": empty_hrefs},
                )
            )
        return findings

    def check_generic_alt_text(self) -> List[ContentQualityFindingDraft]:
        """Detect images with generic unhelpful alt texts like 'image.png' or 'DSC_001'."""
        findings = []
        images = self.soup.find_all("img", alt=True)
        generic_alts = []
        for img in images:
            alt = img["alt"].strip().lower()
            if re.search(r"^(?:image|img|photo|picture|banner|untitled|screenshot|dsc_\d+)\.(?:jpg|png|jpeg|webp)$|^image$|^photo$", alt):
                generic_alts.append(alt)

        if generic_alts:
            findings.append(
                ContentQualityFindingDraft(
                    category=ContentQualityCategory.GENERIC_ALT_TEXT,
                    title=f"Low-Quality Filename Alt Text on Images ({len(generic_alts)} instances)",
                    description=f"Images use raw filenames or generic labels as alternative text: {', '.join(generic_alts[:5])}.",
                    severity="LOW",
                    affected_url=self.target_url,
                    remediation_guidance="Provide descriptive alt text conveying the actual subject and context of the image.",
                    impact_analysis="Degrades search image indexing and harms accessibility for visually impaired users.",
                    raw_details={"generic_alts": generic_alts[:10]},
                )
            )
        return findings
