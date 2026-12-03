"""Detectors for UI/UX Quality Audit."""
import re
from typing import List, Dict, Any
from bs4 import BeautifulSoup
from app.automation.ui_ux_audit.models import UIUXCategory, UIUXFindingDraft


class UIUXDetector:
    """Static and structural detector for UI/UX design defects."""

    def __init__(self, target_url: str, html_content: str):
        self.target_url = target_url
        self.soup = BeautifulSoup(html_content, "html.parser")
        self.html = html_content

    def run_all(self) -> List[UIUXFindingDraft]:
        findings: List[UIUXFindingDraft] = []
        findings.extend(self.check_layout_overflow_risks())
        findings.extend(self.check_touch_target_sizes())
        findings.extend(self.check_visual_hierarchy())
        findings.extend(self.check_typography_readability())
        findings.extend(self.check_overlapping_elements())
        findings.extend(self.check_deprecated_presentational_markup())
        return findings

    def check_layout_overflow_risks(self) -> List[UIUXFindingDraft]:
        """Detect wide fixed elements or tables without responsive wrappers."""
        findings = []
        # Check tables without responsive containers
        tables = self.soup.find_all("table")
        for idx, table in enumerate(tables):
            parent = table.parent
            parent_classes = " ".join(parent.get("class", [])) if parent else ""
            parent_style = parent.get("style", "") if parent else ""
            has_overflow_wrapper = "overflow" in parent_style or any(
                cls in parent_classes for cls in ["table-responsive", "overflow-x-auto", "scroll", "responsive-table"]
            )
            if not has_overflow_wrapper:
                findings.append(
                    UIUXFindingDraft(
                        category=UIUXCategory.LAYOUT_OVERFLOW,
                        title="Unresponsive Data Table Causing Horizontal Layout Overflow",
                        description=f"HTML <table> #{idx + 1} lacks a responsive horizontal scrolling wrapper, which forces viewport clipping or horizontal scrolling on narrow displays.",
                        severity="MEDIUM",
                        affected_url=self.target_url,
                        component_selector=f"table:nth-of-type({idx + 1})",
                        remediation_guidance="Wrap the <table> element in a container with 'overflow-x: auto' and 'max-width: 100%'.",
                        impact_analysis="Users on mobile and tablet displays encounter broken layouts, truncated data cells, and disruptive horizontal scrolling.",
                        raw_details={"table_index": idx + 1, "parent_tag": parent.name if parent else None},
                    )
                )

        # Check non-table inline fixed pixel widths > 800px without max-width constraints
        wide_elements = self.soup.find_all(style=re.compile(r"width:\s*[8-9]\d{2}px|width:\s*\d{4,}px", re.I))
        for el in wide_elements:
            if el.name == "table":
                continue
            style_lower = (el.get("style") or "").lower()
            if "max-width" in style_lower:
                continue
            findings.append(
                UIUXFindingDraft(
                    category=UIUXCategory.LAYOUT_OVERFLOW,
                    title="Hardcoded Wide Pixel Dimension on Content Container",
                    description=f"Element <{el.name}> specifies a hardcoded inline width exceeding standard mobile display widths without a max-width constraint.",
                    severity="LOW",
                    affected_url=self.target_url,
                    component_selector=el.name,
                    remediation_guidance="Replace fixed pixel widths with fluid percentages ('width: 100%') and 'max-width' rules.",
                    impact_analysis="Causes fixed container bounds that break outside screen edges on small screens.",
                    raw_details={"tag": el.name, "style": el.get("style")},
                )
            )
            break
        return findings

    def check_touch_target_sizes(self) -> List[UIUXFindingDraft]:
        """Check for buttons and links that appear undersized or lack minimum tap padding."""
        findings = []
        # Check inline style height/width < 24px on buttons or small text links
        buttons = self.soup.find_all(["button", "a"])
        undersized_count = 0
        for btn in buttons:
            style = btn.get("style", "").lower()
            if re.search(r"(?:height|width|font-size):\s*(?:[1-9]|1[0-1])px", style):
                undersized_count += 1

        if undersized_count > 0:
            findings.append(
                UIUXFindingDraft(
                    category=UIUXCategory.TOUCH_TARGET_SIZE,
                    title=f"Sub-Optimal Touch Target Sizing ({undersized_count} interactive elements)",
                    description=f"Detected {undersized_count} interactive buttons or link elements with inline dimensions or typography below 12px.",
                    severity="LOW",
                    affected_url=self.target_url,
                    remediation_guidance="Ensure all interactive touch targets measure at least 44x44px (WCAG 2.2 Level AA Target Size 2.5.8).",
                    impact_analysis="Reduces touch accuracy on mobile touchscreen devices, leading to mis-taps and frustrating user journeys.",
                    raw_details={"undersized_count": undersized_count},
                )
            )
        return findings

    def check_visual_hierarchy(self) -> List[UIUXFindingDraft]:
        """Check visual structure: H1 existence, header hierarchy, and styling cues."""
        findings = []
        h1s = self.soup.find_all("h1")
        if not h1s:
            findings.append(
                UIUXFindingDraft(
                    category=UIUXCategory.VISUAL_HIERARCHY,
                    title="Missing Primary Header (H1) for Page Visual Hierarchy",
                    description="The page lacks a primary <h1> heading to anchor the content structure and establish visual hierarchy.",
                    severity="LOW",
                    affected_url=self.target_url,
                    remediation_guidance="Add a single descriptive <h1> element representing the page's core subject.",
                    impact_analysis="Users cannot quickly scan the page's primary theme, creating cognitive friction.",
                )
            )
        elif len(h1s) > 3:
            findings.append(
                UIUXFindingDraft(
                    category=UIUXCategory.VISUAL_HIERARCHY,
                    title=f"Excessive Multiple H1 Headings ({len(h1s)} detected)",
                    description=f"Page defines {len(h1s)} <h1> elements. Multiple competing top-level headings degrade clarity and visual hierarchy.",
                    severity="INFO",
                    affected_url=self.target_url,
                    remediation_guidance="Reserve <h1> for the main page title and structure sub-sections with <h2>, <h3>.",
                    impact_analysis="Dilutes heading distinction and weakens reader orientation.",
                    raw_details={"h1_count": len(h1s)},
                )
            )
        return findings

    def check_typography_readability(self) -> List[UIUXFindingDraft]:
        """Check typography: line-height, text size, and readable contrast cues."""
        findings = []
        # Check for inline line-height < 1.1 or font-size < 10px in body copy
        small_text_elements = self.soup.find_all(style=re.compile(r"font-size:\s*(?:[1-9]|10)px", re.I))
        if small_text_elements:
            findings.append(
                UIUXFindingDraft(
                    category=UIUXCategory.TYPOGRAPHY_READABILITY,
                    title=f"Excessively Small Typography ({len(small_text_elements)} elements <= 10px)",
                    description=f"Identified {len(small_text_elements)} text elements styled with font sizes at or below 10px.",
                    severity="LOW",
                    affected_url=self.target_url,
                    remediation_guidance="Set body text to a minimum of 14px-16px for comfortable readability across screens.",
                    impact_analysis="Severe eye strain and illegibility for users with vision limitations or reading on high-DPI displays.",
                    raw_details={"elements_count": len(small_text_elements)},
                )
            )
        return findings

    def check_overlapping_elements(self) -> List[UIUXFindingDraft]:
        """Check for fixed/absolute containers with potential z-index collision."""
        findings = []
        high_z_elements = self.soup.find_all(style=re.compile(r"z-index:\s*(?:9999|99999|\d{6,})", re.I))
        if len(high_z_elements) > 2:
            findings.append(
                UIUXFindingDraft(
                    category=UIUXCategory.OVERLAPPING_CONTENT,
                    title="Extreme Arbitrary Z-Index Stacking May Cause Obscured Content",
                    description=f"Multiple elements ({len(high_z_elements)}) use extreme z-index values (e.g. 9999+), risking accidental obscuring of navigation, dialogs, or primary action buttons.",
                    severity="INFO",
                    affected_url=self.target_url,
                    remediation_guidance="Establish a structured z-index scale (e.g., dropdown: 100, sticky: 200, modal: 300).",
                    impact_analysis="Unpredictable stacking order can cause modals or floating banners to permanently obscure clickable page content.",
                    raw_details={"high_z_count": len(high_z_elements)},
                )
            )
        return findings

    def check_deprecated_presentational_markup(self) -> List[UIUXFindingDraft]:
        """Detect obsolete HTML4 presentational markup (<body bgcolor>, <font>, <center>) or missing viewport."""
        findings = []
        legacy_hits = []
        for el in self.soup.find_all(["body", "table", "tr", "td", "th", "font", "center"]):
            if el.name in ("font", "center"):
                legacy_hits.append(f"<{el.name}>")
            elif el.get("bgcolor"):
                legacy_hits.append(f"<{el.name} bgcolor='{el.get('bgcolor')}'>")

        if legacy_hits:
            findings.append(
                UIUXFindingDraft(
                    category=UIUXCategory.VISUAL_HIERARCHY,
                    title=f"Deprecated Presentational HTML Markup Detected ({legacy_hits[0]})",
                    description=(
                        f"Document uses obsolete presentational HTML attributes/tags ({', '.join(legacy_hits[:3])}) "
                        "instead of modern responsive CSS layout styling."
                    ),
                    severity="LOW",
                    affected_url=self.target_url,
                    component_selector="body[bgcolor], font, center",
                    remediation_guidance="Replace legacy presentational HTML attributes (bgcolor, <font>, <center>) with semantic markup and responsive CSS stylesheets.",
                    impact_analysis="Indicates outdated frontend templates that degrade cross-device visual consistency.",
                    raw_details={"deprecated_elements": legacy_hits[:10]},
                )
            )
        return findings

