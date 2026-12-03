"""Detectors for Mobile Compatibility & Responsive Layouts."""
import re
from typing import List, Dict, Any
from bs4 import BeautifulSoup
from app.automation.mobile_compatibility_audit.models import (
    MobileCompatibilityCategory,
    MobileCompatibilityFindingDraft,
)


class MobileCompatibilityDetector:
    """Evaluates viewport tags, zoom scaling restrictions, unresponsive assets, and mobile usability."""

    def __init__(self, target_url: str, html_content: str):
        self.target_url = target_url
        self.soup = BeautifulSoup(html_content, "html.parser")
        self.html = html_content

    def run_all(self) -> List[MobileCompatibilityFindingDraft]:
        findings: List[MobileCompatibilityFindingDraft] = []
        findings.extend(self.check_viewport_meta())
        findings.extend(self.check_unresponsive_media())
        findings.extend(self.check_fixed_tables())
        findings.extend(self.check_touch_spacing())
        return findings

    def check_viewport_meta(self) -> List[MobileCompatibilityFindingDraft]:
        """Check for missing or improperly configured viewport meta tags."""
        findings = []
        viewport = self.soup.find("meta", attrs={"name": re.compile(r"^viewport$", re.I)})
        if not viewport or not viewport.get("content"):
            findings.append(
                MobileCompatibilityFindingDraft(
                    category=MobileCompatibilityCategory.MISSING_VIEWPORT,
                    title="Missing Mobile Viewport Meta Tag",
                    description="The document does not define a `<meta name='viewport'>` tag. Mobile browsers will render the page at desktop width (typically 980px) and scale it down.",
                    severity="HIGH",
                    affected_url=self.target_url,
                    component_selector="head > meta[name='viewport']",
                    remediation_guidance="Add `<meta name='viewport' content='width=device-width, initial-scale=1.0'>` inside the `<head>` section.",
                    impact_analysis="Forces mobile users to pinch-to-zoom and pan horizontally; causes severe degradation of mobile search ranking.",
                )
            )
            return findings

        content = viewport.get("content", "").lower()
        if "width=device-width" not in content:
            findings.append(
                MobileCompatibilityFindingDraft(
                    category=MobileCompatibilityCategory.MISSING_VIEWPORT,
                    title="Incomplete Viewport Meta Configuration (Missing device-width)",
                    description=f"Viewport tag content '{content}' does not include 'width=device-width', failing to adapt the layout to client screen dimensions.",
                    severity="MEDIUM",
                    affected_url=self.target_url,
                    component_selector="head > meta[name='viewport']",
                    remediation_guidance="Set viewport content to: `width=device-width, initial-scale=1.0`.",
                    impact_analysis="Prevents proper responsive scaling across varied smartphone screen densities.",
                    raw_details={"content": content},
                )
            )

        if "user-scalable=no" in content or "user-scalable=0" in content or "maximum-scale=1" in content:
            findings.append(
                MobileCompatibilityFindingDraft(
                    category=MobileCompatibilityCategory.ZOOM_RESTRICTION,
                    title="User Pinch-to-Zoom Disabled in Viewport Meta",
                    description=f"Viewport specifies `{content}`, which artificially disables or restricts user pinch-to-zoom gestures.",
                    severity="MEDIUM",
                    affected_url=self.target_url,
                    component_selector="head > meta[name='viewport']",
                    remediation_guidance="Remove `user-scalable=no` and allow users to zoom up to at least 2.0x (WCAG 1.4.4 Resize text).",
                    impact_analysis="Creates major accessibility barriers for users with low vision who rely on pinch-to-zoom.",
                    raw_details={"content": content},
                )
            )

        return findings

    def check_unresponsive_media(self) -> List[MobileCompatibilityFindingDraft]:
        """Detect images and iframes with fixed wide pixel widths without responsive CSS classes."""
        findings = []
        fixed_media = []
        for media_tag in self.soup.find_all(["img", "iframe", "video"]):
            w_attr = media_tag.get("width")
            style = media_tag.get("style", "").lower()

            # Check if width attribute > 400
            try:
                if w_attr and int(w_attr) > 400 and "max-width" not in style:
                    fixed_media.append((media_tag.name, w_attr, media_tag.get("src", "unknown")[:60]))
            except ValueError:
                pass

        if fixed_media:
            findings.append(
                MobileCompatibilityFindingDraft(
                    category=MobileCompatibilityCategory.UNRESPONSIVE_MEDIA,
                    title=f"Unresponsive Fixed-Width Embedded Media ({len(fixed_media)} items)",
                    description=f"Detected {len(fixed_media)} media elements with hardcoded HTML widths exceeding 400px without responsive max-width rules. Sample: {fixed_media[0][0]} width='{fixed_media[0][1]}'.",
                    severity="MEDIUM",
                    affected_url=self.target_url,
                    remediation_guidance="Apply global CSS rules: `img, iframe, video { max-width: 100%; height: auto; }`.",
                    impact_analysis="Forces mobile viewports to stretch beyond screen edges, creating horizontal scrolling and breaking container alignment.",
                    raw_details={"fixed_media_count": len(fixed_media), "samples": fixed_media[:5]},
                )
            )
        return findings

    def check_fixed_tables(self) -> List[MobileCompatibilityFindingDraft]:
        """Check for HTML tables lacking mobile wrappers."""
        findings = []
        tables = self.soup.find_all("table")
        for idx, table in enumerate(tables):
            parent = table.parent
            parent_classes = " ".join(parent.get("class", [])) if parent else ""
            if not any(c in parent_classes for c in ["table-responsive", "responsive", "overflow-x-auto"]):
                findings.append(
                    MobileCompatibilityFindingDraft(
                        category=MobileCompatibilityCategory.NON_RESPONSIVE_TABLE,
                        title=f"Non-Responsive Table Without Mobile Scroll Wrapper (#{idx + 1})",
                        description=f"Table #{idx + 1} does not reside within a horizontal scroll container or responsive card layout.",
                        severity="LOW",
                        affected_url=self.target_url,
                        component_selector=f"table:nth-of-type({idx + 1})",
                        remediation_guidance="Wrap the table in a container styled with `overflow-x: auto; -webkit-overflow-scrolling: touch;`.",
                        impact_analysis="Causes tables to overflow screen boundaries or clip columns on mobile devices.",
                    )
                )
        return findings

    def check_touch_spacing(self) -> List[MobileCompatibilityFindingDraft]:
        """Check for clustered nav items or links without spacing."""
        findings = []
        navs = self.soup.find_all(["nav", "ul", "ol"])
        tight_nav_count = 0
        for nav in navs:
            links = nav.find_all("a")
            if len(links) >= 4:
                # If links have no class or inline style with padding
                unpadded = sum(1 for a in links if not a.get("class") and not a.get("style"))
                if unpadded == len(links):
                    tight_nav_count += 1

        if tight_nav_count > 0:
            findings.append(
                MobileCompatibilityFindingDraft(
                    category=MobileCompatibilityCategory.TIGHT_TOUCH_SPACING,
                    title="Compact Navigation Links Lacking Mobile Touch Padding",
                    description=f"Detected {tight_nav_count} navigation lists where links appear clustered without mobile touch padding.",
                    severity="INFO",
                    affected_url=self.target_url,
                    remediation_guidance="Ensure navigation links have at least 8px padding and 44px tap target height on mobile screens.",
                    impact_analysis="Increases accidental mis-clicks when users browse menus on small handheld touchscreens.",
                    raw_details={"tight_nav_count": tight_nav_count},
                )
            )
        return findings

