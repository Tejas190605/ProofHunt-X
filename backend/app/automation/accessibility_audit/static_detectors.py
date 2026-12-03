"""Static DOM Accessibility Detectors (WCAG 2.1 A/AA)."""
import re
from typing import List
from bs4 import BeautifulSoup
from app.automation.accessibility_audit.models import AccessibilityFindingDraft


class AccessibilityDetector:
    """Analyzes HTML for WCAG accessibility violations."""

    def __init__(self, html_content: str, url: str):
        self.html = html_content
        self.url = url
        self.soup = BeautifulSoup(html_content, "html.parser")

    def run_all_checks(self) -> List[AccessibilityFindingDraft]:
        """Runs all WCAG accessibility checks."""
        findings: List[AccessibilityFindingDraft] = []
        findings.extend(self.check_image_alt_text())
        findings.extend(self.check_form_input_labels())
        findings.extend(self.check_html_lang())
        findings.extend(self.check_document_title())
        findings.extend(self.check_button_names())
        findings.extend(self.check_link_text())
        findings.extend(self.check_heading_hierarchy())
        findings.extend(self.check_iframe_titles())
        findings.extend(self.check_inline_color_contrast())
        return findings

    def check_image_alt_text(self) -> List[AccessibilityFindingDraft]:
        """WCAG 1.1.1 Non-text Content: Images must have an alt attribute."""
        findings = []
        images = self.soup.find_all("img")
        missing_alt = []

        for img in images:
            if not img.has_attr("alt"):
                src = img.get("src", "unknown")
                missing_alt.append(src)

        if missing_alt:
            findings.append(
                AccessibilityFindingDraft(
                    category="NON_TEXT_CONTENT",
                    title=f"Missing Alternative Text on {len(missing_alt)} Image(s)",
                    description=(
                        f"Found {len(missing_alt)} <img> element(s) without an 'alt' attribute. "
                        "Screen readers cannot convey the purpose or content of these images to visually impaired users."
                    ),
                    severity="HIGH",
                    affected_url=self.url,
                    component_selector="img:not([alt])",
                    wcag_criterion="WCAG 2.1 - 1.1.1 Non-text Content (Level A)",
                    reproduction_steps=[
                        f"Navigate to {self.url}",
                        "Inspect the DOM for <img> tags without alt attribute.",
                        f"Example image sources: {', '.join(missing_alt[:3])}",
                    ],
                    remediation_guidance=(
                        "Add a descriptive 'alt' attribute to all meaningful images. "
                        "For purely decorative images, supply an empty alt attribute (alt=\"\") or use aria-hidden=\"true\"."
                    ),
                    impact_analysis="Screen reader users are deprived of visual context or navigation cues provided by images.",
                    raw_details={"missing_images": missing_alt[:10], "total_images": len(images)},
                )
            )
        return findings

    def check_form_input_labels(self) -> List[AccessibilityFindingDraft]:
        """WCAG 1.3.1 Info and Relationships, 4.1.2 Name, Role, Value: Form inputs must have labels."""
        findings = []
        inputs = self.soup.find_all(["input", "select", "textarea"])
        unlabeled = []

        for inp in inputs:
            # Skip hidden, submit, button, reset, image inputs
            inp_type = inp.get("type", "text").lower()
            if inp_type in ["hidden", "submit", "button", "reset", "image"]:
                continue

            inp_id = inp.get("id")
            has_label = False

            # 1. aria-label or aria-labelledby
            if inp.get("aria-label") or inp.get("aria-labelledby"):
                has_label = True

            # 2. Associated <label for="id">
            if inp_id and self.soup.find("label", attrs={"for": inp_id}):
                has_label = True

            # 3. Wrapped inside <label>
            if inp.find_parent("label"):
                has_label = True

            if not has_label:
                name_or_id = inp_id or inp.get("name") or inp_type
                unlabeled.append(f"{inp.name}[type='{inp_type}']#{name_or_id}")

        if unlabeled:
            findings.append(
                AccessibilityFindingDraft(
                    category="FORM_LABELS",
                    title=f"Unlabeled Form Input(s) Detected ({len(unlabeled)} field(s))",
                    description=(
                        f"Identified {len(unlabeled)} form control(s) lacking associated accessible labels or ARIA naming attributes. "
                        "Assistive technologies cannot determine the purpose of these form fields."
                    ),
                    severity="HIGH",
                    affected_url=self.url,
                    component_selector="input:not([aria-label]), select, textarea",
                    wcag_criterion="WCAG 2.1 - 1.3.1 Info and Relationships (Level A), 4.1.2 Name, Role, Value (Level A)",
                    reproduction_steps=[
                        f"Navigate to {self.url}",
                        "Locate the form fields and observe missing <label> or aria-label attributes.",
                        f"Affected inputs: {', '.join(unlabeled[:3])}",
                    ],
                    remediation_guidance=(
                        "Associate every form control with an explicit <label for=\"id\"> element, "
                        "or supply an aria-label or aria-labelledby attribute describing the expected input."
                    ),
                    impact_analysis="Users utilizing screen readers or voice control cannot effectively fill out or submit forms.",
                    raw_details={"unlabeled_inputs": unlabeled[:10]},
                )
            )
        return findings

    def check_html_lang(self) -> List[AccessibilityFindingDraft]:
        """WCAG 3.1.1 Language of Page: The <html> tag must specify a valid 'lang' attribute."""
        findings = []
        html_tag = self.soup.find("html")
        if not html_tag or not html_tag.get("lang") or not html_tag.get("lang").strip():
            findings.append(
                AccessibilityFindingDraft(
                    category="PAGE_LANGUAGE",
                    title="Missing or Empty 'lang' Attribute on <html> Element",
                    description=(
                        "The root <html> tag does not have a valid 'lang' attribute. "
                        "Assistive technologies cannot determine the natural language of the document to adjust pronunciation and text-to-speech engines."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="html",
                    wcag_criterion="WCAG 2.1 - 3.1.1 Language of Page (Level A)",
                    reproduction_steps=[
                        f"Fetch source code of {self.url}",
                        "Inspect the <html> tag and observe the absence of a lang attribute.",
                    ],
                    remediation_guidance="Add a valid BCP 47 language code to the <html> tag, e.g., <html lang=\"en\">.",
                    impact_analysis="Screen readers may use incorrect accent, pronunciation, or translation rules, degrading comprehensibility.",
                    raw_details={"html_tag_attributes": dict(html_tag.attrs) if html_tag else {}},
                )
            )
        return findings

    def check_document_title(self) -> List[AccessibilityFindingDraft]:
        """WCAG 2.4.2 Page Titled: Every web page must have a descriptive <title>."""
        findings = []
        title_tag = self.soup.find("title")
        title_text = title_tag.get_text().strip() if title_tag else ""

        if not title_tag or not title_text:
            findings.append(
                AccessibilityFindingDraft(
                    category="PAGE_TITLE",
                    title="Missing or Empty Document <title>",
                    description=(
                        "The document is missing a <title> element or the title contains only whitespace. "
                        "Page titles are critical for tab navigation, screen reader announcement, and user orientation."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="head > title",
                    wcag_criterion="WCAG 2.1 - 2.4.2 Page Titled (Level A)",
                    reproduction_steps=[
                        f"Inspect HTML <head> of {self.url}",
                        "Check for the presence and content of the <title> tag.",
                    ],
                    remediation_guidance="Provide a concise, descriptive <title> in the <head> section explaining the page topic or purpose.",
                    impact_analysis="Users who rely on screen readers or tab navigation cannot quickly discern page contents.",
                    raw_details={},
                )
            )
        return findings

    def check_button_names(self) -> List[AccessibilityFindingDraft]:
        """WCAG 4.1.2 Name, Role, Value: Buttons must have accessible text or aria-label."""
        findings = []
        buttons = self.soup.find_all("button")
        unnamed_buttons = []

        for btn in buttons:
            text = btn.get_text().strip()
            aria_label = btn.get("aria-label", "").strip()
            aria_labelledby = btn.get("aria-labelledby", "").strip()
            title = btn.get("title", "").strip()

            if not text and not aria_label and not aria_labelledby and not title:
                # Check if it contains an image with alt text
                inner_img = btn.find("img", attrs={"alt": True})
                if not inner_img or not inner_img.get("alt", "").strip():
                    btn_id = btn.get("id") or btn.get("class", "button")
                    unnamed_buttons.append(str(btn_id))

        if unnamed_buttons:
            findings.append(
                AccessibilityFindingDraft(
                    category="BUTTON_NAME",
                    title=f"Button(s) Without Accessible Names ({len(unnamed_buttons)} button(s))",
                    description=(
                        f"Found {len(unnamed_buttons)} <button> element(s) with no discernible text, aria-label, or title. "
                        "Assistive technologies announce these as unlabelled buttons, making their action unknown."
                    ),
                    severity="HIGH",
                    affected_url=self.url,
                    component_selector="button:empty",
                    wcag_criterion="WCAG 2.1 - 4.1.2 Name, Role, Value (Level A)",
                    reproduction_steps=[
                        f"Inspect buttons on {self.url}",
                        f"Affected button identifiers: {', '.join(unnamed_buttons[:3])}",
                    ],
                    remediation_guidance="Ensure every button contains visible text or an aria-label attribute specifying its action.",
                    impact_analysis="Users cannot determine what action will occur when triggering the button.",
                    raw_details={"unnamed_buttons": unnamed_buttons[:10]},
                )
            )
        return findings

    def check_link_text(self) -> List[AccessibilityFindingDraft]:
        """WCAG 2.4.4 Link Purpose (In Context): Avoid vague link text like 'click here' or empty links."""
        findings = []
        links = self.soup.find_all("a", href=True)
        vague_patterns = [r"^(click\s+here|read\s+more|more|learn\s+more|link|here)$"]
        vague_links = []
        empty_links = []

        for a in links:
            text = a.get_text().strip().lower()
            aria_label = a.get("aria-label", "").strip()
            if not text and not aria_label:
                if not a.find("img", attrs={"alt": True}):
                    empty_links.append(a.get("href"))
            elif any(re.match(p, text) for p in vague_patterns) and not aria_label:
                vague_links.append(f"'{text}' -> {a.get('href')}")

        if empty_links:
            findings.append(
                AccessibilityFindingDraft(
                    category="EMPTY_LINK",
                    title=f"Empty Link(s) Lacking Text or Accessible Name ({len(empty_links)} link(s))",
                    description=(
                        f"Discovered {len(empty_links)} hyperlink(s) with no inner text, alt text, or aria-label. "
                        "Assistive technologies cannot announce the destination or purpose of these links."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="a:empty",
                    wcag_criterion="WCAG 2.1 - 2.4.4 Link Purpose (In Context) (Level A)",
                    reproduction_steps=[
                        f"Inspect <a> elements on {self.url}",
                        f"Sample empty link hrefs: {', '.join(empty_links[:3])}",
                    ],
                    remediation_guidance="Provide informative link text or an aria-label describing the destination.",
                    impact_analysis="Users navigating links by tab or rotor list receive no information on where the link points.",
                    raw_details={"empty_links": empty_links[:10]},
                )
            )

        if vague_links:
            findings.append(
                AccessibilityFindingDraft(
                    category="VAGUE_LINK_TEXT",
                    title=f"Generic or Vague Link Text Detected ({len(vague_links)} link(s))",
                    description=(
                        f"Detected {len(vague_links)} link(s) using non-descriptive phrases such as 'click here' or 'read more'. "
                        "When links are read out of context in link lists, their purpose is ambiguous."
                    ),
                    severity="LOW",
                    affected_url=self.url,
                    component_selector="a",
                    wcag_criterion="WCAG 2.1 - 2.4.4 Link Purpose (In Context) (Level A)",
                    reproduction_steps=[
                        f"Search links on {self.url} for generic text.",
                        f"Examples: {', '.join(vague_links[:3])}",
                    ],
                    remediation_guidance="Use descriptive link text that conveys the destination independently, or supplement with aria-label.",
                    impact_analysis="Non-sighted users navigating via screen reader link lists cannot distinguish between multiple vague links.",
                    raw_details={"vague_links": vague_links[:10]},
                )
            )
        return findings

    def check_heading_hierarchy(self) -> List[AccessibilityFindingDraft]:
        """WCAG 1.3.1 Info and Relationships: Check for missing <h1> or skipped heading levels."""
        findings = []
        headings = self.soup.find_all(["h1", "h2", "h3", "h4", "h5", "h6"])

        h1s = [h for h in headings if h.name == "h1"]
        if not h1s:
            findings.append(
                AccessibilityFindingDraft(
                    category="HEADING_HIERARCHY",
                    title="Missing Primary Heading (<h1>)",
                    description=(
                        "The document does not contain an <h1> heading. A top-level heading provides an immediate structural anchor "
                        "for screen reader users scanning the page outline."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="body",
                    wcag_criterion="WCAG 2.1 - 1.3.1 Info and Relationships (Level A)",
                    reproduction_steps=[
                        f"Inspect headings on {self.url}",
                        "Observe that no <h1> tag is present in the document outline.",
                    ],
                    remediation_guidance="Include a single descriptive <h1> representing the main topic or purpose of the page.",
                    impact_analysis="Users navigating via heading shortcut keys are unable to locate the primary content region.",
                    raw_details={"total_headings": len(headings)},
                )
            )

        # Check for skipped heading levels (e.g. h1 directly to h3 or h4)
        skipped_jumps = []
        prev_level = None
        for h in headings:
            level = int(h.name[1])
            if prev_level is not None and (level - prev_level) > 1:
                text = h.get_text(" ", strip=True)[:40]
                skipped_jumps.append(f"h{prev_level} -> h{level} ('{text}')")
            prev_level = level

        if skipped_jumps:
            findings.append(
                AccessibilityFindingDraft(
                    category="HEADING_HIERARCHY_SKIP",
                    title=f"Skipped Heading Hierarchy Level ({skipped_jumps[0]})",
                    description=(
                        f"Heading structure skips semantic level(s): {', '.join(skipped_jumps[:3])}. "
                        "Logical sequential heading progression aids screen reader document outline navigation."
                    ),
                    severity="LOW",
                    affected_url=self.url,
                    component_selector="h1, h2, h3, h4, h5, h6",
                    wcag_criterion="WCAG 2.1 - 1.3.1 Info and Relationships (Level A)",
                    reproduction_steps=[
                        f"Inspect heading tags in document order on {self.url}.",
                        f"Detected skipped jump(s): {', '.join(skipped_jumps[:3])}",
                    ],
                    remediation_guidance="Ensure heading levels advance incrementally without skipping ranks (e.g. h1 -> h2 -> h3).",
                    impact_analysis="Assistive technology users may assume intermediate section content was omitted.",
                    raw_details={"skipped_jumps": skipped_jumps, "heading_sequence": [h.name for h in headings[:20]]},
                )
            )
        return findings

    @staticmethod
    def _parse_css_color(value: str):
        """Parse #RGB, #RRGGBB, or rgb(r,g,b) into normalized (r, g, b) integers in [0, 255]."""
        v = (value or "").strip().lower().rstrip("!important").strip()
        m6 = re.match(r"^#([0-9a-f]{6})$", v)
        if m6:
            hx = m6.group(1)
            return int(hx[0:2], 16), int(hx[2:4], 16), int(hx[4:6], 16)
        m3 = re.match(r"^#([0-9a-f]{3})$", v)
        if m3:
            hx = m3.group(1)
            return int(hx[0] * 2, 16), int(hx[1] * 2, 16), int(hx[2] * 2, 16)
        m_rgb = re.match(r"^rgb\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*\)$", v)
        if m_rgb:
            return tuple(min(255, int(m_rgb.group(i))) for i in (1, 2, 3))
        named = {"white": (255, 255, 255), "black": (0, 0, 0)}
        return named.get(v)

    @staticmethod
    def _relative_luminance(rgb) -> float:
        """WCAG 2.1 relative luminance calculation."""
        def _chan(c: int) -> float:
            s = c / 255.0
            return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4
        r, g, b = rgb
        return 0.2126 * _chan(r) + 0.7152 * _chan(g) + 0.0722 * _chan(b)

    @classmethod
    def _contrast_ratio(cls, fg, bg) -> float:
        l1 = cls._relative_luminance(fg)
        l2 = cls._relative_luminance(bg)
        hi, lo = max(l1, l2), min(l1, l2)
        return (hi + 0.05) / (lo + 0.05)

    @staticmethod
    def _extract_inline_prop(style: str, names) -> str:
        for decl in (style or "").split(";"):
            if ":" not in decl:
                continue
            prop, val = decl.split(":", 1)
            if prop.strip().lower() in names:
                return val.strip()
        return ""

    def check_inline_color_contrast(self) -> List[AccessibilityFindingDraft]:
        """WCAG 1.4.3 Contrast (Minimum): Deterministic check on elements declaring explicit inline colors."""
        findings = []
        low_contrast_items = []

        for el in self.soup.find_all(["p", "span", "a", "li", "td", "th", "label", "h1", "h2", "h3", "h4", "h5", "h6", "button", "div"]):
            style = el.get("style") or ""
            fg_raw = self._extract_inline_prop(style, {"color"})
            if not fg_raw:
                continue
            fg_rgb = self._parse_css_color(fg_raw)
            if not fg_rgb:
                continue
            text = el.get_text(" ", strip=True)
            if not text:
                continue

            # Walk self -> ancestors for explicit background / background-color
            bg_rgb = None
            bg_raw = ""
            node = el
            while node is not None and hasattr(node, "get"):
                node_style = node.get("style") or ""
                cand = self._extract_inline_prop(node_style, {"background-color", "background"})
                if cand:
                    parsed_bg = self._parse_css_color(cand.split()[0])
                    if parsed_bg:
                        bg_rgb = parsed_bg
                        bg_raw = cand
                        break
                if node.name == "body" and node.get("bgcolor"):
                    parsed_bg = self._parse_css_color(node.get("bgcolor"))
                    if parsed_bg:
                        bg_rgb = parsed_bg
                        bg_raw = node.get("bgcolor")
                        break
                node = node.parent

            if not bg_rgb:
                continue

            ratio = self._contrast_ratio(fg_rgb, bg_rgb)
            threshold = 4.5
            fs_raw = self._extract_inline_prop(style, {"font-size"})
            m_px = re.match(r"^(\d+(?:\.\d+)?)px$", fs_raw.lower())
            if m_px and float(m_px.group(1)) >= 24.0:
                threshold = 3.0

            if ratio < threshold:
                low_contrast_items.append({
                    "tag": el.name,
                    "fg": fg_raw,
                    "bg": bg_raw,
                    "ratio": round(ratio, 2),
                    "threshold": threshold,
                    "text_sample": text[:60],
                })

        if low_contrast_items:
            worst = min(low_contrast_items, key=lambda x: x["ratio"])
            findings.append(
                AccessibilityFindingDraft(
                    category="COLOR_CONTRAST",
                    title=f"Insufficient Color Contrast Detected (Ratio {worst['ratio']}:1 < {worst['threshold']}:1)",
                    description=(
                        f"Element <{worst['tag']}> renders inline foreground color '{worst['fg']}' against background "
                        f"'{worst['bg']}' with WCAG 2.1 contrast ratio {worst['ratio']}:1 (below {worst['threshold']}:1 minimum)."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector=f"{worst['tag']}[style*='color']",
                    wcag_criterion="WCAG 2.1 - 1.4.3 Contrast (Minimum) (Level AA)",
                    reproduction_steps=[
                        f"Inspect inline color '{worst['fg']}' vs '{worst['bg']}' on <{worst['tag']}> at {self.url}",
                        f"Measured WCAG luminance ratio: {worst['ratio']}:1.",
                    ],
                    remediation_guidance="Adjust foreground or background color tokens to achieve at least 4.5:1 contrast for body text (3.0:1 for large text).",
                    impact_analysis="Users with low vision or color-vision deficiency cannot reliably read low-contrast copy.",
                    raw_details={"violations": low_contrast_items[:5]},
                )
            )
        return findings

    def check_iframe_titles(self) -> List[AccessibilityFindingDraft]:
        """WCAG 4.1.2 Name, Role, Value: <iframe> elements must have a title attribute."""
        findings = []
        iframes = self.soup.find_all("iframe")
        untitled_iframes = []

        for iframe in iframes:
            title = iframe.get("title", "").strip()
            if not title:
                src = iframe.get("src", "about:blank")
                untitled_iframes.append(src)

        if untitled_iframes:
            findings.append(
                AccessibilityFindingDraft(
                    category="IFRAME_TITLE",
                    title=f"Embedded <iframe> Without Title Attribute ({len(untitled_iframes)} iframe(s))",
                    description=(
                        f"Found {len(untitled_iframes)} <iframe> element(s) lacking a 'title' attribute. "
                        "Screen readers require an iframe title to announce the nature and purpose of embedded frames."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="iframe:not([title])",
                    wcag_criterion="WCAG 2.1 - 4.1.2 Name, Role, Value (Level A)",
                    reproduction_steps=[
                        f"Inspect <iframe> elements on {self.url}",
                        f"Affected sources: {', '.join(untitled_iframes[:3])}",
                    ],
                    remediation_guidance="Add a descriptive 'title' attribute to every <iframe> element describing its contents.",
                    impact_analysis="Screen reader users cannot decide whether to enter or bypass the embedded frame.",
                    raw_details={"untitled_iframes": untitled_iframes[:10]},
                )
            )
        return findings

