"""Static DOM Search Engine Optimization (SEO) Detectors."""
from typing import List
from bs4 import BeautifulSoup
from app.automation.seo_audit.models import SEOFindingDraft


class SEODetector:
    """Analyzes HTML for search engine crawlability and indexability defects."""

    def __init__(self, html_content: str, url: str):
        self.html = html_content
        self.url = url
        self.soup = BeautifulSoup(html_content, "html.parser")

    def run_all_checks(self) -> List[SEOFindingDraft]:
        """Runs all SEO compliance checks."""
        findings: List[SEOFindingDraft] = []
        findings.extend(self.check_meta_description())
        findings.extend(self.check_canonical_url())
        findings.extend(self.check_h1_tags())
        findings.extend(self.check_open_graph())
        findings.extend(self.check_robots_meta())
        findings.extend(self.check_title_optimization())
        findings.extend(self.check_structured_data())
        return findings

    def check_meta_description(self) -> List[SEOFindingDraft]:
        """Checks for missing, empty, or suboptimal meta descriptions."""
        findings = []
        meta_desc = self.soup.find("meta", attrs={"name": lambda x: x and x.lower() == "description"})
        content = meta_desc.get("content", "").strip() if meta_desc else ""

        if not meta_desc or not content:
            findings.append(
                SEOFindingDraft(
                    category="META_DESCRIPTION",
                    title="Missing or Empty Meta Description",
                    description=(
                        "The page lacks a meta description tag (<meta name=\"description\">). "
                        "Search engines rely on meta descriptions to generate snippet previews in search engine results pages (SERPs)."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="head > meta[name='description']",
                    reproduction_steps=[
                        f"Fetch HTML source of {self.url}",
                        "Check <head> section for <meta name=\"description\"> tag.",
                    ],
                    remediation_guidance="Add a descriptive <meta name=\"description\" content=\"...\"> tag between 50 and 160 characters.",
                    impact_analysis="Without a meta description, search engines auto-generate arbitrary text snippets, potentially hurting click-through rates.",
                    raw_details={},
                )
            )
        elif len(content) < 30 or len(content) > 300:
            findings.append(
                SEOFindingDraft(
                    category="META_DESCRIPTION_LENGTH",
                    title=f"Suboptimal Meta Description Length ({len(content)} characters)",
                    description=(
                        f"The meta description is {len(content)} characters long. "
                        "Descriptions under 50 characters may lack sufficient context, while those over 160 characters will be truncated in SERPs."
                    ),
                    severity="LOW",
                    affected_url=self.url,
                    component_selector="head > meta[name='description']",
                    reproduction_steps=[
                        f"Inspect meta description content length on {self.url}: '{content[:60]}...'",
                    ],
                    remediation_guidance="Keep meta descriptions between 50 and 160 characters for optimal search snippet display.",
                    impact_analysis="Truncation in search snippets may hide key value propositions from prospective visitors.",
                    raw_details={"length": len(content), "snippet": content[:100]},
                )
            )
        return findings

    def check_canonical_url(self) -> List[SEOFindingDraft]:
        """Checks for canonical URL link tag to avoid duplicate content penalties."""
        findings = []
        canonical = self.soup.find("link", attrs={"rel": lambda x: x and "canonical" in x.lower() if isinstance(x, str) else False})
        if not canonical or not canonical.get("href"):
            findings.append(
                SEOFindingDraft(
                    category="CANONICAL_URL",
                    title="Missing Canonical URL Tag",
                    description=(
                        "The page does not specify a canonical URL (<link rel=\"canonical\" href=\"...\">). "
                        "Canonical tags inform search engines of the authoritative URL for content available under multiple URLs or parameters."
                    ),
                    severity="LOW",
                    affected_url=self.url,
                    component_selector="head > link[rel='canonical']",
                    reproduction_steps=[
                        f"Fetch source code of {self.url}",
                        "Inspect <head> for <link rel=\"canonical\">.",
                    ],
                    remediation_guidance="Specify an absolute self-referential or master canonical URL in the <head> element.",
                    impact_analysis="Search engines may split link equity across duplicate URL variants (HTTP/HTTPS, trailing slashes, tracking parameters).",
                    raw_details={},
                )
            )
        return findings

    def check_h1_tags(self) -> List[SEOFindingDraft]:
        """Checks for missing or multiple <h1> tags on the page."""
        findings = []
        h1_tags = self.soup.find_all("h1")

        if not h1_tags:
            findings.append(
                SEOFindingDraft(
                    category="H1_TAG_MISSING",
                    title="Missing Primary Heading (<h1>)",
                    description=(
                        "The document does not contain an <h1> tag. "
                        "The <h1> tag represents the primary topic of the page and is heavily weighed by search indexing algorithms."
                    ),
                    severity="MEDIUM",
                    affected_url=self.url,
                    component_selector="body",
                    reproduction_steps=[
                        f"Inspect headings on {self.url}",
                        "Observe that zero <h1> tags exist.",
                    ],
                    remediation_guidance="Add a single, prominent <h1> tag that describes the page's core topic or headline.",
                    impact_analysis="Search engines may fail to understand the primary keyword theme of the page.",
                    raw_details={"h1_count": 0},
                )
            )
        elif len(h1_tags) > 1:
            findings.append(
                SEOFindingDraft(
                    category="MULTIPLE_H1_TAGS",
                    title=f"Multiple Primary Headings Detected ({len(h1_tags)} <h1> tags)",
                    description=(
                        f"Found {len(h1_tags)} <h1> elements. While HTML5 permits multiple headings, best practice for SEO "
                        "recommends exactly one <h1> per page to define a single primary topic."
                    ),
                    severity="LOW",
                    affected_url=self.url,
                    component_selector="h1",
                    reproduction_steps=[
                        f"Count <h1> tags on {self.url}",
                        f"H1 contents: {[h.get_text().strip()[:40] for h in h1_tags[:3]]}",
                    ],
                    remediation_guidance="Consolidate page structure into a single <h1> heading and demote secondary section headings to <h2>.",
                    impact_analysis="Dilutes topical relevance across multiple conflicting primary heading signals.",
                    raw_details={"h1_count": len(h1_tags), "samples": [h.get_text().strip()[:50] for h in h1_tags[:5]]},
                )
            )
        return findings

    def check_viewport_meta(self) -> List[SEOFindingDraft]:
        """Checks for mobile responsiveness viewport meta tag."""
        findings = []
        viewport = self.soup.find("meta", attrs={"name": lambda x: x and x.lower() == "viewport"})
        if not viewport or not viewport.get("content"):
            findings.append(
                SEOFindingDraft(
                    category="VIEWPORT_META",
                    title="Missing Mobile Viewport Meta Tag",
                    description=(
                        "The page lacks a <meta name=\"viewport\"> tag. Mobile-first indexing requires a viewport configuration "
                        "to properly scale pages on smartphones and tablets."
                    ),
                    severity="HIGH",
                    affected_url=self.url,
                    component_selector="head > meta[name='viewport']",
                    reproduction_steps=[
                        f"Check <head> on {self.url} for viewport declaration.",
                    ],
                    remediation_guidance="Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\"> inside the <head> element.",
                    impact_analysis="Fails Google Mobile-Friendly checks, severely demoting mobile search ranking positions.",
                    raw_details={},
                )
            )
        return findings

    def check_open_graph(self) -> List[SEOFindingDraft]:
        """Checks for partially configured (broken) Open Graph social metadata."""
        findings = []
        og_title = self.soup.find("meta", property="og:title")
        og_desc = self.soup.find("meta", property="og:description")
        og_image = self.soup.find("meta", property="og:image")

        present_count = sum(1 for tag in (og_title, og_desc, og_image) if tag is not None)
        # Only flag if the site attempted Open Graph markup (>= 1 tag) yet left core tags incomplete.
        # Sites that intentionally omit optional social cards altogether are not flagged as broken SEO.
        if present_count == 0:
            return findings

        missing = []
        if not og_title:
            missing.append("og:title")
        if not og_desc:
            missing.append("og:description")
        if not og_image:
            missing.append("og:image")

        if missing:
            findings.append(
                SEOFindingDraft(
                    category="SOCIAL_METADATA",
                    title=f"Incomplete Open Graph Social Metadata (Missing {', '.join(missing)})",
                    description=(
                        f"The page defines partial Open Graph metadata but is missing: {', '.join(missing)}. "
                        "Incomplete Open Graph tags can produce broken or truncated social link previews."
                    ),
                    severity="LOW",
                    affected_url=self.url,
                    component_selector="head",
                    reproduction_steps=[
                        f"Inspect <head> metadata for property='og:*' on {self.url}.",
                    ],
                    remediation_guidance="Complete og:title, og:description, and og:image tags in <head> for social sharing.",
                    impact_analysis="Shared links appear inconsistently across social platforms.",
                    raw_details={"missing_og_tags": missing, "present_count": present_count},
                )
            )
        return findings

    def check_robots_meta(self) -> List[SEOFindingDraft]:
        """Checks if page is inadvertently blocked from indexing via robots meta tag."""
        findings = []
        robots_meta = self.soup.find("meta", attrs={"name": lambda x: x and x.lower() == "robots"})
        if robots_meta:
            content = robots_meta.get("content", "").lower()
            if "noindex" in content:
                findings.append(
                    SEOFindingDraft(
                        category="ROBOTS_NOINDEX",
                        title="Search Indexing Blocked via 'noindex' Meta Tag",
                        description=(
                            f"The page specifies <meta name=\"robots\" content=\"{content}\"> containing 'noindex'. "
                            "Search engine crawlers are explicitly instructed not to index this page."
                        ),
                        severity="HIGH",
                        affected_url=self.url,
                        component_selector="head > meta[name='robots']",
                        reproduction_steps=[
                            f"Check robots meta tag on {self.url}: '{content}'.",
                        ],
                        remediation_guidance="Remove 'noindex' directive if this page is intended for public organic search indexing.",
                        impact_analysis="The page will be completely omitted from Google, Bing, and other search engine results.",
                        raw_details={"robots_content": content},
                    )
                )
        return findings

    def check_title_optimization(self) -> List[SEOFindingDraft]:
        """Checks for title tag length optimization."""
        findings = []
        title_tag = self.soup.find("title")
        text = title_tag.get_text().strip() if title_tag else ""

        if not text:
            findings.append(
                SEOFindingDraft(
                    category="TITLE_MISSING",
                    title="Missing or Empty Title Tag",
                    description="The page has no title tag, which is the most critical on-page SEO signal.",
                    severity="HIGH",
                    affected_url=self.url,
                    component_selector="head > title",
                    reproduction_steps=[f"Inspect <head> on {self.url}."],
                    remediation_guidance="Add a descriptive, keyword-rich <title> tag between 30 and 60 characters.",
                    impact_analysis="Devastating impact on search engine rankings and user tab identification.",
                    raw_details={},
                )
            )
        elif len(text) < 10:
            findings.append(
                SEOFindingDraft(
                    category="TITLE_TOO_SHORT",
                    title=f"Title Tag Is Very Short ({len(text)} characters: '{text}')",
                    description=f"The title tag '{text}' is under 10 characters and lacks descriptive keywords.",
                    severity="LOW",
                    affected_url=self.url,
                    component_selector="head > title",
                    reproduction_steps=[f"Inspect title on {self.url}: '{text}'."],
                    remediation_guidance="Expand the title to 30-60 characters incorporating primary keywords and brand name.",
                    impact_analysis="Missed opportunity to rank for relevant search queries.",
                    raw_details={"title": text, "length": len(text)},
                )
            )
        elif len(text) > 70:
            findings.append(
                SEOFindingDraft(
                    category="TITLE_TOO_LONG",
                    title=f"Title Tag Exceeds Display Limits ({len(text)} characters)",
                    description=(
                        f"The title tag is {len(text)} characters long. Search engines truncate titles exceeding "
                        "approximately 60-70 characters (or 600 pixels width)."
                    ),
                    severity="LOW",
                    affected_url=self.url,
                    component_selector="head > title",
                    reproduction_steps=[f"Inspect title on {self.url}: '{text[:60]}...'."],
                    remediation_guidance="Shorten the title tag to under 60 characters to prevent truncation in search results.",
                    impact_analysis="Truncation can cut off key product names or brand identity in SERP listings.",
                    raw_details={"title": text, "length": len(text)},
                )
            )
        return findings

    def check_structured_data(self) -> List[SEOFindingDraft]:
        """Validates Schema.org JSON-LD structured data and Twitter Card specifications."""
        import json
        findings = []

        # 1. JSON-LD validation
        ld_scripts = self.soup.find_all("script", type=lambda t: t and "ld+json" in t.lower())
        for idx, script in enumerate(ld_scripts):
            raw_text = script.string or script.get_text() or ""
            if not raw_text.strip():
                continue
            try:
                data = json.loads(raw_text)
                items = data if isinstance(data, list) else [data]
                for item in items:
                    if isinstance(item, dict):
                        if "@context" not in item:
                            findings.append(
                                SEOFindingDraft(
                                    category="STRUCTURED_DATA_INVALID",
                                    title="JSON-LD Structured Data Missing '@context' Declaration",
                                    description="A JSON-LD structured data block lacks the mandatory '@context' property (e.g. 'https://schema.org').",
                                    severity="LOW",
                                    affected_url=self.url,
                                    component_selector=f"script[type='application/ld+json']:nth-of-type({idx+1})",
                                    reproduction_steps=[f"Inspect JSON-LD script index {idx+1} on {self.url}."],
                                    remediation_guidance="Add '\"@context\": \"https://schema.org\"' to your JSON-LD object.",
                                    impact_analysis="Search engines cannot resolve entity vocabularies without schema context.",
                                    raw_details={"script_index": idx},
                                )
                            )
            except json.JSONDecodeError as e:
                findings.append(
                    SEOFindingDraft(
                        category="STRUCTURED_DATA_SYNTAX_ERROR",
                        title="Malformed JSON-LD Structured Data Syntax Error",
                        description=f"A JSON-LD structured data block contains invalid JSON syntax: {str(e)}.",
                        severity="MEDIUM",
                        affected_url=self.url,
                        component_selector=f"script[type='application/ld+json']:nth-of-type({idx+1})",
                        reproduction_steps=[
                            f"Inspect JSON-LD script on {self.url}",
                            f"JSON parse error: {str(e)}",
                        ],
                        remediation_guidance="Validate structured data with the Schema.org or Google Rich Results Test tool and correct syntax errors.",
                        impact_analysis="Search engines reject invalid JSON-LD completely, disabling rich snippets in search results.",
                        raw_details={"json_error": str(e)},
                    )
                )

        # 2. Twitter Card metadata validation (only flag partial/misconfigured Twitter metadata)
        twitter_metas = self.soup.find_all("meta", attrs={"name": lambda x: x and x.lower().startswith("twitter:")})
        twitter_card = self.soup.find("meta", attrs={"name": lambda x: x and x.lower() == "twitter:card"})
        if twitter_metas and not twitter_card:
            findings.append(
                SEOFindingDraft(
                    category="TWITTER_CARD_MISSING",
                    title="Incomplete Twitter Card Metadata (Missing 'twitter:card' Declaration)",
                    description="The page includes 'twitter:*' meta tags but omits the mandatory 'twitter:card' tag, preventing card rendering.",
                    severity="LOW",
                    affected_url=self.url,
                    component_selector="head",
                    reproduction_steps=[f"Inspect <head> on {self.url} for 'twitter:card' tag."],
                    remediation_guidance="Add '<meta name=\"twitter:card\" content=\"summary_large_image\">' alongside existing Twitter tags.",
                    impact_analysis="Shared URLs on X (Twitter) fall back to plain links despite partial metadata.",
                    raw_details={"present_twitter_tags": [m.get("name") for m in twitter_metas[:5]]},
                )
            )

        return findings

