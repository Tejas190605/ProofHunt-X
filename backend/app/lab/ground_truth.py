"""
Independently Authored Controlled Laboratory Ground Truth Manifest (Workstream B).

Each fixture entry is specified directly from HTML/HTTP ground truth and external
standards (OWASP ASVS/Security Headers, WCAG 2.1 AA, RFC HTTP/SEO, Responsive Layout
& Statutory Transparency Standards), without inspecting detector heuristics or
manipulating fixtures to chase passing scores.
"""
from typing import Dict, Any, List

ALL_12_ENGINES: List[str] = [
    "SECURITY",
    "FUNCTIONAL",
    "SEO",
    "PERFORMANCE",
    "ACCESSIBILITY",
    "UI_UX",
    "CONTENT_QUALITY",
    "MISINFORMATION",
    "MOBILE_COMPATIBILITY",
    "TECH_INTELLIGENCE",
    "PRIVACY_TRANSPARENCY",
    "BUSINESS_QUALITY",
]


LAB_FIXTURES: List[Dict[str, Any]] = [
    {
        "path": "/compliant",
        "name": "Compliant Reference Enterprise Portal",
        "control_type": "NEGATIVE_CONTROL",
        "description": (
            "Hardened enterprise portal serving OWASP recommended HTTP security headers "
            "(HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy), "
            "valid HTML5 lang/viewport/meta-description/canonical tags, single H1, alt attributes, "
            "labelled inputs, working policy/privacy/terms/security.txt links, and click-to-call/mailto contacts."
        ),
        "applicable_engines": ALL_12_ENGINES,
        "negative_control": True,
        "expected_defects": [],
    },
    {
        "path": "/vulnerable",
        "name": "Unhardened Mixed-Defect Storefront",
        "control_type": "POSITIVE_CONTROL",
        "description": (
            "Deliberately misconfigured web page exhibiting missing HTTP security headers, "
            "verbose Server/X-Powered-By leakage, plaintext HTTP POST login form, unlabelled inputs, "
            "missing viewport/meta-description/canonical tags, duplicate H1, Lorem Ipsum placeholder text, "
            "outlandish unverified security claim, outdated copyright year, broken 404 image/link, "
            "and third-party tracking script without consent notice."
        ),
        "applicable_engines": ALL_12_ENGINES,
        "negative_control": False,
        "expected_defects": [
            {
                "defect_id": "VULN-SEC-01",
                "engine": "SECURITY",
                "defect_name": "Missing HTTP Content-Security-Policy (CSP) Header",
                "standard_ref": "OWASP-SEC-HEADERS",
                "severity": "MEDIUM",
                "keywords_any": ["content-security-policy", "csp"],
            },
            {
                "defect_id": "VULN-SEC-02",
                "engine": "SECURITY",
                "defect_name": "Missing X-Frame-Options Clickjacking Protection",
                "standard_ref": "OWASP-SEC-HEADERS",
                "severity": "MEDIUM",
                "keywords_any": ["x-frame-options", "clickjacking"],
            },
            {
                "defect_id": "VULN-SEC-03",
                "engine": "SECURITY",
                "defect_name": "Missing X-Content-Type-Options nosniff Header",
                "standard_ref": "OWASP-SEC-HEADERS",
                "severity": "LOW",
                "keywords_any": ["x-content-type-options", "nosniff", "mime"],
            },
            {
                "defect_id": "VULN-SEC-04",
                "engine": "SECURITY",
                "defect_name": "Missing Referrer-Policy Header",
                "standard_ref": "OWASP-SEC-HEADERS",
                "severity": "LOW",
                "keywords_any": ["referrer-policy"],
            },
            {
                "defect_id": "VULN-SEC-05",
                "engine": "SECURITY",
                "defect_name": "Verbose Server / X-Powered-By Version Disclosure",
                "standard_ref": "OWASP-WSTG-INFO-02",
                "severity": "LOW",
                "keywords_any": ["x-powered-by", "server header", "server version", "apache", "php/7.4", "banner", "fingerprint", "disclosure"],
            },
            {
                "defect_id": "VULN-FUNC-01",
                "engine": "FUNCTIONAL",
                "defect_name": "Broken Internal Anchor Returning HTTP 404 (/non-existent-page-404)",
                "standard_ref": "HTTP-404-LINK",
                "severity": "MEDIUM",
                "keywords_any": ["404", "broken link", "non-existent-page"],
            },
            {
                "defect_id": "VULN-FUNC-02",
                "engine": "FUNCTIONAL",
                "defect_name": "Broken Image Asset Returning HTTP 404 (/non-existent-logo.png)",
                "standard_ref": "HTML-MEDIA-INTEGRITY",
                "severity": "MEDIUM",
                "keywords_any": ["broken image", "non-existent-logo", "image returning"],
            },
            {
                "defect_id": "VULN-SEO-01",
                "engine": "SEO",
                "defect_name": "Missing Meta Description Tag",
                "standard_ref": "SEO-META-DESC",
                "severity": "MEDIUM",
                "keywords_any": ["meta description", "description"],
            },
            {
                "defect_id": "VULN-SEO-02",
                "engine": "SEO",
                "defect_name": "Missing Canonical Link Element",
                "standard_ref": "SEO-CANONICAL",
                "severity": "LOW",
                "keywords_any": ["canonical"],
            },
            {
                "defect_id": "VULN-SEO-03",
                "engine": "SEO",
                "defect_name": "Multiple Duplicate <h1> Heading Elements",
                "standard_ref": "SEO-H1-UNIQUENESS",
                "severity": "MEDIUM",
                "keywords_any": ["multiple <h1>", "duplicate h1", "h1"],
            },
            {
                "defect_id": "VULN-A11Y-01",
                "engine": "ACCESSIBILITY",
                "defect_name": "Missing <html> lang Attribute (WCAG 3.1.1)",
                "standard_ref": "WCAG-3.1.1",
                "severity": "MEDIUM",
                "keywords_any": ["lang", "language"],
            },
            {
                "defect_id": "VULN-A11Y-02",
                "engine": "ACCESSIBILITY",
                "defect_name": "Image Missing Alt Attribute (WCAG 1.1.1)",
                "standard_ref": "WCAG-1.1.1",
                "severity": "HIGH",
                "keywords_any": ["alt"],
            },
            {
                "defect_id": "VULN-A11Y-03",
                "engine": "ACCESSIBILITY",
                "defect_name": "Form Inputs Missing Accessible Labels (WCAG 3.3.2)",
                "standard_ref": "WCAG-3.3.2",
                "severity": "HIGH",
                "keywords_any": ["label", "input", "form"],
            },
            {
                "defect_id": "VULN-MOB-01",
                "engine": "MOBILE_COMPATIBILITY",
                "defect_name": "Missing Responsive Viewport Meta Tag",
                "standard_ref": "MOBILE-VIEWPORT",
                "severity": "HIGH",
                "keywords_any": ["viewport"],
            },
            {
                "defect_id": "VULN-UI-01",
                "engine": "UI_UX",
                "defect_name": "Missing Responsive Viewport / Legacy Presentational bgcolor Attribute",
                "standard_ref": "UI-MODERN-RESPONSIVE",
                "severity": "MEDIUM",
                "keywords_any": ["viewport", "bgcolor", "deprecated", "mobile", "form"],
            },
            {
                "defect_id": "VULN-CONTENT-01",
                "engine": "CONTENT_QUALITY",
                "defect_name": "Lorem Ipsum Placeholder Copy Published in Production Body",
                "standard_ref": "CONTENT-PLACEHOLDER",
                "severity": "HIGH",
                "keywords_any": ["lorem ipsum", "placeholder"],
            },
            {
                "defect_id": "VULN-CONTENT-02",
                "engine": "CONTENT_QUALITY",
                "defect_name": "Outdated Copyright Year (2018)",
                "standard_ref": "CONTENT-STALE-YEAR",
                "severity": "LOW",
                "keywords_any": ["copyright", "2018", "outdated"],
            },
            {
                "defect_id": "VULN-MISINFO-01",
                "engine": "MISINFORMATION",
                "defect_name": "Unsubstantiated Guaranteed 100% Cure Within 24 Hours Claim",
                "standard_ref": "TRUST-ABS-CLAIM",
                "severity": "HIGH",
                "keywords_any": ["guaranteed", "100%", "cure", "claim", "exaggerat", "unverif"],
            },
            {
                "defect_id": "VULN-PRIV-01",
                "engine": "PRIVACY_TRANSPARENCY",
                "defect_name": "Third-Party Analytics Tracker Active Without Privacy Policy or Consent Banner",
                "standard_ref": "GDPR-DPDP-CONSENT",
                "severity": "HIGH",
                "keywords_any": ["tracking", "analytics", "consent", "cookie"],
            },
            {
                "defect_id": "VULN-PRIV-02",
                "engine": "PRIVACY_TRANSPARENCY",
                "defect_name": "Form Submits Credentials Over Unencrypted HTTP Action URL",
                "standard_ref": "OWASP-TLS-TRANSPORT",
                "severity": "HIGH",
                "keywords_any": ["insecure http action", "http://", "form submits"],
            },
            {
                "defect_id": "VULN-PRIV-03",
                "engine": "PRIVACY_TRANSPARENCY",
                "defect_name": "Missing Dedicated Privacy Policy & Grievance Disclosure Links",
                "standard_ref": "DPDP-POLICY-LINKS",
                "severity": "MEDIUM",
                "keywords_any": ["privacy policy", "terms of service", "physical business address"],
            },
            {
                "defect_id": "VULN-TECH-01",
                "engine": "TECH_INTELLIGENCE",
                "defect_name": "Verbose Apache/OpenSSL Version Disclosure in Server Header",
                "standard_ref": "OWASP-WSTG-INFO-02",
                "severity": "LOW",
                "keywords_any": ["apache", "server version", "web server version"],
            },
            {
                "defect_id": "VULN-TECH-02",
                "engine": "TECH_INTELLIGENCE",
                "defect_name": "Verbose X-Powered-By PHP/7.4.3 Version Disclosure",
                "standard_ref": "OWASP-WSTG-INFO-08",
                "severity": "LOW",
                "keywords_any": ["x-powered-by", "php/7.4"],
            },
            {
                "defect_id": "VULN-BIZ-01",
                "engine": "BUSINESS_QUALITY",
                "defect_name": "Non-Clickable Plaintext Support Phone Number & Missing Operating Hours",
                "standard_ref": "BIZ-CONTACT-UX",
                "severity": "MEDIUM",
                "keywords_any": ["tel:", "phone", "operating", "business hours", "inbound contact"],
            },
            {
                "defect_id": "VULN-PERF-01",
                "engine": "PERFORMANCE",
                "defect_name": "Missing HTTP Cache-Control Caching Policy on Page Response",
                "standard_ref": "PERF-CACHE-CONTROL",
                "severity": "LOW",
                "keywords_any": ["cache", "cache-control", "caching"],
            },
        ],
    },
    {
        "path": "/spa",
        "name": "Dynamic Client-Side Hydrated SPA",
        "control_type": "DYNAMIC_CONTROL",
        "description": (
            "Client-side JavaScript hydrated page that renders minimal shell in initial HTTP response "
            "and populates H2 navigation and DPO links asynchronously after ~300ms."
        ),
        "applicable_engines": ["FUNCTIONAL", "SEO", "ACCESSIBILITY", "TECH_INTELLIGENCE"],
        "negative_control": False,
        "expected_defects": [
            {
                "defect_id": "SPA-SEO-01",
                "engine": "SEO",
                "defect_name": "Missing Canonical Link Tag in Static SPA Shell",
                "standard_ref": "SEO-CANONICAL",
                "severity": "LOW",
                "keywords_any": ["canonical"],
            },
            {
                "defect_id": "SPA-TECH-01",
                "engine": "TECH_INTELLIGENCE",
                "defect_name": "Verbose Server Version Header (NodeJS-Express/4.18.2)",
                "standard_ref": "OWASP-WSTG-INFO-02",
                "severity": "LOW",
                "keywords_any": ["nodejs-express", "server version", "web server version"],
            },
        ],
    },
    {
        "path": "/a11y-defects",
        "name": "Accessibility Violations Fixture",
        "control_type": "POSITIVE_CONTROL",
        "description": (
            "Explicit WCAG 2.1 AA failure suite containing low-contrast #999999 text on #ffffff (2.84:1 < 4.5:1), "
            "missing img alt attribute, unlabelled form input, and skipped heading hierarchy (H1 -> H4)."
        ),
        "applicable_engines": ["ACCESSIBILITY"],
        "negative_control": False,
        "expected_defects": [
            {
                "defect_id": "A11Y-01",
                "engine": "ACCESSIBILITY",
                "defect_name": "Missing Image Alt Attribute (WCAG 1.1.1)",
                "standard_ref": "WCAG-1.1.1",
                "severity": "HIGH",
                "keywords_any": ["alt"],
            },
            {
                "defect_id": "A11Y-02",
                "engine": "ACCESSIBILITY",
                "defect_name": "Form Input Without Associated Label (WCAG 3.3.2)",
                "standard_ref": "WCAG-3.3.2",
                "severity": "HIGH",
                "keywords_any": ["label", "input", "form"],
            },
            {
                "defect_id": "A11Y-03",
                "engine": "ACCESSIBILITY",
                "defect_name": "Skipped Heading Hierarchy H1 to H4 (WCAG 1.3.1)",
                "standard_ref": "WCAG-1.3.1",
                "severity": "LOW",
                "keywords_any": ["heading", "hierarchy", "h4", "skip"],
            },
            {
                "defect_id": "A11Y-04",
                "engine": "ACCESSIBILITY",
                "defect_name": "Insufficient Color Contrast (#999999 on #ffffff, 2.84:1 < 4.5:1)",
                "standard_ref": "WCAG-1.4.3",
                "severity": "MEDIUM",
                "keywords_any": ["contrast"],
            },
        ],
    },
    {
        "path": "/broken-links",
        "name": "Broken Links & Missing Assets Fixture",
        "control_type": "POSITIVE_CONTROL",
        "description": (
            "Navigation integrity fixture referencing a 404 stylesheet (/assets/missing-style.css), "
            "404 anchor (/non-existent-page-404), and HTTP 500 endpoint (/error-500)."
        ),
        "applicable_engines": ["FUNCTIONAL"],
        "negative_control": False,
        "expected_defects": [
            {
                "defect_id": "FUNC-01",
                "engine": "FUNCTIONAL",
                "defect_name": "Broken Internal Link Returning HTTP 404 (/non-existent-page-404)",
                "standard_ref": "HTTP-404-LINK",
                "severity": "MEDIUM",
                "keywords_any": ["404", "non-existent-page", "broken link"],
            },
            {
                "defect_id": "FUNC-02",
                "engine": "FUNCTIONAL",
                "defect_name": "Server Error Link Returning HTTP 500 (/error-500)",
                "standard_ref": "HTTP-500-LINK",
                "severity": "HIGH",
                "keywords_any": ["500", "error-500", "server error"],
            },
            {
                "defect_id": "FUNC-03",
                "engine": "FUNCTIONAL",
                "defect_name": "Broken CSS Stylesheet Asset Returning HTTP 404",
                "standard_ref": "ASSET-404-CSS",
                "severity": "MEDIUM",
                "keywords_any": ["stylesheet", "css", "missing-style"],
            },
        ],
    },
    {
        "path": "/seo-defects",
        "name": "SEO Structure & Metadata Defects Fixture",
        "control_type": "POSITIVE_CONTROL",
        "description": (
            "Search optimization flaw page containing missing meta description, missing rel=canonical tag, "
            "short sub-optimal title, and three duplicate <h1> tags."
        ),
        "applicable_engines": ["SEO"],
        "negative_control": False,
        "expected_defects": [
            {
                "defect_id": "SEO-01",
                "engine": "SEO",
                "defect_name": "Missing Meta Description Tag",
                "standard_ref": "SEO-META-DESC",
                "severity": "MEDIUM",
                "keywords_any": ["meta description", "description"],
            },
            {
                "defect_id": "SEO-02",
                "engine": "SEO",
                "defect_name": "Missing Canonical Link Tag",
                "standard_ref": "SEO-CANONICAL",
                "severity": "LOW",
                "keywords_any": ["canonical"],
            },
            {
                "defect_id": "SEO-03",
                "engine": "SEO",
                "defect_name": "Multiple Duplicate <h1> Heading Elements",
                "standard_ref": "SEO-H1-UNIQUENESS",
                "severity": "MEDIUM",
                "keywords_any": ["h1", "multiple", "duplicate"],
            },
        ],
    },
    {
        "path": "/responsive-defects",
        "name": "Responsive Viewport & Horizontal Overflow Fixture",
        "control_type": "POSITIVE_CONTROL",
        "description": (
            "Contains a fixed 1200px HTML table inside a mobile-viewport page, forcing severe horizontal "
            "overflow on 375x812 viewports."
        ),
        "applicable_engines": ["MOBILE_COMPATIBILITY", "UI_UX"],
        "negative_control": False,
        "expected_defects": [
            {
                "defect_id": "MOB-01",
                "engine": "MOBILE_COMPATIBILITY",
                "defect_name": "Fixed-Width Layout Table Causing Mobile Horizontal Overflow",
                "standard_ref": "MOBILE-OVERFLOW-1200PX",
                "severity": "MEDIUM",
                "keywords_any": ["overflow", "fixed width", "1200px", "table", "horizontal", "width"],
            },
            {
                "defect_id": "UI-01",
                "engine": "UI_UX",
                "defect_name": "Horizontal Layout Overflow / Non-Responsive Table Structure",
                "standard_ref": "UI-RESPONSIVE-TABLE",
                "severity": "MEDIUM",
                "keywords_any": ["overflow", "table", "width", "responsive", "horizontal"],
            },
        ],
    },
    {
        "path": "/exposed-files",
        "name": "Exposed Sensitive Configuration & Diagnostics Fixture",
        "control_type": "POSITIVE_CONTROL",
        "description": (
            "Simulates exposed synthetic server configuration files (/.env, /.git/HEAD, /phpinfo.php) "
            "and open directory indexing (/admin/) strictly under the authorized lab namespace."
        ),
        "applicable_engines": ["SECURITY"],
        "negative_control": False,
        "expected_defects": [
            {
                "defect_id": "EXP-01",
                "engine": "SECURITY",
                "defect_name": "Publicly Exposed Environment Configuration File (/.env)",
                "standard_ref": "OWASP-A05-SECRETS",
                "severity": "CRITICAL",
                "keywords_any": [".env", "environment configuration"],
            },
            {
                "defect_id": "EXP-02",
                "engine": "SECURITY",
                "defect_name": "Exposed Git Version Control Repository (/.git/HEAD)",
                "standard_ref": "OWASP-A05-VCS",
                "severity": "CRITICAL",
                "keywords_any": [".git", "version control"],
            },
            {
                "defect_id": "EXP-03",
                "engine": "SECURITY",
                "defect_name": "Exposed PHP Information Diagnostic Script (/phpinfo.php)",
                "standard_ref": "OWASP-WSTG-INFO",
                "severity": "MEDIUM",
                "keywords_any": ["phpinfo"],
            },
            {
                "defect_id": "EXP-04",
                "engine": "SECURITY",
                "defect_name": "Directory Listing Enabled on (/admin/)",
                "standard_ref": "OWASP-A05-INDEXING",
                "severity": "MEDIUM",
                "keywords_any": ["directory listing", "/admin"],
            },
            {
                "defect_id": "EXP-05",
                "engine": "SECURITY",
                "defect_name": "Missing Content-Security-Policy (CSP) Header",
                "standard_ref": "OWASP-SEC-HEADERS",
                "severity": "MEDIUM",
                "keywords_any": ["content-security-policy", "csp"],
            },
            {
                "defect_id": "EXP-06",
                "engine": "SECURITY",
                "defect_name": "Missing X-Frame-Options Clickjacking Protection Header",
                "standard_ref": "OWASP-SEC-HEADERS",
                "severity": "MEDIUM",
                "keywords_any": ["x-frame-options", "clickjacking"],
            },
            {
                "defect_id": "EXP-07",
                "engine": "SECURITY",
                "defect_name": "Missing X-Content-Type-Options Header",
                "standard_ref": "OWASP-SEC-HEADERS",
                "severity": "LOW",
                "keywords_any": ["x-content-type-options", "nosniff"],
            },
            {
                "defect_id": "EXP-08",
                "engine": "SECURITY",
                "defect_name": "Missing Referrer-Policy Header",
                "standard_ref": "OWASP-SEC-HEADERS",
                "severity": "LOW",
                "keywords_any": ["referrer-policy"],
            },
            {
                "defect_id": "EXP-09",
                "engine": "SECURITY",
                "defect_name": "Outdated Apache/2.4.49 Server Version Banner Disclosed",
                "standard_ref": "OWASP-WSTG-INFO-02",
                "severity": "LOW",
                "keywords_any": ["apache", "server version"],
            },
        ],
    },
    {
        "path": "/slow-perf",
        "name": "Uncompressed Payload & Missing Cache-Control Fixture",
        "control_type": "POSITIVE_CONTROL",
        "description": "Serves an uncompressed >2MB payload with zero Cache-Control headers for performance engine validation.",
        "applicable_engines": ["PERFORMANCE"],
        "negative_control": False,
        "expected_defects": [
            {
                "defect_id": "PERF-01",
                "engine": "PERFORMANCE",
                "defect_name": "Large Uncompressed Response Payload (>2MB)",
                "standard_ref": "PERF-PAYLOAD-SIZE",
                "severity": "HIGH",
                "keywords_any": ["size", "large", "uncompressed", "gzip", "brotli", "compression", "payload", "byte", "mb"],
            },
            {
                "defect_id": "PERF-02",
                "engine": "PERFORMANCE",
                "defect_name": "Missing HTTP Cache-Control Header",
                "standard_ref": "PERF-CACHE-CONTROL",
                "severity": "LOW",
                "keywords_any": ["cache", "cache-control"],
            },
        ],
    },
]


def get_fixture_by_path(path: str) -> Dict[str, Any]:
    clean = "/" + path.strip().lstrip("/")
    for f in LAB_FIXTURES:
        if f["path"] == clean:
            return f
    raise ValueError(f"Unknown controlled lab fixture path: {path}")
