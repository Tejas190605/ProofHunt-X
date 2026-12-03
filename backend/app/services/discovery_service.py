"""Module 03: Website Discovery and Metadata Extraction Service."""
import re
import logging
from typing import Dict, Any, List, Optional
from urllib.parse import urljoin, urlparse
from app.services.url_normalizer import normalize_url
from app.services.ssrf_protector import safe_fetch_url

logger = logging.getLogger(__name__)

# Heuristic technology signatures: (Regex pattern, Tech Name, Category, Confidence, Source)
HTML_TECHNOLOGY_SIGNATURES = [
    # CMS / Platforms
    (r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']WordPress[^"\']*["\']', "WordPress", "CMS", 1.0, "Meta Generator"),
    (r'/wp-(?:content|includes)/', "WordPress", "CMS", 0.9, "Asset Paths"),
    (r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']Drupal[^"\']*["\']', "Drupal", "CMS", 1.0, "Meta Generator"),
    (r'Drupal\.settings', "Drupal", "CMS", 0.9, "DOM Marker"),
    (r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']Joomla[^"\']*["\']', "Joomla", "CMS", 1.0, "Meta Generator"),
    (r'cdn\.shopify\.com|Shopify\.theme', "Shopify", "E-Commerce Platform", 0.95, "Script Marker"),
    (r'data-wf-page|webflow\.js', "Webflow", "CMS / Website Builder", 0.95, "DOM Marker"),
    (r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']Ghost[^"\']*["\']', "Ghost", "CMS / Publishing", 1.0, "Meta Generator"),
    (r'__NEXT_DATA__|/_next/static/', "Next.js", "Web Framework", 0.95, "DOM Marker"),
    (r'__NUXT__|/_nuxt/', "Nuxt.js", "Web Framework", 0.95, "DOM Marker"),
    (r'id=["\']___gatsby["\']', "Gatsby", "Static Site Generator", 0.95, "DOM Marker"),
    (r'static\.squarespace\.com|squarespace-headers', "Squarespace", "CMS / Website Builder", 0.95, "DOM Marker"),
    (r'wix\.com/_partials|X-Wix-', "Wix", "CMS / Website Builder", 0.95, "DOM Marker"),
    (r'/skin/frontend/|Mage\.Cookies', "Magento", "E-Commerce Platform", 0.9, "Script Marker"),
    
    # Frontend Frameworks & Libraries
    (r'react(?:\.production|\.development)?\.js|_reactRootContainer|data-reactroot', "React", "JavaScript Library", 0.9, "DOM Marker"),
    (r'vue(?:\.runtime|\.min)?\.js|data-v-[a-f0-9]{8}', "Vue.js", "JavaScript Framework", 0.9, "DOM Marker"),
    (r'ng-version|ng-app|angular(?:\.min)?\.js', "Angular", "JavaScript Framework", 0.9, "DOM Marker"),
    (r'jquery[.-][0-9.]+(?:\.min)?\.js', "jQuery", "JavaScript Library", 0.85, "Script Marker"),
    (r'bootstrap(?:\.bundle)?(?:\.min)?\.(?:js|css)', "Bootstrap", "CSS Framework", 0.85, "Asset Marker"),
    (r'tailwind(?:\.min)?\.css', "Tailwind CSS", "CSS Framework", 0.85, "Asset Marker"),

    # Analytics / Tag Managers
    (r'googletagmanager\.com/gtm\.js|google-analytics\.com/analytics\.js', "Google Analytics / GTM", "Analytics", 0.9, "Script Marker"),
    (r'connect\.facebook\.net/.*fbevents\.js', "Meta Pixel", "Analytics", 0.9, "Script Marker"),
]


def extract_html_metadata(html: str) -> Dict[str, Any]:
    """Extract page title, description, and OpenGraph tags from HTML."""
    metadata = {
        "title": None,
        "description": None,
        "og_title": None,
        "og_description": None,
        "generator": None,
        "favicon_url": None,
    }

    if not html:
        return metadata

    # 1. Page Title
    title_match = re.search(r'<title[^>]*>(.*?)</title>', html, re.IGNORECASE | re.DOTALL)
    if title_match:
        raw_title = title_match.group(1).strip()
        metadata["title"] = re.sub(r'\s+', ' ', raw_title)[:250]

    # 2. Meta Description
    desc_match = re.search(r'<meta[^>]*name=["\']description["\'][^>]*content=["\'](.*?)["\']', html, re.IGNORECASE | re.DOTALL)
    if not desc_match:
        desc_match = re.search(r'<meta[^>]*content=["\'](.*?)["\'][^>]*name=["\']description["\']', html, re.IGNORECASE | re.DOTALL)
    if desc_match:
        raw_desc = desc_match.group(1).strip()
        metadata["description"] = re.sub(r'\s+', ' ', raw_desc)[:500]

    # 3. OpenGraph tags
    og_title = re.search(r'<meta[^>]*property=["\']og:title["\'][^>]*content=["\'](.*?)["\']', html, re.IGNORECASE | re.DOTALL)
    if og_title:
        metadata["og_title"] = og_title.group(1).strip()[:250]

    og_desc = re.search(r'<meta[^>]*property=["\']og:description["\'][^>]*content=["\'](.*?)["\']', html, re.IGNORECASE | re.DOTALL)
    if og_desc:
        metadata["og_description"] = og_desc.group(1).strip()[:500]

    # 4. Meta Generator
    gen_match = re.search(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\'](.*?)["\']', html, re.IGNORECASE | re.DOTALL)
    if gen_match:
        metadata["generator"] = gen_match.group(1).strip()[:100]

    # 5. Favicon
    icon_match = re.search(r'<link[^>]*rel=["\'](?:shortcut )?icon["\'][^>]*href=["\'](.*?)["\']', html, re.IGNORECASE | re.DOTALL)
    if icon_match:
        metadata["favicon_url"] = icon_match.group(1).strip()

    # Fallback description to og:description
    if not metadata["description"] and metadata["og_description"]:
        metadata["description"] = metadata["og_description"]

    return metadata


def detect_technologies(headers: Dict[str, str], html: str) -> List[Dict[str, Any]]:
    """Detect technologies, servers, and CMS platforms from headers and HTML."""
    tech_map: Dict[str, Dict[str, Any]] = {}

    def add_tech(name: str, category: str, confidence: float, source: str, version: Optional[str] = None):
        if name not in tech_map or tech_map[name]["confidence_score"] < confidence:
            tech_map[name] = {
                "name": name,
                "category": category,
                "confidence_score": confidence,
                "detection_source": source,
                "version": version,
            }

    # 1. Header Signatures
    for header_name, header_val in headers.items():
        h_lower = header_name.lower()
        v_str = str(header_val)

        if h_lower == "server":
            server_parts = v_str.split()
            for part in server_parts:
                if "/" in part:
                    s_name, s_ver = part.split("/", 1)
                    add_tech(s_name, "Web Server", 0.95, "Server Header", version=s_ver)
                else:
                    add_tech(part, "Web Server", 0.9, "Server Header")

        elif h_lower == "x-powered-by":
            add_tech(v_str, "Backend Runtime", 0.95, "X-Powered-By Header")

        elif h_lower == "x-aspnet-version":
            add_tech("ASP.NET", "Web Framework", 0.95, "X-AspNet-Version Header", version=v_str)

        elif h_lower in ("cf-ray", "cf-cache-status"):
            add_tech("Cloudflare", "CDN / Proxy", 1.0, "Cloudflare Headers")

        elif h_lower == "x-varnish":
            add_tech("Varnish Cache", "Cache / Reverse Proxy", 0.95, "X-Varnish Header")

        elif h_lower == "x-cache" and "cloudfront" in v_str.lower():
            add_tech("AWS CloudFront", "CDN", 0.95, "CloudFront Header")

    # 2. HTML regex signatures
    if html:
        for pattern, tech_name, category, confidence, source in HTML_TECHNOLOGY_SIGNATURES:
            if re.search(pattern, html, re.IGNORECASE):
                add_tech(tech_name, category, confidence, source)

    return list(tech_map.values())


def extract_contact_and_policy_links(origin: str, html: str) -> Dict[str, Any]:
    """Find security disclosure policies, security.txt, privacy, and contact pages."""
    results = {
        "security_policy_url": None,
        "security_txt_url": None,
        "privacy_policy_url": None,
        "terms_url": None,
        "contact_url": None,
        "contact_emails": [],
    }

    if not html:
        return results

    # 1. Extract email addresses
    emails = re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', html)
    clean_emails = set()
    for email in emails:
        e_lower = email.lower()
        if not e_lower.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp")):
            clean_emails.add(email)
    results["contact_emails"] = sorted(list(clean_emails))[:10]

    # 2. Extract anchor hrefs
    hrefs = re.findall(r'<a[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html, re.IGNORECASE | re.DOTALL)
    for href, text in hrefs:
        href_lower = href.lower()
        text_lower = text.lower()
        full_link = urljoin(origin, href)

        if "security" in href_lower or "vulnerability" in text_lower or "security" in text_lower:
            if not results["security_policy_url"] and not href_lower.startswith("mailto:"):
                results["security_policy_url"] = full_link

        if "privacy" in href_lower or "privacy" in text_lower:
            if not results["privacy_policy_url"] and not href_lower.startswith("mailto:"):
                results["privacy_policy_url"] = full_link

        if "terms" in href_lower or "terms of service" in text_lower:
            if not results["terms_url"] and not href_lower.startswith("mailto:"):
                results["terms_url"] = full_link

        if "contact" in href_lower or "contact us" in text_lower:
            if not results["contact_url"] and not href_lower.startswith("mailto:"):
                results["contact_url"] = full_link

    return results


def check_security_txt(origin: str, allow_private: bool = False) -> Optional[Dict[str, Any]]:
    """Probe for RFC 9116 /.well-known/security.txt or /security.txt."""
    candidates = [
        urljoin(origin, "/.well-known/security.txt"),
        urljoin(origin, "/security.txt"),
    ]

    for sec_url in candidates:
        try:
            res = safe_fetch_url(sec_url, max_bytes=65536, timeout=5.0, allow_private=allow_private)
            if res.get("success") and res.get("status_code") == 200:
                body = res.get("body", "")
                if "Contact:" in body or "Expires:" in body or "Policy:" in body:
                    contacts = re.findall(r'Contact:\s*([^\r\n]+)', body, re.IGNORECASE)
                    policies = re.findall(r'Policy:\s*([^\r\n]+)', body, re.IGNORECASE)
                    hiring = re.findall(r'Hiring:\s*([^\r\n]+)', body, re.IGNORECASE)
                    acknowledgments = re.findall(r'Acknowledgments:\s*([^\r\n]+)', body, re.IGNORECASE)

                    return {
                        "url": sec_url,
                        "raw": body[:2000],
                        "contacts": [c.strip() for c in contacts],
                        "policy_urls": [p.strip() for p in policies],
                        "acknowledgments": [a.strip() for a in acknowledgments],
                        "hall_of_fame": bool(acknowledgments),
                    }
        except Exception:
            continue

    return None


def probe_target_metadata(url: str, allow_private: bool = False, probe_security_txt: bool = True) -> Dict[str, Any]:
    """
    Complete non-destructive target discovery pipeline:
    1. Normalizes and validates URL.
    2. Enforces SSRF controls.
    3. Fetches target page safely.
    4. Extracts title, description, generator.
    5. Detects technologies, servers, and CMS platforms.
    6. Identifies public contact channels, privacy/terms links, and security.txt.
    """
    norm_result = normalize_url(url)
    target_url = norm_result["normalized_url"]
    origin = norm_result["origin"]
    domain = norm_result["domain"]

    # 1. Fetch main landing page
    fetch_res = safe_fetch_url(target_url, allow_private=allow_private)
    if not fetch_res.get("success"):
        return {
            "success": False,
            "error_type": fetch_res.get("error_type", "DISCOVERY_FAILED"),
            "error": fetch_res.get("error", "Failed to retrieve target page."),
            "domain": domain,
            "normalized_url": target_url,
        }

    status_code = fetch_res["status_code"]
    final_url = fetch_res["final_url"]
    redirects = fetch_res["redirects"]
    headers = fetch_res["headers"]
    body = fetch_res["body"]
    resolved_ips = fetch_res["resolved_ips"]

    # 2. Extract metadata
    metadata = extract_html_metadata(body)

    # 3. Detect technologies
    technologies = detect_technologies(headers, body)

    # Determine primary CMS if detected
    detected_cms = None
    for tech in technologies:
        if tech["category"] in ("CMS", "CMS / Website Builder", "CMS / Publishing", "E-Commerce Platform", "Web Framework"):
            detected_cms = tech["name"]
            break
    if not detected_cms and metadata["generator"]:
        detected_cms = metadata["generator"]

    # 4. Extract contact & policy links
    policy_links = extract_contact_and_policy_links(origin, body)

    # 5. Check security.txt if enabled
    sec_txt = None
    if probe_security_txt:
        sec_txt = check_security_txt(origin, allow_private=allow_private)
        if sec_txt:
            policy_links["security_txt_url"] = sec_txt["url"]
            for contact_val in sec_txt.get("contacts", []):
                if contact_val.startswith("mailto:"):
                    email_addr = contact_val.replace("mailto:", "").strip()
                    if email_addr not in policy_links["contact_emails"]:
                        policy_links["contact_emails"].append(email_addr)

    return {
        "success": True,
        "domain": domain,
        "normalized_url": target_url,
        "final_url": final_url,
        "status_code": status_code,
        "redirect_hops": len(redirects),
        "redirect_history": redirects,
        "resolved_ips": resolved_ips,
        "title": metadata["title"],
        "description": metadata["description"],
        "cms": detected_cms,
        "generator": metadata["generator"],
        "technologies": technologies,
        "policy_links": policy_links,
        "security_txt": sec_txt,
    }
