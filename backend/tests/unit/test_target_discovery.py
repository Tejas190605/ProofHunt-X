"""Unit and Integration Tests for Target Discovery, URL Normalization, and SSRF Controls."""
import pytest
from app.services.url_normalizer import normalize_url, InvalidURLException
from app.services.ssrf_protector import (
    validate_hostname_ssrf,
    validate_url_safety,
    SSRFValidationError,
    is_ip_blocked,
)
import ipaddress
from app.services.discovery_service import extract_html_metadata, detect_technologies, extract_contact_and_policy_links
from app.services.import_service import parse_csv_targets, parse_txt_targets, process_bulk_import
from app.models import Target
from app.models.enums import TargetPriority, TargetStatus


def test_url_normalization_standardization():
    """Verify protocol lowercasing, default port stripping, and path canonicalization."""
    res = normalize_url("HTTPS://Example.COM:443/api/v1//users/#details")
    assert res["scheme"] == "https"
    assert res["domain"] == "example.com"
    assert res["port"] is None  # 443 stripped for https
    assert res["path"] == "/api/v1/users/"
    assert "#" not in res["normalized_url"]
    assert res["normalized_url"] == "https://example.com/api/v1/users/"


def test_url_normalization_tracking_params_removal():
    """Verify marketing parameters (utm_*, fbclid) are stripped while preserving legitimate params."""
    raw = "http://shop.org/items?utm_source=twitter&product_id=42&utm_medium=cpc&sort=asc"
    res = normalize_url(raw)
    assert res["scheme"] == "http"
    assert "product_id=42" in res["normalized_url"]
    assert "sort=asc" in res["normalized_url"]
    assert "utm_source" not in res["normalized_url"]
    assert "utm_medium" not in res["normalized_url"]


def test_url_normalization_invalid_schemes_and_syntax():
    """Verify non-HTTP/HTTPS protocols and malformed strings raise InvalidURLException."""
    with pytest.raises(InvalidURLException):
        normalize_url("file:///etc/passwd")

    with pytest.raises(InvalidURLException):
        normalize_url("ftp://mirror.archive.org/")

    with pytest.raises(InvalidURLException):
        normalize_url("javascript:alert(1)")

    with pytest.raises(InvalidURLException):
        normalize_url("")


def test_ssrf_blocked_ip_ranges():
    """Verify RFC 1918, loopback, and cloud metadata IPs are blocked."""
    assert is_ip_blocked(ipaddress.ip_address("127.0.0.1"))
    assert is_ip_blocked(ipaddress.ip_address("10.100.1.5"))
    assert is_ip_blocked(ipaddress.ip_address("172.16.0.1"))
    assert is_ip_blocked(ipaddress.ip_address("192.168.1.254"))
    assert is_ip_blocked(ipaddress.ip_address("169.254.169.254"))  # AWS / Cloud Metadata
    assert is_ip_blocked(ipaddress.ip_address("0.0.0.0"))
    assert is_ip_blocked(ipaddress.ip_address("::1"))
    assert is_ip_blocked(ipaddress.ip_address("fe80::1"))


def test_ssrf_blocked_hostnames_and_tlds():
    """Verify hostnames like localhost and .internal are rejected before DNS."""
    with pytest.raises(SSRFValidationError):
        validate_hostname_ssrf("localhost")

    with pytest.raises(SSRFValidationError):
        validate_hostname_ssrf("sub.internal")

    with pytest.raises(SSRFValidationError):
        validate_hostname_ssrf("service.local")

    with pytest.raises(SSRFValidationError):
        validate_hostname_ssrf("metadata.google.internal")


def test_ssrf_url_validation_rejection():
    """Verify validate_url_safety catches localhost and loopback targets."""
    with pytest.raises(SSRFValidationError):
        validate_url_safety("http://127.0.0.1:8000/api")

    with pytest.raises(SSRFValidationError):
        validate_url_safety("http://169.254.169.254/latest/meta-data/")

    with pytest.raises(SSRFValidationError):
        validate_url_safety("http://localhost:3000/")


def test_html_metadata_extraction():
    """Verify title, meta description, generator, and OpenGraph parsing."""
    html_sample = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>ProofHunt Security Portal</title>
        <meta name="description" content="Autonomous PoC Tracking Engine">
        <meta name="generator" content="Next.js 14.2">
        <meta property="og:title" content="ProofHunt Security">
        <link rel="icon" href="/static/favicon.ico">
    </head>
    <body><h1>Welcome</h1></body>
    </html>
    """
    meta = extract_html_metadata(html_sample)
    assert meta["title"] == "ProofHunt Security Portal"
    assert meta["description"] == "Autonomous PoC Tracking Engine"
    assert meta["generator"] == "Next.js 14.2"
    assert meta["favicon_url"] == "/static/favicon.ico"


def test_technology_detection_signatures():
    """Verify detection of headers and CMS / Framework signatures."""
    headers = {
        "Server": "nginx/1.24.0",
        "X-Powered-By": "Express",
        "CF-Ray": "89ab12cd34ef-ORD",
    }
    html_sample = """
    <html>
        <head>
            <meta name="generator" content="WordPress 6.4.2" />
            <link rel="stylesheet" href="/wp-content/themes/security/style.css" />
        </head>
        <body>
            <div data-reactroot="">React App Container</div>
            <script src="/static/js/react.production.min.js"></script>
        </body>
    </html>
    """
    techs = detect_technologies(headers, html_sample)
    names = {t["name"] for t in techs}

    assert "nginx" in names
    assert "Express" in names
    assert "Cloudflare" in names
    assert "WordPress" in names
    assert "React" in names


def test_contact_and_policy_extraction():
    """Verify parsing of security policy links and contact emails."""
    html_sample = """
    <footer>
        <p>Contact the security response team at <a href="mailto:security-team@example.com">security-team@example.com</a></p>
        <p><a href="/privacy-policy">Privacy Notice</a> | <a href="/terms-of-service">Terms</a> | <a href="/security/vdp">Vulnerability Disclosure</a></p>
    </footer>
    """
    res = extract_contact_and_policy_links("https://example.com", html_sample)
    assert "security-team@example.com" in res["contact_emails"]
    assert res["privacy_policy_url"] == "https://example.com/privacy-policy"
    assert res["terms_url"] == "https://example.com/terms-of-service"
    assert "https://example.com/security/vdp" in res["security_policy_url"]


def test_csv_parser_with_headers():
    """Verify CSV target importer with standard column headers."""
    csv_text = """URL,Name,Organization,Category,Priority,Tags
https://target-alpha.com,Alpha Core,Alpha Corp,Financial,CRITICAL,prod;bounty
https://target-beta.com,Beta API,Beta Ltd,SaaS,HIGH,api
"""
    items = parse_csv_targets(csv_text)
    assert len(items) == 2
    assert items[0]["raw_url"] == "https://target-alpha.com"
    assert items[0]["name"] == "Alpha Core"
    assert items[0]["category"] == "Financial"
    assert items[0]["priority"] == "CRITICAL"
    assert items[1]["priority"] == "HIGH"


def test_txt_parser_with_comments():
    """Verify TXT line-by-line parser ignores comments and blanks."""
    txt_text = """
# Production Scopes
https://first-target.com
// Legacy Scope
https://second-target.org/app

# Out of scope
"""
    items = parse_txt_targets(txt_text)
    assert len(items) == 2
    assert items[0]["raw_url"] == "https://first-target.com"
    assert items[1]["raw_url"] == "https://second-target.org/app"


def test_bulk_import_processing_and_deduplication(db_session):
    """Verify bulk import handles deduplication and SSRF blocks."""
    # Pre-insert existing target
    existing = Target(
        name="Existing Host",
        domain="duplicate-test.com",
        url="https://duplicate-test.com/",
    )
    db_session.add(existing)
    db_session.commit()

    import_content = """URL,Priority
https://duplicate-test.com,HIGH
http://127.0.0.1:9090,CRITICAL
https://duplicate-test.com,LOW
"""
    res = process_bulk_import(db_session, import_content, format_type="CSV")
    assert res["total_submitted"] == 3
    assert res["created_count"] == 0
    assert res["skipped_duplicate_count"] == 2  # Both duplicate entries caught
    assert res["failed_count"] == 1             # 127.0.0.1 caught by SSRF

