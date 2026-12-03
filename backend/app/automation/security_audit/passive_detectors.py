"""
Passive Security Detectors.

Evaluates publicly observable HTTP response headers, TLS properties, cookies,
mixed content, source map declarations, and identifiable component versions.
Strictly non-intrusive and safe for all targets.
"""
import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin
from typing import List, Dict, Any, Optional
from bs4 import BeautifulSoup

from app.automation.security_audit.models import (
    SecurityCategory,
    SecurityFindingDraft,
)


class PassiveSecurityAnalyzer:
    """Orchestrates passive non-intrusive security evaluations."""

    KNOWN_VULNERABLE_COMPONENTS = [
        {
            "name": "jQuery",
            "regex": r"jquery[.-]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
            "max_vulnerable": "3.5.0",
            "cve": "CVE-2020-11022",
            "cvss": 6.1,
            "title": "Outdated jQuery Library (< 3.5.0) Vulnerable to Cross-Site Scripting (XSS)",
            "desc": "The target website uses an outdated version of jQuery that parses HTML with regexes susceptible to cross-site scripting when processing untrusted input.",
            "remediation": "Upgrade jQuery to version 3.5.0 or later, or use DOMPurify when passing untrusted strings to jQuery methods.",
        },
        {
            "name": "AngularJS",
            "regex": r"angular[.-]?([1]\.[0-9]+(?:\.[0-9]+)?)",
            "max_vulnerable": "1.8.3",
            "cve": "CVE-2022-25869",
            "cvss": 7.5,
            "title": "End-of-Life AngularJS 1.x Framework Detected",
            "desc": "AngularJS 1.x reached official End-of-Life (EOL) in December 2021. It no longer receives security patches, creating long-term risks for Client-Side Template Injection.",
            "remediation": "Migrate application components to modern Angular (v17+) or modern component frameworks (React, Vue).",
        },
        {
            "name": "Bootstrap",
            "regex": r"bootstrap[.-]?([0-3]\.[0-9]+(?:\.[0-9]+)?)",
            "max_vulnerable": "3.4.1",
            "cve": "CVE-2019-8331",
            "cvss": 6.1,
            "title": "Outdated Bootstrap (< 3.4.1) Vulnerable to XSS",
            "desc": "Older Bootstrap 3.x releases have known XSS vulnerabilities in tooltip, popover, and scrollspy plugins.",
            "remediation": "Upgrade to Bootstrap 5.x or at minimum Bootstrap 3.4.1 / 4.3.1+.",
        },
        {
            "name": "Apache HTTP Server",
            "regex": r"Apache/(2\.[0-4]\.(?:[0-4][0-9]))",
            "max_vulnerable": "2.4.50",
            "cve": "CVE-2021-41773",
            "cvss": 7.5,
            "title": "Potentially Outdated Apache HTTP Server Version Disclosed",
            "desc": "Server response headers disclose Apache version prior to 2.4.51 which contains known path traversal and remote code execution vulnerabilities.",
            "remediation": "Update Apache to the latest stable branch and set 'ServerTokens Prod' and 'ServerSignature Off'.",
        },
    ]

    @staticmethod
    def analyze_security_headers(url: str, headers: Dict[str, str]) -> List[SecurityFindingDraft]:
        """Module 1: Evaluates security response headers and information disclosure."""
        findings: List[SecurityFindingDraft] = []
        lower_headers = {k.lower(): v for k, v in headers.items()}
        is_https = url.lower().startswith("https://")

        # 1. Content-Security-Policy (CSP)
        csp = lower_headers.get("content-security-policy")
        if not csp:
            findings.append(
                SecurityFindingDraft(
                    category=SecurityCategory.SECURITY_HEADERS,
                    title="Missing Content-Security-Policy (CSP) Header",
                    description="The server does not enforce a Content-Security-Policy header. CSP restricts the origins from which scripts, styles, and other resources can be loaded, mitigating Cross-Site Scripting (XSS) and data injection attacks.",
                    severity="MEDIUM",
                    confidence_score=0.95,
                    affected_url=url,
                    detection_method="PASSIVE_HEADER_ANALYSIS",
                    safe_reproduction=f"Inspect HTTP response headers for {url} and verify the absence of 'Content-Security-Policy'.",
                    remediation="Configure a restrictive Content-Security-Policy header, such as: default-src 'self'; script-src 'self'; object-src 'none';",
                    technical_evidence={"headers_present": list(headers.keys())},
                    is_passive=True,
                )
            )
        else:
            # Parse CSP directives independently so e.g. style-src 'unsafe-inline'
            # does not produce false-positive script-XSS alerts when script-src is strict.
            directives: Dict[str, List[str]] = {}
            for raw_dir in csp.split(";"):
                tokens = [t.strip() for t in raw_dir.strip().split() if t.strip()]
                if not tokens:
                    continue
                directives[tokens[0].lower()] = tokens[1:]

            script_tokens = (
                directives.get("script-src")
                or directives.get("script-src-elem")
                or directives.get("default-src", [])
            )
            script_tokens_lower = [t.lower() for t in script_tokens]
            has_nonce_or_hash = any(
                t.startswith("'nonce-") or t.startswith("'sha256-") or t.startswith("'sha384-") or t.startswith("'sha512-")
                for t in script_tokens_lower
            )

            unsafe_elements = []
            if "'unsafe-inline'" in script_tokens_lower and not has_nonce_or_hash:
                unsafe_elements.append("'unsafe-inline' in script/default directive")
            if "'unsafe-eval'" in script_tokens_lower:
                unsafe_elements.append("'unsafe-eval' in script/default directive")
            default_tokens_lower = [t.lower() for t in directives.get("default-src", [])]
            if "*" in default_tokens_lower or "*" in script_tokens_lower:
                unsafe_elements.append("wildcard (*) source expression")

            if unsafe_elements:
                findings.append(
                    SecurityFindingDraft(
                        category=SecurityCategory.SECURITY_HEADERS,
                        title="Permissive Content-Security-Policy (CSP) Directives",
                        description=f"The Content-Security-Policy header contains permissive directives: {', '.join(unsafe_elements)}. This reduces CSP's effectiveness against Cross-Site Scripting.",
                        severity="LOW",
                        confidence_score=0.90,
                        affected_url=url,
                        detection_method="PASSIVE_HEADER_ANALYSIS",
                        safe_reproduction=f"Review the 'Content-Security-Policy' value on {url}: '{csp}'",
                        remediation="Remove 'unsafe-inline' and 'unsafe-eval' directives. Use cryptographic nonces or SHA hashes for trusted inline scripts.",
                        technical_evidence={"csp_header": csp, "unsafe_elements": unsafe_elements},
                        is_passive=True,
                    )
                )

        # 2. Strict-Transport-Security (HSTS)
        if is_https:
            hsts = lower_headers.get("strict-transport-security")
            if not hsts:
                findings.append(
                    SecurityFindingDraft(
                        category=SecurityCategory.SECURITY_HEADERS,
                        title="Missing Strict-Transport-Security (HSTS) Header",
                        description="The HTTPS web server does not provide an HSTS header. Without HSTS, initial connections may be vulnerable to SSL stripping and man-in-the-middle downgrade attacks.",
                        severity="MEDIUM",
                        confidence_score=0.95,
                        affected_url=url,
                        detection_method="PASSIVE_HEADER_ANALYSIS",
                        safe_reproduction=f"Query {url} over HTTPS and verify the response lacks 'Strict-Transport-Security'.",
                        remediation="Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload to all HTTPS responses.",
                        technical_evidence={"url": url, "headers_checked": ["strict-transport-security"]},
                        is_passive=True,
                    )
                )
            elif "max-age" in hsts:
                try:
                    import re
                    match = re.search(r"max-age=(\d+)", hsts)
                    if match:
                        age = int(match.group(1))
                        if age < 15552000:  # < 180 days
                            findings.append(
                                SecurityFindingDraft(
                                    category=SecurityCategory.SECURITY_HEADERS,
                                    title="Short Strict-Transport-Security (HSTS) Max-Age Duration",
                                    description=f"HSTS max-age is set to {age} seconds, which is less than the recommended 180 days (15552000s).",
                                    severity="LOW",
                                    confidence_score=0.90,
                                    affected_url=url,
                                    detection_method="PASSIVE_HEADER_ANALYSIS",
                                    safe_reproduction=f"Examine 'Strict-Transport-Security: {hsts}' on {url}.",
                                    remediation="Increase HSTS max-age to at least 31536000 seconds (1 year).",
                                    technical_evidence={"hsts_value": hsts, "current_max_age": age},
                                    is_passive=True,
                                )
                            )
                except Exception:
                    pass

        # 3. X-Frame-Options (Clickjacking)
        xfo = lower_headers.get("x-frame-options")
        csp_frame_ancestors = "frame-ancestors" in (csp or "")
        if not xfo and not csp_frame_ancestors:
            findings.append(
                SecurityFindingDraft(
                    category=SecurityCategory.WEB_MISCONFIGURATION,
                    title="Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                    description="Neither X-Frame-Options nor CSP frame-ancestors is present. An attacker could embed this page in a malicious <iframe> to trick users into unauthorized actions (Clickjacking).",
                    severity="MEDIUM",
                    confidence_score=0.90,
                    affected_url=url,
                    detection_method="PASSIVE_HEADER_ANALYSIS",
                    safe_reproduction=f"Inspect response headers of {url} and confirm neither 'X-Frame-Options' nor 'frame-ancestors' is defined.",
                    remediation="Send 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN', or include 'frame-ancestors 'self'' in CSP.",
                    technical_evidence={"xfo_present": bool(xfo), "csp_frame_ancestors": csp_frame_ancestors},
                    is_passive=True,
                )
            )

        # 4. X-Content-Type-Options
        xcto = lower_headers.get("x-content-type-options")
        if not xcto or xcto.lower().strip() != "nosniff":
            findings.append(
                SecurityFindingDraft(
                    category=SecurityCategory.SECURITY_HEADERS,
                    title="Missing or Invalid X-Content-Type-Options Header",
                    description="The server omits 'X-Content-Type-Options: nosniff'. Without this header, browsers may perform MIME-type sniffing on non-executable content, potentially executing malicious scripts disguised as images or text.",
                    severity="LOW",
                    confidence_score=0.95,
                    affected_url=url,
                    detection_method="PASSIVE_HEADER_ANALYSIS",
                    safe_reproduction=f"Verify response headers on {url} for 'X-Content-Type-Options: nosniff'.",
                    remediation="Add 'X-Content-Type-Options: nosniff' to all HTTP responses.",
                    technical_evidence={"x_content_type_options": xcto},
                    is_passive=True,
                )
            )

        # 5. Referrer-Policy
        ref_policy = lower_headers.get("referrer-policy")
        if not ref_policy:
            findings.append(
                SecurityFindingDraft(
                    category=SecurityCategory.SECURITY_HEADERS,
                    title="Missing Referrer-Policy Header",
                    description="No Referrer-Policy header is set. Browsers may leak full URLs containing sensitive tokens, parameters, or session IDs in the Referer header to external third-party domains.",
                    severity="LOW",
                    confidence_score=0.85,
                    affected_url=url,
                    detection_method="PASSIVE_HEADER_ANALYSIS",
                    safe_reproduction=f"Inspect response headers on {url} to confirm absence of 'Referrer-Policy'.",
                    remediation="Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
                    technical_evidence={"referrer_policy": ref_policy},
                    is_passive=True,
                )
            )

        # 6. Information Disclosure (Server / X-Powered-By)
        server_val = lower_headers.get("server")
        powered_by = lower_headers.get("x-powered-by")
        aspnet_ver = lower_headers.get("x-aspnet-version")
        disclosed_stack = []
        if server_val and any(char.isdigit() for char in server_val):
            disclosed_stack.append(f"Server: {server_val}")
        if powered_by:
            disclosed_stack.append(f"X-Powered-By: {powered_by}")
        if aspnet_ver:
            disclosed_stack.append(f"X-AspNet-Version: {aspnet_ver}")

        if disclosed_stack:
            findings.append(
                SecurityFindingDraft(
                    category=SecurityCategory.INSECURE_CONFIGURATION,
                    title="Server Version & Technology Disclosure via HTTP Headers",
                    description=f"The server exposes granular software version information: {', '.join(disclosed_stack)}. Disclosing exact versions simplifies targeted vulnerability reconnaissance.",
                    severity="LOW",
                    confidence_score=0.95,
                    affected_url=url,
                    detection_method="PASSIVE_HEADER_ANALYSIS",
                    safe_reproduction=f"Send HTTP HEAD/GET request to {url} and inspect response headers: {disclosed_stack}",
                    remediation="Disable verbose banner disclosure in web server and application framework configurations.",
                    technical_evidence={"disclosed_headers": disclosed_stack},
                    is_passive=True,
                )
            )

        return findings

    @staticmethod
    def analyze_cookie_security(url: str, set_cookie_headers: List[str]) -> List[SecurityFindingDraft]:
        """Module 3: Evaluates cookie security attributes (Secure, HttpOnly, SameSite)."""
        findings: List[SecurityFindingDraft] = []
        is_https = url.lower().startswith("https://")

        for cookie_str in set_cookie_headers:
            parts = [p.strip() for p in cookie_str.split(";")]
            if not parts:
                continue

            name_val = parts[0]
            cookie_name = name_val.split("=")[0].strip()
            attribs_lower = {p.split("=")[0].lower().strip(): p for p in parts[1:]}

            is_secure = "secure" in attribs_lower
            is_httponly = "httponly" in attribs_lower
            samesite_val = None
            if "samesite" in attribs_lower:
                val = attribs_lower["samesite"]
                if "=" in val:
                    samesite_val = val.split("=")[1].strip().lower()

            # 1. Missing Secure flag over HTTPS
            if is_https and not is_secure:
                findings.append(
                    SecurityFindingDraft(
                        category=SecurityCategory.COOKIE_SECURITY,
                        title=f"Cookie '{cookie_name}' Missing 'Secure' Attribute",
                        description=f"Cookie '{cookie_name}' is transmitted over HTTPS without the 'Secure' flag. If the user navigates over unencrypted HTTP, the browser will transmit this cookie in plaintext.",
                        severity="MEDIUM" if any(w in cookie_name.lower() for w in ["sess", "auth", "token", "jwt", "id"]) else "LOW",
                        confidence_score=0.95,
                        affected_url=url,
                        component_selector=f"Set-Cookie: {cookie_name}",
                        detection_method="PASSIVE_COOKIE_ANALYSIS",
                        safe_reproduction=f"Inspect Set-Cookie header on {url} for '{cookie_name}' and note absence of '; Secure'.",
                        remediation=f"Append '; Secure' to Set-Cookie header for '{cookie_name}'.",
                        technical_evidence={"cookie_name": cookie_name, "raw_cookie": cookie_str},
                        is_passive=True,
                    )
                )

            # 2. Missing HttpOnly flag on potential session cookies
            sensitive_keywords = ["sess", "auth", "token", "jwt", "sid", "user", "login", "csrf", "xsrf"]
            is_sensitive = any(kw in cookie_name.lower() for kw in sensitive_keywords)
            if not is_httponly and is_sensitive:
                findings.append(
                    SecurityFindingDraft(
                        category=SecurityCategory.COOKIE_SECURITY,
                        title=f"Session Cookie '{cookie_name}' Missing 'HttpOnly' Attribute",
                        description=f"Sensitive cookie '{cookie_name}' lacks the 'HttpOnly' flag, permitting client-side scripts to read it via document.cookie. This makes session tokens vulnerable to theft via XSS.",
                        severity="MEDIUM",
                        confidence_score=0.90,
                        affected_url=url,
                        component_selector=f"Set-Cookie: {cookie_name}",
                        detection_method="PASSIVE_COOKIE_ANALYSIS",
                        safe_reproduction=f"Verify Set-Cookie header on {url} for '{cookie_name}' lacks '; HttpOnly'.",
                        remediation=f"Configure server session manager to add '; HttpOnly' to '{cookie_name}'.",
                        technical_evidence={"cookie_name": cookie_name, "raw_cookie": cookie_str},
                        is_passive=True,
                    )
                )

            # 3. Missing or insecure SameSite attribute
            if not samesite_val:
                findings.append(
                    SecurityFindingDraft(
                        category=SecurityCategory.COOKIE_SECURITY,
                        title=f"Cookie '{cookie_name}' Missing 'SameSite' Attribute",
                        description=f"Cookie '{cookie_name}' does not specify a SameSite attribute. Without SameSite, the cookie may be sent in cross-site requests, increasing vulnerability to Cross-Site Request Forgery (CSRF).",
                        severity="LOW",
                        confidence_score=0.85,
                        affected_url=url,
                        component_selector=f"Set-Cookie: {cookie_name}",
                        detection_method="PASSIVE_COOKIE_ANALYSIS",
                        safe_reproduction=f"Verify Set-Cookie header for '{cookie_name}' lacks '; SameSite=Lax' or '; SameSite=Strict'.",
                        remediation=f"Set '; SameSite=Lax' (or 'Strict' for sensitive state-changing operations) on '{cookie_name}'.",
                        technical_evidence={"cookie_name": cookie_name, "raw_cookie": cookie_str},
                        is_passive=True,
                    )
                )
            elif samesite_val == "none" and not is_secure:
                findings.append(
                    SecurityFindingDraft(
                        category=SecurityCategory.COOKIE_SECURITY,
                        title=f"Insecure Cookie '{cookie_name}' with SameSite=None without Secure Flag",
                        description=f"Cookie '{cookie_name}' specifies SameSite=None without the Secure attribute. Modern browsers reject this configuration.",
                        severity="MEDIUM",
                        confidence_score=0.95,
                        affected_url=url,
                        component_selector=f"Set-Cookie: {cookie_name}",
                        detection_method="PASSIVE_COOKIE_ANALYSIS",
                        safe_reproduction=f"Examine Set-Cookie header for '{cookie_name}'.",
                        remediation=f"Always pair '; SameSite=None' with '; Secure'.",
                        technical_evidence={"cookie_name": cookie_name, "raw_cookie": cookie_str},
                        is_passive=True,
                    )
                )

        return findings

    @staticmethod
    def analyze_tls_configuration(url: str, allow_private: bool = False) -> List[SecurityFindingDraft]:
        """Module 2: Evaluates TLS configuration, certificate validity, and weak ciphers."""
        findings: List[SecurityFindingDraft] = []
        parsed = urlparse(url)
        if parsed.scheme.lower() != "https":
            return findings

        hostname = parsed.hostname
        port = parsed.port or 443

        if not hostname:
            return findings

        # Skip TLS probe for localhost/private IP tests unless allowed
        if not allow_private and (hostname in ["127.0.0.1", "localhost"] or hostname.endswith(".local")):
            return findings

        context = ssl.create_default_context()
        try:
            with socket.create_connection((hostname, port), timeout=4.0) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()

                    # 1. TLS Protocol Version check
                    if version in ["TLSv1", "TLSv1.1", "SSLv2", "SSLv3"]:
                        findings.append(
                            SecurityFindingDraft(
                                category=SecurityCategory.TLS_CONFIGURATION,
                                title=f"Deprecated TLS Protocol Version Negotiated ({version})",
                                description=f"The server negotiated {version}. TLS 1.0 and TLS 1.1 are formally deprecated by IETF (RFC 8996) due to structural cipher weaknesses (BEAST, POODLE).",
                                severity="HIGH",
                                confidence_score=0.95,
                                affected_url=url,
                                detection_method="TLS_HANDSHAKE_PROBE",
                                safe_reproduction=f"Initiate TLS handshake to {hostname}:{port} and verify negotiated protocol is {version}.",
                                remediation="Disable TLS 1.0 and TLS 1.1 on the server. Enforce TLS 1.2 and TLS 1.3 only.",
                                technical_evidence={"negotiated_protocol": version, "cipher": cipher},
                                is_passive=True,
                            )
                        )

                    # 2. Certificate expiration check
                    if cert and "notAfter" in cert:
                        # e.g. 'May 10 12:00:00 2026 GMT'
                        not_after_str = cert["notAfter"]
                        try:
                            not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            now = datetime.now(timezone.utc)
                            days_remaining = (not_after - now).days

                            if days_remaining < 0:
                                findings.append(
                                    SecurityFindingDraft(
                                        category=SecurityCategory.TLS_CONFIGURATION,
                                        title="Expired SSL/TLS Certificate",
                                        description=f"The SSL/TLS certificate for '{hostname}' expired on {not_after_str} ({abs(days_remaining)} days ago).",
                                        severity="HIGH",
                                        confidence_score=1.0,
                                        affected_url=url,
                                        detection_method="TLS_CERTIFICATE_INSPECTION",
                                        safe_reproduction=f"Inspect certificate expiration for {hostname}:{port}.",
                                        remediation="Renew the SSL/TLS certificate immediately using Let's Encrypt or your certificate authority.",
                                        technical_evidence={"not_after": not_after_str, "days_remaining": days_remaining},
                                        is_passive=True,
                                    )
                                )
                            elif days_remaining <= 14:
                                findings.append(
                                    SecurityFindingDraft(
                                        category=SecurityCategory.TLS_CONFIGURATION,
                                        title=f"SSL/TLS Certificate Expiring Soon ({days_remaining} days remaining)",
                                        description=f"The certificate will expire on {not_after_str}.",
                                        severity="LOW",
                                        confidence_score=1.0,
                                        affected_url=url,
                                        detection_method="TLS_CERTIFICATE_INSPECTION",
                                        safe_reproduction=f"Inspect certificate validity dates for {hostname}.",
                                        remediation="Schedule automated certificate renewal before expiration.",
                                        technical_evidence={"not_after": not_after_str, "days_remaining": days_remaining},
                                        is_passive=True,
                                    )
                                )
                        except Exception:
                            pass
        except ssl.SSLCertVerificationError as e:
            findings.append(
                SecurityFindingDraft(
                    category=SecurityCategory.TLS_CONFIGURATION,
                    title="SSL/TLS Certificate Verification Failed (Untrusted / Self-Signed)",
                    description=f"The SSL certificate could not be verified by standard trust stores: {str(e)}",
                    severity="HIGH",
                    confidence_score=0.95,
                    affected_url=url,
                    detection_method="TLS_HANDSHAKE_PROBE",
                    safe_reproduction=f"Connect to {url} using a standard SSL client to view verification error.",
                    remediation="Install a valid SSL certificate signed by a recognized Certificate Authority.",
                    technical_evidence={"ssl_error": str(e)},
                    is_passive=True,
                )
            )
        except Exception:
            # Network connection or non-TLS socket error
            pass

        return findings

    @staticmethod
    def detect_mixed_content(base_url: str, html: str) -> List[SecurityFindingDraft]:
        """Module 5: Identifies unencrypted HTTP sub-resources on HTTPS pages."""
        findings: List[SecurityFindingDraft] = []
        if not base_url.lower().startswith("https://"):
            return findings

        soup = BeautifulSoup(html, "html.parser")

        # 1. Active mixed content (Scripts, Stylesheets, Iframes)
        active_tags = [
            ("script", "src", "Active Mixed Content: Insecure Script Executed via HTTP"),
            ("link", "href", "Active Mixed Content: Insecure Stylesheet Loaded via HTTP"),
            ("iframe", "src", "Active Mixed Content: Insecure IFrame Embedded via HTTP"),
        ]

        for tag_name, attr, title in active_tags:
            for el in soup.find_all(tag_name):
                val = el.get(attr)
                if val and str(val).strip().lower().startswith("http://"):
                    findings.append(
                        SecurityFindingDraft(
                            category=SecurityCategory.MIXED_CONTENT,
                            title=title,
                            description=f"The HTTPS page loads an active resource ({tag_name} [{attr}]) over unencrypted HTTP: '{val}'. An attacker on the network path can tamper with this resource to inject arbitrary code.",
                            severity="HIGH",
                            confidence_score=0.95,
                            affected_url=base_url,
                            component_selector=f"{tag_name}[{attr}='{val}']",
                            detection_method="PASSIVE_DOM_ANALYSIS",
                            safe_reproduction=f"Inspect page source of {base_url} and locate <{tag_name} {attr}=\"{val}\">.",
                            remediation=f"Change URL '{val}' to use HTTPS or relative protocol (//).",
                            technical_evidence={"resource_tag": tag_name, "insecure_url": val},
                            is_passive=True,
                        )
                    )

        # 2. Passive mixed content (Images, Audio, Video)
        passive_tags = [("img", "src"), ("audio", "src"), ("video", "src")]
        for tag_name, attr in passive_tags:
            for el in soup.find_all(tag_name):
                val = el.get(attr)
                if val and str(val).strip().lower().startswith("http://"):
                    findings.append(
                        SecurityFindingDraft(
                            category=SecurityCategory.MIXED_CONTENT,
                            title=f"Passive Mixed Content: Insecure Media Loaded via HTTP (<{tag_name}>)",
                            description=f"The HTTPS page loads a media resource over unencrypted HTTP: '{val}'. Browsers may display mixed content warnings or block media.",
                            severity="LOW",
                            confidence_score=0.90,
                            affected_url=base_url,
                            component_selector=f"{tag_name}[{attr}='{val}']",
                            detection_method="PASSIVE_DOM_ANALYSIS",
                            safe_reproduction=f"Locate media element <{tag_name} {attr}=\"{val}\"> in {base_url}.",
                            remediation=f"Serve all media assets via HTTPS.",
                            technical_evidence={"tag": tag_name, "insecure_media": val},
                            is_passive=True,
                        )
                    )

        return findings

    @classmethod
    def detect_outdated_components(cls, url: str, html: str, headers: Dict[str, str]) -> List[SecurityFindingDraft]:
        """Module 6: Detects publicly identifiable outdated components and libraries."""
        import re
        findings: List[SecurityFindingDraft] = []

        combined_text = html + "\n" + "\n".join(f"{k}: {v}" for k, v in headers.items())

        for comp in cls.KNOWN_VULNERABLE_COMPONENTS:
            match = re.search(comp["regex"], combined_text, re.IGNORECASE)
            if match:
                detected_ver = match.group(1)
                is_server_banner = comp["name"].lower() in ("apache http server", "nginx")
                findings.append(
                    SecurityFindingDraft(
                        category=SecurityCategory.OUTDATED_COMPONENTS,
                        title=comp["title"],
                        description=(
                            f"{comp['desc']} Detected version: {detected_ver} "
                            f"(Known vulnerable threshold: <= {comp['max_vulnerable']})."
                            + (
                                " Banner-only detection requires manual verification of distribution patch/backport status."
                                if is_server_banner
                                else ""
                            )
                        ),
                        severity="MEDIUM" if (is_server_banner or comp.get("cvss", 5.0) < 7.0) else "HIGH",
                        confidence_score=0.55 if is_server_banner else 0.85,
                        affected_url=url,
                        component_selector=f"{comp['name']} v{detected_ver}",
                        detection_method="PASSIVE_SIGNATURE_ANALYSIS",
                        safe_reproduction=f"Inspect page source/headers on {url} matching '{match.group(0)}'.",
                        remediation=comp["remediation"],
                        cve_id=comp.get("cve"),
                        cvss_score=comp.get("cvss"),
                        technical_evidence={
                            "component": comp["name"],
                            "version": detected_ver,
                            "matched_pattern": match.group(0),
                            "banner_only_unverified": is_server_banner,
                            "requires_manual_verification": is_server_banner,
                        },
                        is_passive=True,
                    )
                )

        return findings

    @staticmethod
    def detect_source_map_exposure(url: str, html: str) -> List[SecurityFindingDraft]:
        """Module 7: Checks for source map comments referencing public `.js.map` files."""
        import re
        findings: List[SecurityFindingDraft] = []

        # Find //# sourceMappingURL=...
        matches = re.findall(r"//#\s*sourceMappingURL=([^\s'\"<]+)", html)
        for map_path in set(matches):
            full_map_url = urljoin(url, map_path)
            findings.append(
                SecurityFindingDraft(
                    category=SecurityCategory.SOURCE_MAP_EXPOSURE,
                    title="Public JavaScript Source Map Reference Disclosed",
                    description=f"The application source code references a source map file: '{map_path}'. If publicly accessible, source maps allow attackers to reconstruct original unminified front-end source code, TypeScript files, and internal comments.",
                    severity="LOW",
                    confidence_score=0.90,
                    affected_url=url,
                    component_selector=f"sourceMappingURL={map_path}",
                    detection_method="PASSIVE_SOURCE_MAP_ANALYSIS",
                    safe_reproduction=f"View page source of {url} and search for '//# sourceMappingURL={map_path}'.",
                    remediation="Disable source map generation in production builds or configure web server to restrict access to *.map files.",
                    technical_evidence={"source_map_reference": map_path, "resolved_url": full_map_url},
                    is_passive=True,
                )
            )

        return findings

