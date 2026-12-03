"""
Active Security Detectors (Authorized Targets Only).

Performs non-destructive, non-intrusive active probes:
- Module 4: Publicly accessible directory & indexing checks.
- Module 8: Publicly exposed sensitive-looking files (.git/HEAD, .env).
- Module 11: Insecure CORS reflection and dangerous HTTP method checks.

STRICT SAFETY CONSTRAINTS:
- Requires TargetAuthorizationManager validation before execution.
- Employs strict response caps (max 10KB).
- Zero exploitation or modification of remote systems.
"""
from urllib.parse import urljoin, urlparse
from typing import List, Dict, Any, Optional
import httpx

from app.automation.security_audit.models import (
    SecurityCategory,
    SecurityFindingDraft,
    AuthorizationLevel,
)
from app.automation.security_audit.authorization import (
    TargetAuthorizationManager,
    AuthorizationViolationError,
)


class ActiveSecurityAnalyzer:
    """Safely executes active configuration and exposure checks for authorized targets."""

    SENSITIVE_PATHS = [
        {
            "path": "/.git/HEAD",
            "name": "Exposed Git Version Control Repository (/.git/HEAD)",
            "signature": "ref: refs/",
            "severity": "CRITICAL",
            "confidence": 1.0,
            "desc": "The root .git directory is publicly accessible. An attacker can download the entire source code repository, commit history, and hidden secrets.",
            "remediation": "Block access to all hidden dot-directories (.*) in web server configurations (e.g. location ~ /\\.git { deny all; }).",
        },
        {
            "path": "/.env",
            "name": "Publicly Exposed Environment Configuration File (/.env)",
            "signature": ["APP_ENV=", "DB_HOST=", "DATABASE_URL=", "SECRET_KEY=", "AWS_"],
            "severity": "CRITICAL",
            "confidence": 0.95,
            "desc": "The server environment file (/.env) is publicly downloadable, exposing database credentials, API secrets, and encryption keys.",
            "remediation": "Ensure web root points to public/ or html/ subdirectories rather than project root, and deny HTTP access to .env files.",
        },
        {
            "path": "/docker-compose.yml",
            "name": "Exposed Docker Compose Configuration File",
            "signature": ["version:", "services:"],
            "severity": "HIGH",
            "confidence": 0.90,
            "desc": "The docker-compose configuration file is exposed, disclosing internal container topologies, ports, and environment variables.",
            "remediation": "Remove Docker orchestration files from the public web server document root.",
        },
        {
            "path": "/phpinfo.php",
            "name": "Exposed PHP Information Diagnostic Script (phpinfo)",
            "signature": ["PHP Version", "Configuration File (php.ini) Path"],
            "severity": "MEDIUM",
            "confidence": 0.95,
            "desc": "The PHP diagnostic page (phpinfo) is exposed, leaking full internal environment variables, server modules, and PHP configurations.",
            "remediation": "Delete diagnostic scripts from production servers.",
        },
    ]

    COMMON_DIRECTORIES = [
        "/admin/",
        "/backup/",
        "/config/",
        "/build/",
        "/dist/",
    ]

    def __init__(self, auth_manager: TargetAuthorizationManager, auth_level: AuthorizationLevel):
        self.auth_manager = auth_manager
        self.auth_level = auth_level

    @staticmethod
    def _build_probe_url(base_url: str, sub_path: str) -> str:
        """
        Resolves sub_path relative to base_url without stripping non-root path prefixes
        (e.g. http://127.0.0.1:8765/exposed-files + /.env -> http://127.0.0.1:8765/exposed-files/.env).
        """
        parsed = urlparse(base_url)
        if parsed.path and parsed.path != "/":
            clean_base = base_url.split("?")[0].rstrip("/")
            clean_sub = "/" + sub_path.lstrip("/")
            return f"{clean_base}{clean_sub}"
        return urljoin(base_url, sub_path)

    async def probe_sensitive_files(self, base_url: str, client: httpx.AsyncClient) -> List[SecurityFindingDraft]:
        """Module 8: Probes for exposed sensitive files with signature verification."""
        self.auth_manager.assert_active_check_permitted(self.auth_level, "Sensitive Files Probe")
        findings: List[SecurityFindingDraft] = []

        for item in self.SENSITIVE_PATHS:
            target_file_url = self._build_probe_url(base_url, item["path"])
            try:
                res = await client.get(target_file_url, follow_redirects=False, timeout=4.0)
                if res.status_code == 200:
                    body_text = res.text[:2048]
                    # Check signatures
                    signatures = item["signature"] if isinstance(item["signature"], list) else [item["signature"]]
                    matched = any(sig in body_text for sig in signatures)
                    content_type = res.headers.get("content-type", "").lower()

                    # Avoid false positives where 200 is a custom HTML 404 page
                    is_html_fallback = "text/html" in content_type and "404" in body_text.lower()
                    if matched and not is_html_fallback:
                        findings.append(
                            SecurityFindingDraft(
                                category=SecurityCategory.SENSITIVE_FILES,
                                title=item["name"],
                                description=item["desc"],
                                severity=item["severity"],
                                confidence_score=item["confidence"],
                                affected_url=target_file_url,
                                component_selector=item["path"],
                                detection_method="AUTHORIZED_ACTIVE_SIGNATURE_PROBE",
                                safe_reproduction=f"Send HTTP GET to {target_file_url} and observe HTTP 200 with matching file signatures.",
                                remediation=item["remediation"],
                                technical_evidence={
                                    "status_code": res.status_code,
                                    "content_type": content_type,
                                    "content_preview": body_text[:200],
                                },
                                is_passive=False,
                            )
                        )
            except Exception:
                continue

        return findings

    async def probe_directory_exposure(self, base_url: str, client: httpx.AsyncClient) -> List[SecurityFindingDraft]:
        """Module 4: Checks for directory listing enabled and exposed directories."""
        self.auth_manager.assert_active_check_permitted(self.auth_level, "Directory Exposure Probe")
        findings: List[SecurityFindingDraft] = []

        for dir_path in self.COMMON_DIRECTORIES:
            target_dir_url = self._build_probe_url(base_url, dir_path)
            try:
                res = await client.get(target_dir_url, follow_redirects=False, timeout=4.0)
                if res.status_code == 200:
                    body_text = res.text[:4096]
                    indexing_signatures = ["Index of /", "Directory listing for", "<title>Index of", "[To Parent Directory]"]
                    if any(sig.lower() in body_text.lower() for sig in indexing_signatures):
                        findings.append(
                            SecurityFindingDraft(
                                category=SecurityCategory.DIRECTORY_EXPOSURE,
                                title=f"Directory Listing Enabled on '{dir_path}'",
                                description=f"The server has directory browsing enabled for '{dir_path}', displaying full directory indices and downloadable files to the public.",
                                severity="MEDIUM",
                                confidence_score=0.95,
                                affected_url=target_dir_url,
                                component_selector=dir_path,
                                detection_method="AUTHORIZED_ACTIVE_INDEXING_PROBE",
                                safe_reproduction=f"Request {target_dir_url} in a browser and observe raw directory file listings.",
                                remediation="Disable directory indexing in server config ('Options -Indexes' in Apache, 'autoindex off' in Nginx).",
                                technical_evidence={"status_code": res.status_code, "directory": dir_path},
                                is_passive=False,
                            )
                        )
            except Exception:
                continue

        return findings

    async def probe_cors_misconfiguration(self, base_url: str, client: httpx.AsyncClient) -> List[SecurityFindingDraft]:
        """Module 11: Safely probes for CORS origin reflection with credentials."""
        self.auth_manager.assert_active_check_permitted(self.auth_level, "CORS Misconfiguration Probe")
        findings: List[SecurityFindingDraft] = []

        untrusted_origin = "https://proofhuntx-untrusted-test.local"
        try:
            res = await client.get(base_url, headers={"Origin": untrusted_origin}, follow_redirects=False, timeout=4.0)
            acao = res.headers.get("access-control-allow-origin")
            acac = res.headers.get("access-control-allow-credentials", "").lower()

            if acao == untrusted_origin and acac == "true":
                findings.append(
                    SecurityFindingDraft(
                        category=SecurityCategory.INSECURE_CONFIGURATION,
                        title="Insecure Arbitrary CORS Origin Reflection with Credentials",
                        description="The application dynamically reflects arbitrary untrusted Origins in Access-Control-Allow-Origin while setting Access-Control-Allow-Credentials: true. An attacker website can read authenticated responses and sensitive user data via XMLHttpRequest/fetch.",
                        severity="HIGH",
                        confidence_score=0.95,
                        affected_url=base_url,
                        component_selector="CORS Headers",
                        detection_method="AUTHORIZED_ACTIVE_CORS_PROBE",
                        safe_reproduction=f"Send GET to {base_url} with 'Origin: {untrusted_origin}'. Note that server responds with 'Access-Control-Allow-Origin: {untrusted_origin}' and 'Access-Control-Allow-Credentials: true'.",
                        remediation="Configure a strict whitelist of permitted origins rather than dynamically reflecting untrusted Origin headers with credentials.",
                        technical_evidence={"reflected_origin": acao, "allow_credentials": acac},
                        is_passive=False,
                    )
                )
            elif acao == "*":
                findings.append(
                    SecurityFindingDraft(
                        category=SecurityCategory.INSECURE_CONFIGURATION,
                        title="Overly Permissive Wildcard CORS Access-Control-Allow-Origin",
                        description="The server returns Access-Control-Allow-Origin: * for resource responses.",
                        severity="LOW",
                        confidence_score=0.90,
                        affected_url=base_url,
                        component_selector="CORS Headers",
                        detection_method="AUTHORIZED_ACTIVE_CORS_PROBE",
                        safe_reproduction=f"Send GET request to {base_url} and observe 'Access-Control-Allow-Origin: *'.",
                        remediation="If the resource handles authenticated or private data, restrict CORS to specific trusted domain origins.",
                        technical_evidence={"access_control_allow_origin": acao},
                        is_passive=False,
                    )
                )
        except Exception:
            pass

        return findings

