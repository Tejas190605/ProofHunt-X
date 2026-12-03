"""
Module 10: Dependency Vulnerability Analysis.

Analyzes package manifests (package.json, requirements.txt) against known security advisories
and provides adapters for Trivy and Semgrep CLI tools when available on the local host.
"""
import re
import json
import shutil
import subprocess
from typing import List, Dict, Any, Optional
from packaging import version as pkg_version
from app.automation.security_audit.models import SecurityCategory, SecurityFindingDraft


class DependencyAnalyzer:
    """Evaluates project dependencies and manifests for known CVEs."""

    # Built-in advisory database for common high-impact dependencies
    ADVISORY_DB = [
        {
            "package": "axios",
            "ecosystem": "npm",
            "vulnerable_below": "0.21.2",
            "cve": "CVE-2021-3749",
            "cvss": 7.5,
            "severity": "HIGH",
            "title": "Axios Regular Expression Denial of Service (ReDoS)",
            "remediation": "Upgrade axios to version 0.21.2 or higher.",
        },
        {
            "package": "lodash",
            "ecosystem": "npm",
            "vulnerable_below": "4.17.21",
            "cve": "CVE-2020-8203",
            "cvss": 7.4,
            "severity": "HIGH",
            "title": "Lodash Prototype Pollution via zipObjectDeep",
            "remediation": "Upgrade lodash to version 4.17.21 or higher.",
        },
        {
            "package": "express",
            "ecosystem": "npm",
            "vulnerable_below": "4.19.2",
            "cve": "CVE-2024-29041",
            "cvss": 6.5,
            "severity": "MEDIUM",
            "title": "Express Open Redirect Vulnerability via Malformed URLs",
            "remediation": "Upgrade express to version 4.19.2 or higher.",
        },
        {
            "package": "urllib3",
            "ecosystem": "pypi",
            "vulnerable_below": "2.0.7",
            "cve": "CVE-2023-45803",
            "cvss": 7.5,
            "severity": "HIGH",
            "title": "urllib3 Cookie & Authorization Header Leak on Redirect",
            "remediation": "Upgrade urllib3 to version 2.0.7 or 1.26.18+.",
        },
        {
            "package": "django",
            "ecosystem": "pypi",
            "vulnerable_below": "4.2.16",
            "cve": "CVE-2024-45231",
            "cvss": 7.5,
            "severity": "HIGH",
            "title": "Django Potential Denial of Service in Password Reset",
            "remediation": "Upgrade Django to version 4.2.16 or 5.0.9+.",
        },
    ]

    @classmethod
    def scan_manifest_content(cls, manifest_type: str, content: str, source_url: str = "") -> List[SecurityFindingDraft]:
        """Parses package.json or requirements.txt and checks for known vulnerable versions."""
        findings: List[SecurityFindingDraft] = []
        dependencies: Dict[str, str] = {}

        if manifest_type == "package.json":
            try:
                data = json.loads(content)
                deps = data.get("dependencies", {})
                dev_deps = data.get("devDependencies", {})
                for k, v in {**deps, **dev_deps}.items():
                    # Strip ^, ~, >= prefixes
                    clean_v = re.sub(r"^[^\d]*", "", str(v))
                    dependencies[k.lower()] = clean_v
            except Exception:
                pass
        elif manifest_type == "requirements.txt":
            for line in content.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                match = re.match(r"^([a-zA-Z0-9_\-\.]+)\s*==\s*([0-9\.]+)", line)
                if match:
                    pkg_name = match.group(1).lower()
                    pkg_ver = match.group(2)
                    dependencies[pkg_name] = pkg_ver

        for adv in cls.ADVISORY_DB:
            pkg_name = adv["package"].lower()
            if pkg_name in dependencies:
                current_ver_str = dependencies[pkg_name]
                try:
                    curr_ver = pkg_version.parse(current_ver_str)
                    vuln_ver = pkg_version.parse(adv["vulnerable_below"])
                    if curr_ver < vuln_ver:
                        findings.append(
                            SecurityFindingDraft(
                                category=SecurityCategory.DEPENDENCY_VULNERABILITIES,
                                title=f"Vulnerable Dependency '{adv['package']}' ({current_ver_str}) - {adv['cve']}",
                                description=f"The dependency manifest declares '{adv['package']}' version {current_ver_str}, which is below the safe threshold of {adv['vulnerable_below']}. Advisory: {adv['title']}.",
                                severity=adv["severity"],
                                confidence_score=0.95,
                                affected_url=source_url or manifest_type,
                                component_selector=f"{adv['package']}@{current_ver_str}",
                                detection_method="DEPENDENCY_ADVISORY_DATABASE",
                                safe_reproduction=f"Inspect manifest {manifest_type} and verify package '{adv['package']}' is declared at {current_ver_str}.",
                                remediation=adv["remediation"],
                                cve_id=adv["cve"],
                                cvss_score=adv["cvss"],
                                technical_evidence={
                                    "package": adv["package"],
                                    "installed_version": current_ver_str,
                                    "vulnerable_below": adv["vulnerable_below"],
                                    "cve": adv["cve"],
                                },
                                is_passive=True,
                            )
                        )
                except Exception:
                    pass

        return findings

    @classmethod
    def run_trivy_cli(cls, target_path: str) -> List[Dict[str, Any]]:
        """Invokes external Trivy CLI if installed on the host."""
        trivy_bin = shutil.which("trivy")
        if not trivy_bin:
            return []
        try:
            cmd = [trivy_bin, "fs", "--format", "json", "--quiet", target_path]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            if res.stdout:
                return json.loads(res.stdout)
        except Exception:
            pass
        return []

    @classmethod
    def run_semgrep_cli(cls, target_path: str) -> List[Dict[str, Any]]:
        """Invokes external Semgrep CLI if installed on the host."""
        semgrep_bin = shutil.which("semgrep")
        if not semgrep_bin:
            return []
        try:
            cmd = [semgrep_bin, "scan", "--config", "auto", "--json", target_path]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
            if res.stdout:
                return json.loads(res.stdout)
        except Exception:
            pass
        return []

