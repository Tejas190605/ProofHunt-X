"""
Module 9: Public Repository & Client Asset Secret Detection.

Scans client-side JavaScript, HTML source, and public configuration files for leaked credentials
and high-entropy tokens using Gitleaks-compatible regex rules and Shannon entropy heuristics.
Automatically masks discovered secrets in stored evidence.
"""
import re
import math
import shutil
import subprocess
import json
from typing import List, Dict, Any, Optional
from app.automation.security_audit.models import SecurityCategory, SecurityFindingDraft


class SecretScanner:
    """Detects leaked credentials, private keys, and API tokens."""

    SECRET_PATTERNS = [
        {
            "name": "AWS Access Key ID",
            "regex": r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "remediation": "Revoke the exposed AWS IAM credential immediately in the AWS Console and review CloudTrail logs for unauthorized usage.",
        },
        {
            "name": "GitHub Personal Access Token",
            "regex": r"ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82}",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "remediation": "Revoke the GitHub personal access token in GitHub Account Settings > Developer Settings > Tokens.",
        },
        {
            "name": "Slack Incoming Webhook",
            "regex": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8,12}/[a-zA-Z0-9_]{24}",
            "severity": "HIGH",
            "confidence": 0.95,
            "remediation": "Delete and regenerate the compromised Slack webhook in the Slack App Directory.",
        },
        {
            "name": "OpenAI API Key",
            "regex": r"sk-[a-zA-Z0-9]{48}|sk-proj-[a-zA-Z0-9_-]{50,}",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "remediation": "Revoke the OpenAI API key via the OpenAI Platform dashboard.",
        },
        {
            "name": "Google API Key",
            "regex": r"AIza[0-9A-Za-z\\-_]{35}",
            "severity": "MEDIUM",
            "confidence": 0.90,
            "remediation": "Apply API restrictions (HTTP referrers, IP restrictions) and API scope limits in Google Cloud Console.",
        },
        {
            "name": "RSA / OpenSSH Private Key",
            "regex": r"-----BEGIN (?:RSA|EC|DSA|OPENSSH) PRIVATE KEY-----",
            "severity": "CRITICAL",
            "confidence": 1.0,
            "remediation": "Immediately revoke and replace the compromised private key pair on all servers.",
        },
        {
            "name": "JSON Web Token (JWT) with Sensitive Payload",
            "regex": r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",
            "severity": "MEDIUM",
            "confidence": 0.85,
            "remediation": "Verify JWT does not contain unencrypted secrets or sensitive user information and enforce short expiration.",
        },
    ]

    @staticmethod
    def calculate_shannon_entropy(text: str) -> float:
        """Calculates Shannon entropy to detect high-randomness tokens."""
        if not text:
            return 0.0
        entropy = 0.0
        for x in set(text):
            p_x = float(text.count(x)) / len(text)
            entropy += - p_x * math.log2(p_x)
        return entropy

    @staticmethod
    def mask_secret(secret: str) -> str:
        """Masks secret to prevent exposing plaintext in reports and logs."""
        if len(secret) <= 8:
            return "*" * len(secret)
        visible_head = secret[:4]
        visible_tail = secret[-4:]
        masked_len = len(secret) - 8
        return f"{visible_head}{'*' * min(masked_len, 20)}{visible_tail}"

    @classmethod
    def scan_content(cls, url: str, content: str, source_label: str = "Client Asset") -> List[SecurityFindingDraft]:
        """Scans arbitrary text or code for credential patterns."""
        findings: List[SecurityFindingDraft] = []
        if not content:
            return findings

        for pat in cls.SECRET_PATTERNS:
            matches = re.finditer(pat["regex"], content)
            for m in matches:
                raw_token = m.group(0)
                masked_token = cls.mask_secret(raw_token)
                start_pos = max(0, m.start() - 30)
                end_pos = min(len(content), m.end() + 30)
                context_snippet = content[start_pos:end_pos].replace(raw_token, masked_token)

                findings.append(
                    SecurityFindingDraft(
                        category=SecurityCategory.SECRET_LEAKS,
                        title=f"Exposed {pat['name']} Leaked in {source_label}",
                        description=f"A publicly observable {pat['name']} credential pattern was detected in {source_label} on {url}. Exposed secrets can grant unauthorized API access or privilege escalation.",
                        severity=pat["severity"],
                        confidence_score=pat["confidence"],
                        affected_url=url,
                        component_selector=f"Matched: {pat['name']}",
                        detection_method="GITLEAKS_PATTERN_SCANNER",
                        safe_reproduction=f"Inspect content of {url} at offset {m.start()} to verify the token: {context_snippet}",
                        remediation=pat["remediation"],
                        technical_evidence={
                            "secret_type": pat["name"],
                            "masked_token": masked_token,
                            "context_snippet": context_snippet,
                            "offset": m.start(),
                        },
                        is_passive=True,
                    )
                )

        return findings

    @classmethod
    def run_gitleaks_cli(cls, directory_path: str) -> List[Dict[str, Any]]:
        """Invokes external Gitleaks CLI if installed on the host."""
        gitleaks_bin = shutil.which("gitleaks")
        if not gitleaks_bin:
            return []

        try:
            cmd = [gitleaks_bin, "detect", "--source", directory_path, "--format", "json", "--no-git"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if res.stdout:
                return json.loads(res.stdout)
        except Exception:
            pass
        return []

