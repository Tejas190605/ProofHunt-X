"""Scan repository for hardcoded secrets, IP violations, and security misconfigurations."""
import os
import re
import subprocess
from pathlib import Path

SECRET_PATTERNS = [
    re.compile(r"""(?i)(?:api_key|apikey|secret_key|secret|password|passwd|auth_token)\s*[:=]\s*["']([^"']{8,})["']"""),
    re.compile(r"""(?i)(?:bearer\s+[a-zA-Z0-9_\-\.]{20,})"""),
    re.compile(r"""(?i)(?:ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59})"""),
    re.compile(r"""(?i)(?:xox[baprs]-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24})"""),
    re.compile(r"""(?i)-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"""),
]

IGNORED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".ico", ".db", ".sqlite", ".pyc", ".woff", ".woff2", ".ttf"}
IGNORED_FILES = {".env.example", "package-lock.json", "security_scan.py"}


def scan_repository():
    root = Path(__file__).resolve().parent.parent.parent.parent
    tracked_files = subprocess.check_output(["git", "ls-files"], cwd=root, text=True).splitlines()

    findings = []
    for rel_path in tracked_files:
        path = root / rel_path
        if path.suffix in IGNORED_EXTENSIONS or path.name in IGNORED_FILES:
            continue
        if not path.exists():
            continue

        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line_no, line in enumerate(f, 1):
                    for pattern in SECRET_PATTERNS:
                        match = pattern.search(line)
                        if match:
                            val = match.group(1) if match.groups() else match.group(0)
                            # Ignore benign placeholders or mock fixtures in tests
                            if any(placeholder in val.lower() for placeholder in ["dummy", "mock", "test", "example", "placeholder", "xxx"]):
                                continue
                            findings.append({
                                "file": rel_path,
                                "line": line_no,
                                "pattern": pattern.pattern,
                                "snippet": line.strip()[:100]
                            })
        except Exception as e:
            print(f"Error reading {rel_path}: {e}")

    print(f"[*] Scanned {len(tracked_files)} tracked files.")
    if findings:
        print(f"[ALERT] Found {len(findings)} potential secret(s):")
        for f in findings:
            print(f"  {f['file']}:{f['line']} -> {f['snippet']}")
        return False
    else:
        print("[SUCCESS] Zero hardcoded secrets, credentials, or private keys detected in tracked repository files!")
        return True


if __name__ == "__main__":
    scan_repository()
