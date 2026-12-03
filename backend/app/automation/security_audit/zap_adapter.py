"""
OWASP ZAP Integration Adapter.

Provides seamless connectivity to a local OWASP ZAP daemon (http://127.0.0.1:8080)
when present on the researcher's system, translating ZAP alert payloads
into standardized SecurityFindingDraft objects.
"""
from typing import List, Dict, Any, Optional
import httpx
from app.automation.security_audit.models import SecurityCategory, SecurityFindingDraft


class ZapAdapter:
    """Interacts with local OWASP ZAP REST API."""

    def __init__(self, base_url: str = "http://127.0.0.1:8080", api_key: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    async def is_zap_running(self) -> bool:
        """Checks if OWASP ZAP daemon is listening locally."""
        try:
            async with httpx.AsyncClient(timeout=1.5) as client:
                res = await client.get(f"{self.base_url}/JSON/core/view/version/")
                return res.status_code == 200
        except Exception:
            return False

    async def get_alerts_for_target(self, target_url: str) -> List[SecurityFindingDraft]:
        """Fetches ZAP passive/active alerts matching the target URL."""
        findings: List[SecurityFindingDraft] = []
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                params = {"baseurl": target_url}
                if self.api_key:
                    params["apikey"] = self.api_key

                res = await client.get(f"{self.base_url}/JSON/alert/view/alertsByRisk/", params=params)
                if res.status_code != 200:
                    return findings

                data = res.json()
                alerts_by_risk = data.get("alertsByRisk", [])
                for risk_bucket in alerts_by_risk:
                    for risk_level, alert_list in risk_bucket.items():
                        severity_map = {
                            "High": "HIGH",
                            "Medium": "MEDIUM",
                            "Low": "LOW",
                            "Informational": "INFO",
                        }
                        sev = severity_map.get(risk_level, "LOW")

                        for alert in alert_list:
                            name = alert.get("name", "ZAP Alert")
                            desc = alert.get("description", "")
                            solution = alert.get("solution", "Review OWASP security best practices.")
                            evidence = alert.get("evidence", "")
                            url = alert.get("url", target_url)

                            findings.append(
                                SecurityFindingDraft(
                                    category=SecurityCategory.WEB_MISCONFIGURATION,
                                    title=f"OWASP ZAP: {name}",
                                    description=desc[:500],
                                    severity=sev,
                                    confidence_score=0.85,
                                    affected_url=url,
                                    detection_method="OWASP_ZAP_DAEMON",
                                    safe_reproduction=f"Inspect alert '{name}' reported by OWASP ZAP for {url}.",
                                    remediation=solution[:500],
                                    technical_evidence={"zap_raw_alert": alert, "evidence": evidence},
                                    is_passive=True,
                                )
                            )
        except Exception:
            pass

        return findings

